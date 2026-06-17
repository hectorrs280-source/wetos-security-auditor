"""
core.py
=======
Piezas compartidas por todos los chequeos del auditor:

- `Severity`     -> niveles de gravedad (crítico, alto, medio, bajo, info).
- `Finding`      -> un hallazgo individual (lo que se muestra en la interfaz).
- `Target`       -> el objetivo ya normalizado (host, puerto, esquema, url base).
- `AuditContext` -> "mochila" que se pasa a cada chequeo con todo lo que necesita.
- helpers de red -> una sesión HTTP reutilizable y la detección de SPA.

La idea de diseño (como lo haría un ingeniero): cada chequeo es independiente y
solo recibe un `AuditContext`. Así se pueden agregar/quitar chequeos sin tocar el
resto del programa.
"""

from __future__ import annotations

import hashlib
import socket
import ssl
from dataclasses import dataclass, field, asdict
from urllib.parse import urlparse

import requests
import urllib3

# Las páginas que auditamos pueden tener certificados auto-firmados o vencidos.
# Queremos poder leerlas igual (y reportar el problema desde el chequeo de TLS),
# así que silenciamos la advertencia de "verificación deshabilitada".
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ---------------------------------------------------------------------------
# Gravedad de los hallazgos
# ---------------------------------------------------------------------------
class Severity:
    """Niveles de gravedad. El número (`weight`) se usa para calcular la nota."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    # Cuánto "castiga" cada hallazgo a la nota final (de 100).
    WEIGHTS = {
        CRITICAL: 40,
        HIGH: 20,
        MEDIUM: 8,
        LOW: 3,
        INFO: 0,
    }

    ORDER = [CRITICAL, HIGH, MEDIUM, LOW, INFO]


# ---------------------------------------------------------------------------
# Un hallazgo individual
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    """
    Representa un problema (o una observación) encontrado durante la auditoría.

    Campos pensados para un principiante:
    - title:       título corto y claro.
    - severity:    uno de los valores de `Severity`.
    - category:    grupo al que pertenece (Cabeceras, TLS, etc.).
    - description: qué significa, explicado en lenguaje sencillo.
    - evidence:    la "prueba" técnica (cabecera encontrada, puerto abierto...).
    - remediation: cómo arreglarlo, idealmente con un ejemplo.
    """
    title: str
    severity: str
    category: str
    description: str = ""
    evidence: str = ""
    remediation: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# Objetivo normalizado
# ---------------------------------------------------------------------------
@dataclass
class Target:
    """
    Convierte lo que escribe el usuario en datos manejables.

    Acepta cosas como:
      tudominio.com
      https://tudominio.com
      http://1.2.3.4:8080
      1.2.3.4
    """
    raw: str
    scheme: str
    host: str
    port: int
    base_url: str
    is_ip: bool

    @classmethod
    def parse(cls, raw: str) -> "Target":
        raw = (raw or "").strip()
        if not raw:
            raise ValueError("El objetivo está vacío.")

        # Si no trae http:// o https://, asumimos https (lo más común hoy).
        if "://" not in raw:
            candidate = "https://" + raw
        else:
            candidate = raw

        parsed = urlparse(candidate)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        if not host:
            raise ValueError("No se pudo identificar el host del objetivo.")

        if scheme not in ("http", "https"):
            raise ValueError("Solo se admiten objetivos http o https.")

        port = parsed.port or (443 if scheme == "https" else 80)
        base_url = f"{scheme}://{host}:{port}" if parsed.port else f"{scheme}://{host}"

        # ¿El host es una IP literal?
        is_ip = True
        try:
            socket.inet_aton(host)
        except OSError:
            is_ip = False

        return cls(
            raw=raw,
            scheme=scheme,
            host=host,
            port=port,
            base_url=base_url.rstrip("/"),
            is_ip=is_ip,
        )

    def url(self, path: str = "/") -> str:
        """Arma una URL absoluta a partir de un path como '/login'."""
        if not path.startswith("/"):
            path = "/" + path
        return self.base_url + path


# ---------------------------------------------------------------------------
# Contexto que reciben todos los chequeos
# ---------------------------------------------------------------------------
class AuditContext:
    """
    "Mochila" compartida. Cada chequeo recibe una instancia de esto y la usa
    para hacer peticiones sin reconfigurar nada.
    """

    USER_AGENT = "WetosSecurityAuditor/1.0 (auditoria-defensiva-propia)"

    def __init__(self, target: Target, timeout: float = 8.0, max_requests: int = 400):
        self.target = target
        self.timeout = timeout

        # Límite de seguridad: evita que el escaneo se descontrole y parezca
        # un ataque de fuerza bruta. Si se alcanza, los chequeos paran.
        self.max_requests = max_requests
        self._request_count = 0

        # Sesión HTTP reutilizable (más rápido: reaprovecha conexiones).
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": self.USER_AGENT})

        # Línea base de la SPA: muchas apps de una sola página devuelven el mismo
        # index.html para CUALQUIER ruta desconocida. Eso genera falsos positivos
        # en el fuzzing de directorios. Guardamos la "huella" de esa respuesta
        # para poder ignorarla después.
        self.spa_baseline = None  # dict con {status, length, hash} o None

    # --- peticiones controladas -------------------------------------------
    def can_request(self) -> bool:
        return self._request_count < self.max_requests

    def get(self, path: str = "/", allow_redirects: bool = True, **kwargs):
        """GET con timeout, sin verificar TLS (lo audita el chequeo de TLS)."""
        if not self.can_request():
            return None
        self._request_count += 1
        try:
            return self.session.get(
                self.target.url(path),
                timeout=self.timeout,
                verify=False,
                allow_redirects=allow_redirects,
                **kwargs,
            )
        except requests.RequestException:
            return None

    def request(self, method: str, path: str = "/", **kwargs):
        """Igual que get() pero para otros métodos (OPTIONS, TRACE...)."""
        if not self.can_request():
            return None
        self._request_count += 1
        try:
            return self.session.request(
                method,
                self.target.url(path),
                timeout=self.timeout,
                verify=False,
                **kwargs,
            )
        except requests.RequestException:
            return None

    # --- detección de SPA --------------------------------------------------
    def build_spa_baseline(self):
        """
        Pide una ruta que casi seguro NO existe. Si responde 200, estamos ante
        una SPA que devuelve index.html para todo. Guardamos su huella.
        """
        import secrets as _secrets
        random_path = "/wetos-noexiste-" + _secrets.token_hex(6)
        resp = self.get(random_path, allow_redirects=False)
        if resp is not None and resp.status_code == 200:
            body = resp.content or b""
            self.spa_baseline = {
                "status": 200,
                "length": len(body),
                "hash": hashlib.sha1(body).hexdigest(),
            }
        return self.spa_baseline

    def looks_like_spa_catch_all(self, resp) -> bool:
        """
        Devuelve True si la respuesta es, casi con seguridad, el index.html
        comodín de la SPA (es decir, un falso positivo, no un archivo real).
        """
        if self.spa_baseline is None or resp is None:
            return False
        if resp.status_code != 200:
            return False
        body = resp.content or b""
        same_hash = hashlib.sha1(body).hexdigest() == self.spa_baseline["hash"]
        # Si no es idéntico, comparamos longitud aproximada (la SPA a veces
        # inyecta un nonce distinto por respuesta).
        close_length = abs(len(body) - self.spa_baseline["length"]) < 64
        return same_hash or close_length


# ---------------------------------------------------------------------------
# Utilidades de red de bajo nivel (sin requests)
# ---------------------------------------------------------------------------
def tcp_port_open(host: str, port: int, timeout: float = 1.5) -> bool:
    """Intenta una conexión TCP. True si el puerto acepta conexiones."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def get_tls_certificate(host: str, port: int, timeout: float = 6.0):
    """
    Abre una conexión TLS VERIFICANDO el certificado y devuelve:
      (cert_dict, version, cipher, error)
    Si la verificación falla, devuelve el error pero intenta igual obtener
    los datos del certificado sin verificar, para poder reportarlos.
    """
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                return ssock.getpeercert(), ssock.version(), ssock.cipher(), None
    except ssl.SSLCertVerificationError as exc:
        # El certificado no validó (vencido, dominio incorrecto, auto-firmado).
        cert = _grab_cert_insecure(host, port, timeout)
        return cert, None, None, str(exc)
    except Exception as exc:  # noqa: BLE001 (queremos no romper el escaneo)
        return None, None, None, str(exc)


def _grab_cert_insecure(host: str, port: int, timeout: float):
    """Obtiene el certificado sin verificar (solo para reportar sus datos)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                # getpeercert(binary_form) + parseo manual sería más completo,
                # pero para reportar basta con la versión negociada.
                return {"version": ssock.version()}
    except Exception:  # noqa: BLE001
        return None


def supports_tls_version(host: str, port: int, version, timeout: float = 5.0) -> bool:
    """
    Comprueba si el servidor acepta una versión concreta de TLS (p. ej. TLS 1.0).
    Se usa para detectar protocolos viejos e inseguros.
    `version` es un valor de ssl.TLSVersion.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
    except (ValueError, OSError):
        # La versión de OpenSSL del sistema ya no permite ni intentarlo.
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except Exception:  # noqa: BLE001
        return False

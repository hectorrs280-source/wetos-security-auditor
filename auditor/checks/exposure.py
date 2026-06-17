"""
checks/exposure.py
==================
El corazón de "claves y archivos expuestos". Dos partes:

A) Archivos sensibles accesibles por una simple petición GET
   (.env, .git/config, copias de la base de datos, config.py, etc.).
   IMPORTANTE: usamos la línea base de SPA para descartar falsos positivos
   (cuando el servidor devuelve index.html para todo).

B) Secretos/claves filtradas dentro del HTML y los .js públicos
   (API keys de AWS/Google/Stripe, llaves privadas, JWT, contraseñas en el código).
   Este es el error típico de "programar con IA": dejar una clave pegada en el frontend.
"""

from __future__ import annotations

import re

from ..core import Finding, Severity

# Archivo -> (gravedad, firma esperada en el contenido o None, explicación)
SENSITIVE_FILES = {
    "/.env":                 (Severity.CRITICAL, "=", "Variables de entorno: suele contener claves y contraseñas."),
    "/.env.local":           (Severity.CRITICAL, "=", "Variables de entorno locales."),
    "/.env.production":      (Severity.CRITICAL, "=", "Variables de entorno de producción."),
    "/.env.bak":             (Severity.CRITICAL, "=", "Respaldo del archivo .env."),
    "/.git/config":          (Severity.HIGH, "[core]", "Repositorio Git expuesto: se puede descargar el código."),
    "/.git/HEAD":            (Severity.HIGH, "ref:", "Repositorio Git expuesto."),
    "/config.py":            (Severity.HIGH, None, "Configuración de Flask: puede incluir SECRET_KEY y credenciales."),
    "/settings.py":          (Severity.HIGH, None, "Configuración (Django/Flask)."),
    "/instance/config.py":   (Severity.HIGH, None, "Configuración de la carpeta instance de Flask."),
    "/wsgi.py":              (Severity.LOW, None, "Punto de entrada WSGI."),
    "/app.py":               (Severity.LOW, None, "Código fuente principal expuesto."),
    "/wp-config.php":        (Severity.CRITICAL, None, "Config de WordPress con credenciales de BD."),
    "/.htpasswd":            (Severity.HIGH, ":", "Usuarios y hashes de contraseñas."),
    "/.htaccess":            (Severity.MEDIUM, None, "Reglas del servidor; puede revelar rutas."),
    "/backup.sql":           (Severity.CRITICAL, None, "Volcado de la base de datos."),
    "/dump.sql":             (Severity.CRITICAL, None, "Volcado de la base de datos."),
    "/database.sql":         (Severity.CRITICAL, None, "Volcado de la base de datos."),
    "/db.sqlite3":           (Severity.CRITICAL, None, "Base de datos SQLite descargable."),
    "/app.db":               (Severity.CRITICAL, None, "Base de datos descargable."),
    "/.DS_Store":            (Severity.LOW, None, "Archivo de macOS que revela nombres de archivos."),
    "/docker-compose.yml":   (Severity.MEDIUM, None, "Composición de servicios; puede incluir contraseñas."),
    "/Dockerfile":           (Severity.LOW, None, "Receta de construcción del contenedor."),
    "/.aws/credentials":     (Severity.CRITICAL, None, "Credenciales de AWS."),
    "/id_rsa":               (Severity.CRITICAL, "PRIVATE KEY", "Llave SSH privada."),
    "/server-status":        (Severity.MEDIUM, "Server", "Estado de Apache: revela tráfico y rutas."),
    "/phpinfo.php":          (Severity.MEDIUM, "phpinfo", "phpinfo() revela toda la config de PHP."),
    "/.npmrc":               (Severity.MEDIUM, None, "Puede contener tokens de npm."),
    "/.pypirc":              (Severity.MEDIUM, None, "Puede contener tokens de PyPI."),
    "/requirements.txt":     (Severity.INFO, None, "Lista de dependencias (revela versiones)."),
    "/package.json":         (Severity.INFO, None, "Dependencias de Node (revela versiones)."),
}

# Patrones de secretos. Cada uno: (nombre, regex compilado, gravedad).
SECRET_PATTERNS = [
    ("Llave de acceso AWS", re.compile(r"AKIA[0-9A-Z]{16}"), Severity.CRITICAL),
    ("Llave de Google API", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), Severity.HIGH),
    ("Clave secreta de Stripe (live)", re.compile(r"sk_live_[0-9a-zA-Z]{16,}"), Severity.CRITICAL),
    ("Clave restringida de Stripe (live)", re.compile(r"rk_live_[0-9a-zA-Z]{16,}"), Severity.HIGH),
    ("Token de Slack", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"), Severity.HIGH),
    ("Token de GitHub", re.compile(r"gh[pousr]_[0-9A-Za-z]{36,}"), Severity.HIGH),
    ("Llave privada (PEM)", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), Severity.CRITICAL),
    ("Token tipo JWT", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), Severity.MEDIUM),
    ("Webhook de Slack", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+"), Severity.MEDIUM),
    ("Posible contraseña/secreto en el código",
     re.compile(r"(?i)(password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*['\"][^'\"]{6,}['\"]"),
     Severity.MEDIUM),
]


def run(ctx) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(_check_sensitive_files(ctx))
    findings.extend(_check_leaked_secrets(ctx))
    return findings


# ---------------------------------------------------------------------------
def _check_sensitive_files(ctx) -> list[Finding]:
    findings: list[Finding] = []
    spa_skipped = 0

    for path, (severity, signature, why) in SENSITIVE_FILES.items():
        if not ctx.can_request():
            break
        resp = ctx.get(path, allow_redirects=False)
        if resp is None or resp.status_code != 200:
            continue

        # ¿Es el index.html comodín de la SPA? -> falso positivo, lo saltamos.
        if ctx.looks_like_spa_catch_all(resp):
            spa_skipped += 1
            continue

        body = resp.text or ""
        # Si esperamos una firma concreta y no aparece, probablemente no es el
        # archivo real (otra capa anti-falsos-positivos).
        if signature and signature.lower() not in body.lower():
            continue

        snippet = body.strip().replace("\n", " ")[:160]
        findings.append(Finding(
            title=f"Archivo sensible accesible: {path}",
            severity=severity,
            category="Exposición de archivos",
            description=why + " Está disponible públicamente con una simple petición GET.",
            evidence=f"GET {ctx.target.url(path)} -> 200. Inicio: «{snippet}»",
            remediation=_file_remediation(path),
        ))

    # Nota informativa explicando los falsos positivos que filtramos.
    if spa_skipped:
        findings.append(Finding(
            title=f"Se ignoraron {spa_skipped} falsos positivos de la SPA",
            severity=Severity.INFO,
            category="Exposición de archivos",
            description="Tu app de una sola página devuelve index.html para rutas "
                        "desconocidas. El auditor detectó esto y NO los contó como "
                        "archivos expuestos reales (evita el clásico falso positivo).",
            evidence="Respuestas idénticas al index.html base.",
            remediation="Sin acción. Es el comportamiento normal de una SPA.",
        ))
    return findings


def _file_remediation(path: str) -> str:
    if path.startswith("/.git"):
        return ("Nunca sirvas la carpeta .git. En Nginx:\n"
                "location ~ /\\.git { deny all; return 404; }\n"
                "y asegúrate de que el directorio raíz web no sea la raíz del repo.")
    if path.startswith("/.env") or path in ("/config.py", "/settings.py", "/instance/config.py"):
        return ("Estos archivos no deben estar dentro de la carpeta pública. Muévelos "
                "fuera del document root y bloquéalos en Nginx:\n"
                "location ~ /\\.(env|py)$ { deny all; return 404; }\n"
                "Además, rota de inmediato cualquier clave que haya estado expuesta.")
    if path.endswith((".sql", ".sqlite3", ".db")):
        return ("Borra los respaldos de la base de datos del directorio web y guárdalos "
                "fuera de la carpeta pública. Bloquea estas extensiones en Nginx.")
    return ("Bloquea el acceso a este archivo en Nginx (deny all) y muévelo fuera del "
            "document root si no necesita ser público.")


# ---------------------------------------------------------------------------
def _check_leaked_secrets(ctx) -> list[Finding]:
    findings: list[Finding] = []
    seen = set()  # evita reportar el mismo secreto dos veces

    # Reunimos el HTML de la home y los .js que enlaza.
    home = ctx.get("/")
    documents = []
    if home is not None and home.text:
        documents.append(("/", home.text))
        for js_path in _extract_js_paths(home.text)[:8]:  # como máximo 8 scripts
            if not ctx.can_request():
                break
            js = ctx.get(js_path)
            if js is not None and js.text:
                documents.append((js_path, js.text))

    for source, text in documents:
        for name, pattern, severity in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                value = match.group(0)
                key = (name, value)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(Finding(
                    title=f"Posible secreto expuesto en el frontend: {name}",
                    severity=severity,
                    category="Claves / Secretos",
                    description="Se encontró algo que parece una clave o secreto dentro "
                                "de código que cualquiera puede ver. Las claves nunca "
                                "deben estar en el HTML/JS público.",
                    evidence=f"En {source}: {_mask(value)}",
                    remediation="Quita la clave del frontend. Las operaciones que necesiten "
                                "secretos deben ocurrir en el backend. Después de quitarla, "
                                "ROTA la clave (genera una nueva), porque ya quedó comprometida.",
                ))
    return findings


def _extract_js_paths(html: str) -> list[str]:
    """Saca rutas de <script src=...> del HTML (solo rutas del mismo sitio)."""
    paths = re.findall(r"""<script[^>]+src=["']([^"']+\.js[^"']*)["']""", html, flags=re.I)
    cleaned = []
    for p in paths:
        if p.startswith("http"):
            continue  # solo scripts propios, no CDNs externos
        cleaned.append(p if p.startswith("/") else "/" + p)
    return list(dict.fromkeys(cleaned))  # sin duplicados, manteniendo orden


def _mask(value: str) -> str:
    """Muestra solo el inicio del secreto para no volver a filtrarlo en el reporte."""
    if len(value) <= 12:
        return value[:4] + "…"
    return value[:8] + "…" + value[-4:]

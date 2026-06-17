"""
checks/access_control.py
========================
Control de acceso roto (Broken Access Control). Es EL error que más mata a quien
despliega con IA: dejar un endpoint sensible (API de usuarios, panel de admin)
abierto a internet sin pedir autenticación.

Qué hace, de forma NO destructiva:
  - "Toca la puerta" de rutas sensibles comunes SIN credenciales.
  - Mira la respuesta: ¿me devuelve datos reales (mal) o me manda al login / me
    niega el acceso con 401/403 (bien)?
  - Es consciente de la SPA para no marcar falsos positivos: si la ruta devuelve
    el index.html comodín, no cuenta como "datos expuestos".

No inicia sesión, no envía credenciales, no modifica nada. Solo lectura.
"""

from __future__ import annotations

import json as _json

from ..core import Finding, Severity

# Rutas sensibles típicas en apps hechas con frameworks comunes (Flask/Django/
# Express/Laravel/Rails) y en proyectos generados con ayuda de IA.
SENSITIVE_PATHS = [
    # Paneles / administración
    ("/admin", "Panel de administración"),
    ("/admin/", "Panel de administración"),
    ("/dashboard", "Panel de control"),
    ("/panel", "Panel de control"),
    # APIs de datos de usuarios / negocio
    ("/api/users", "API de usuarios"),
    ("/api/user", "API de usuario"),
    ("/api/usuarios", "API de usuarios"),
    ("/api/clientes", "API de clientes"),
    ("/api/customers", "API de clientes"),
    ("/api/orders", "API de pedidos"),
    ("/api/pedidos", "API de pedidos"),
    ("/api/accounts", "API de cuentas"),
    ("/api/admin", "API de administración"),
    ("/api/config", "API de configuración"),
    ("/api/settings", "API de configuración"),
    # Datos crudos / volcados
    ("/api/v1/users", "API de usuarios (v1)"),
    ("/users.json", "Listado de usuarios (JSON)"),
    ("/api/me", "Datos de la sesión actual"),
    # Métricas / introspección que no deberían ser públicas
    ("/actuator", "Spring Actuator (introspección)"),
    ("/actuator/env", "Variables de entorno (Spring Actuator)"),
    ("/metrics", "Métricas internas"),
    ("/debug", "Endpoint de depuración"),
]

# Señales de que la respuesta CONTIENE datos reales (no una página de login).
DATA_SIGNATURES_JSON_KEYS = (
    "email", "username", "user_name", "password", "passwd", "hash",
    "token", "api_key", "secret", "role", "is_admin", "telefono",
    "phone", "address", "direccion", "nombre", "apellido", "id",
)


def run(ctx) -> list[Finding]:
    findings: list[Finding] = []
    tested = 0

    for path, human_name in SENSITIVE_PATHS:
        if not ctx.can_request():
            break
        resp = ctx.get(path, allow_redirects=False)
        if resp is None:
            continue
        tested += 1

        status = resp.status_code

        # CASO BUENO 1: el servidor protege la ruta (redirige a login o la niega).
        #   3xx (redirección, típicamente al login)  -> bien
        #   401 / 403 (no autorizado / prohibido)     -> bien
        if status in (301, 302, 303, 307, 308, 401, 403):
            continue

        # CASO BUENO 2: la ruta simplemente no existe.
        if status == 404:
            continue

        # Si responde 200, hay que mirar QUÉ devuelve.
        if status == 200:
            # ¿Es el index.html comodín de la SPA? Entonces no es un dato expuesto.
            if ctx.looks_like_spa_catch_all(resp):
                continue

            leaked, evidence = _looks_like_real_data(resp)
            if leaked:
                findings.append(Finding(
                    title=f"Acceso sin autenticación: {human_name} ({path})",
                    severity=Severity.CRITICAL,
                    category="Control de acceso",
                    description=(
                        "Esta ruta devolvió datos sin pedir inicio de sesión. Si contiene "
                        "información de usuarios, configuración o negocio, cualquiera en "
                        "internet puede leerla. Es uno de los fallos más graves y comunes."
                    ),
                    evidence=f"GET {path} -> 200 sin autenticación. {evidence}",
                    remediation=(
                        "Protege la ruta exigiendo sesión. En Flask: decora la vista con "
                        "@login_required (Flask-Login) o valida el token/credenciales antes "
                        "de responder. Asegúrate de que las rutas de API también lo hagan, "
                        "no solo las páginas HTML."
                    ),
                ))
            else:
                # Responde 200 pero no parece contener datos sensibles. Lo anotamos
                # como informativo para que el usuario lo revise a ojo.
                findings.append(Finding(
                    title=f"Ruta sensible accesible (revisar): {path}",
                    severity=Severity.LOW,
                    category="Control de acceso",
                    description=(
                        "La ruta respondió 200 sin pedir login, pero no detectamos datos "
                        "sensibles evidentes. Puede ser una página pública legítima o algo "
                        "que conviene revisar manualmente."
                    ),
                    evidence=f"GET {path} -> 200 (sin señales claras de datos sensibles).",
                    remediation=(
                        "Abre esa ruta en el navegador sin iniciar sesión. Si muestra algo "
                        "que NO debería ver un visitante anónimo, protégela con autenticación."
                    ),
                ))

    if tested == 0:
        findings.append(Finding(
            title="No se pudo probar el control de acceso",
            severity=Severity.INFO,
            category="Control de acceso",
            description=(
                "Ninguna ruta sensible respondió (puede que el origen esté filtrado por "
                "un firewall/CDN, o que el objetivo no exponga estas rutas)."
            ),
            evidence="No hubo respuesta en las rutas sensibles probadas.",
            remediation="Sin acción. Si esperabas respuesta, revisa que el objetivo esté en línea.",
        ))

    return findings


# ---------------------------------------------------------------------------
def _looks_like_real_data(resp) -> tuple[bool, str]:
    """
    Heurística para decidir si una respuesta 200 trae datos reales (de usuarios,
    negocio, etc.) en vez de una página pública o de login.

    Devuelve (es_dato_sensible, evidencia_corta).
    """
    content_type = resp.headers.get("Content-Type", "").lower()
    body = resp.text or ""
    sample = body[:4000]
    low = sample.lower()

    # 1) Si es JSON, intentamos parsear y buscar claves típicas de datos.
    if "application/json" in content_type or sample.lstrip().startswith(("{", "[")):
        try:
            data = _json.loads(body)
            keys = _collect_keys(data)
            hits = [k for k in keys if k.lower() in DATA_SIGNATURES_JSON_KEYS]
            if hits:
                muestra = ", ".join(sorted(set(hits))[:6])
                return True, f"JSON con campos sensibles: {muestra}."
            # JSON con varios objetos en una lista suele ser un listado de registros.
            if isinstance(data, list) and len(data) >= 1 and isinstance(data[0], dict):
                return True, f"JSON con una lista de {len(data)} registros."
        except Exception:  # noqa: BLE001
            pass  # no era JSON válido; seguimos con heurística de texto

    # 2) Señales de panel de administración en HTML.
    admin_markers = ("logout", "cerrar sesión", "panel de control", "dashboard",
                     "administración", "usuarios", "configuración del sistema")
    if "text/html" in content_type and any(m in low for m in admin_markers):
        # Pero si también tiene un formulario de login, probablemente ES el login.
        if "password" not in low and "contraseña" not in low:
            return True, "HTML que parece un panel interno (sin formulario de login)."

    return False, "Respuesta 200 sin señales claras de datos sensibles."


def _collect_keys(obj, depth: int = 0, acc=None):
    """Recolecta nombres de clave de un JSON anidado (hasta cierta profundidad)."""
    if acc is None:
        acc = []
    if depth > 4:
        return acc
    if isinstance(obj, dict):
        for k, v in obj.items():
            acc.append(str(k))
            _collect_keys(v, depth + 1, acc)
    elif isinstance(obj, list):
        for item in obj[:5]:
            _collect_keys(item, depth + 1, acc)
    return acc

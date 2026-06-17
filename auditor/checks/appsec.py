"""
checks/appsec.py
================
Revisiones a nivel de aplicación, todas NO destructivas:

1. Fuga por modo debug / errores: detecta el depurador de Werkzeug (Flask con
   debug=True en producción es CRÍTICO), trazas de Django/PHP/ASP.NET y el
   servidor de desarrollo expuesto.

2. Higiene de autenticación: SIN adivinar contraseñas. Verifica que el login use
   HTTPS, tenga token CSRF y cookies seguras.

3. Prueba controlada de rate limiting (NUEVO): si se encuentra un login, hace
   COMO MÁXIMO 5 intentos con un usuario CLARAMENTE FALSO (que no puede bloquear
   ninguna cuenta real) solo para confirmar que el servidor frena los intentos
   repetidos. No es fuerza bruta: es comprobar que tu defensa responde.
"""

from __future__ import annotations

import secrets
import time

from ..core import Finding, Severity

LOGIN_PATHS = ["/login", "/signin", "/admin", "/auth/login", "/api/login",
               "/account/login", "/users/sign_in"]

# Usuario de sondeo: dominio .invalid (reservado por RFC 2606, nunca existe).
# Imposible que corresponda a una cuenta real, así que no puede bloquear a nadie.
PROBE_USER = "audit-probe@example.invalid"
PROBE_PASS = "wetos-audit-not-a-real-password"
MAX_LOGIN_ATTEMPTS = 5  # límite duro: jamás cruza a fuerza bruta

ERROR_SIGNATURES = {
    "Werkzeug Debugger": ("Flask con debug=True en producción", Severity.CRITICAL),
    "werkzeug.debug": ("Flask con debug=True en producción", Severity.CRITICAL),
    "Traceback (most recent call last)": ("Traza de Python visible", Severity.HIGH),
    "Django Version": ("Página de error de Django con DEBUG=True", Severity.HIGH),
    "You're seeing this error because you have": ("Django con DEBUG=True", Severity.HIGH),
    "Whoops, looks like something went wrong": ("Página de error de Laravel", Severity.MEDIUM),
    "Fatal error:": ("Error de PHP visible", Severity.MEDIUM),
    "Warning:": ("Warning de PHP visible", Severity.LOW),
    "Microsoft .NET Framework": ("Traza de error de ASP.NET", Severity.HIGH),
}

# Señales de que el servidor está frenando los intentos (rate limiting activo).
RATE_LIMIT_SIGNATURES = (
    "too many", "demasiados intentos", "intentos fallidos", "rate limit",
    "try again later", "intenta de nuevo", "temporarily locked", "bloqueada",
    "slow down", "espera", "límite de intentos",
)


def run(ctx) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(_check_debug_disclosure(ctx))

    login_info = _check_auth_hygiene(ctx, findings)
    # Si encontramos un login real, probamos (con cuidado) el rate limiting.
    if login_info is not None:
        findings.extend(_check_rate_limit(ctx, login_info))

    return findings


# ---------------------------------------------------------------------------
def _check_debug_disclosure(ctx) -> list[Finding]:
    findings: list[Finding] = []

    home = ctx.get("/")
    if home is not None:
        server = home.headers.get("Server", "")
        if "Werkzeug" in server or "Werkzeug" in home.headers.get("X-Powered-By", ""):
            findings.append(Finding(
                title="Servidor de desarrollo de Flask (Werkzeug) expuesto",
                severity=Severity.HIGH,
                category="Modo debug / Errores",
                description="La cabecera Server indica el servidor de desarrollo de Flask. "
                            "Ese servidor no es para producción: es lento, inseguro y no "
                            "aguanta carga.",
                evidence=f"Server: {server}",
                remediation="Sirve la app con Gunicorn detrás de Nginx. Nunca uses "
                            "`flask run` o `app.run()` en producción.",
            ))

    weird = "/wetos-error-" + secrets.token_hex(4) + "/%2e%2e/'\""
    resp = ctx.get(weird, allow_redirects=False)
    if resp is not None and resp.text:
        body = resp.text
        for signature, (meaning, severity) in ERROR_SIGNATURES.items():
            if signature in body:
                findings.append(Finding(
                    title=f"Fuga de información por error: {meaning}",
                    severity=severity,
                    category="Modo debug / Errores",
                    description="El servidor mostró detalles internos en una página de error. "
                                "Esto revela rutas, librerías y, con el debugger de Flask, "
                                "puede permitir ejecutar código en el servidor.",
                    evidence=f"Se encontró «{signature}» al pedir una ruta inválida.",
                    remediation="Desactiva el modo debug en producción (en Flask: debug=False "
                                "y FLASK_DEBUG=0). Usa páginas de error genéricas (404/500).",
                ))
                break
    return findings


# ---------------------------------------------------------------------------
def _check_auth_hygiene(ctx, findings: list[Finding]):
    """
    Revisa higiene del login y, si encuentra uno, DEVUELVE su información
    (ruta, url, html) para que el sondeo de rate limiting pueda usarla.
    Devuelve None si no se encontró login.
    """
    found = None

    for path in LOGIN_PATHS:
        if not ctx.can_request():
            break
        resp = ctx.get(path, allow_redirects=True)
        if resp is None or resp.status_code not in (200, 401, 403):
            continue
        if ctx.looks_like_spa_catch_all(resp):
            continue
        body = (resp.text or "").lower()
        if not any(w in body for w in ("password", "contraseña", "passwd", "type=\"password\"")):
            continue

        found = {"path": path, "url": resp.url, "body": body}

        if resp.url.startswith("http://"):
            findings.append(Finding(
                title=f"Login servido por HTTP sin cifrar: {path}",
                severity=Severity.HIGH,
                category="Autenticación",
                description="Enviar usuario y contraseña por HTTP permite que se roben en la red.",
                evidence=f"{resp.url}",
                remediation="Sirve el login solo por HTTPS y redirige todo el HTTP a HTTPS.",
            ))

        has_csrf = ("csrf" in body) or ("authenticity_token" in body)
        if not has_csrf:
            findings.append(Finding(
                title=f"No se detectó token CSRF en el login: {path}",
                severity=Severity.LOW,
                category="Autenticación",
                description="No vimos un token anti-CSRF en el formulario. Puede que exista y "
                            "no sea visible, pero conviene confirmarlo.",
                evidence=f"Formulario de login en {resp.url} sin campo csrf visible.",
                remediation="Con Flask-WTF, incluye {{ form.csrf_token }} en cada formulario "
                            "y valida en el backend.",
            ))

        set_cookie = resp.headers.get("Set-Cookie", "")
        if set_cookie and "httponly" not in set_cookie.lower():
            findings.append(Finding(
                title=f"Cookie de login sin HttpOnly: {path}",
                severity=Severity.MEDIUM,
                category="Autenticación",
                description="Una cookie de sesión sin HttpOnly puede ser robada con XSS.",
                evidence=set_cookie[:120],
                remediation="Configura SESSION_COOKIE_HTTPONLY=True en Flask.",
            ))
        break

    if found is None:
        findings.append(Finding(
            title="No se encontró una página de login pública en rutas comunes",
            severity=Severity.INFO,
            category="Autenticación",
            description="No se ubicó un formulario de login en las rutas habituales. Puede "
                        "estar en otra ruta o detrás de la SPA; revísalo manualmente.",
            evidence="Rutas probadas: " + ", ".join(LOGIN_PATHS),
            remediation="Sin acción automática. Verifica manualmente la página de acceso.",
        ))
    return found


# ---------------------------------------------------------------------------
def _check_rate_limit(ctx, login_info) -> list[Finding]:
    """
    Prueba CONTROLADA de rate limiting. Envía como máximo 5 intentos de login con
    un usuario falso (.invalid) para ver si el servidor empieza a frenar/bloquear.

    Esto NO es fuerza bruta:
      - Usuario imposible de existir -> no bloquea cuentas reales.
      - Tope de 5 intentos -> no satura el servidor.
      - El objetivo es CONFIRMAR que tu defensa existe, no romperla.
    """
    findings: list[Finding] = []
    path = login_info["path"]

    # Construimos el cuerpo del formulario con varios nombres de campo comunes,
    # así funciona contra la mayoría de apps sin conocer su esquema exacto.
    payload = {
        "email": PROBE_USER, "username": PROBE_USER, "user": PROBE_USER,
        "login": PROBE_USER, "usuario": PROBE_USER,
        "password": PROBE_PASS, "pass": PROBE_PASS, "contraseña": PROBE_PASS,
        "contrasena": PROBE_PASS,
    }

    statuses = []
    saw_rate_limit = False
    evidence_detail = ""

    for attempt in range(MAX_LOGIN_ATTEMPTS):
        if not ctx.can_request():
            break
        resp = ctx.request("POST", path, data=payload, allow_redirects=False)
        if resp is None:
            break
        statuses.append(resp.status_code)

        # Señal 1: código 429 (Too Many Requests) = rate limiting explícito.
        if resp.status_code == 429:
            saw_rate_limit = True
            evidence_detail = f"El servidor respondió 429 (Too Many Requests) al intento {attempt + 1}."
            break

        # Señal 2: mensaje de bloqueo en el cuerpo.
        body = (resp.text or "").lower()
        if any(sig in body for sig in RATE_LIMIT_SIGNATURES):
            saw_rate_limit = True
            evidence_detail = f"Mensaje de límite/bloqueo detectado en el intento {attempt + 1}."
            break

        # Pequeña pausa entre intentos: amable con el servidor, nunca agresivo.
        time.sleep(0.4)

    if saw_rate_limit:
        findings.append(Finding(
            title="El login frena los intentos repetidos (rate limiting activo)",
            severity=Severity.INFO,
            category="Autenticación",
            description="Buena señal: tras unos pocos intentos fallidos, el servidor empezó "
                        "a frenar o bloquear. Esto dificulta los ataques de adivinación de "
                        "contraseñas. (Prueba hecha con un usuario falso, sin afectar cuentas reales.)",
            evidence=evidence_detail or f"Códigos observados: {statuses}",
            remediation="Sin acción: tu defensa contra fuerza bruta está funcionando. "
                        "Mantenla así.",
        ))
    else:
        findings.append(Finding(
            title="No se detectó rate limiting en el login",
            severity=Severity.MEDIUM,
            category="Autenticación",
            description="Tras varios intentos fallidos seguidos, el servidor no mostró señales "
                        "de frenar ni bloquear. Sin un límite de intentos, un atacante puede "
                        "probar miles de contraseñas hasta acertar (fuerza bruta).",
            evidence=f"{len(statuses)} intentos con usuario falso, códigos: {statuses}. "
                     "No apareció 429 ni mensaje de bloqueo.",
            remediation="Añade un límite de intentos por IP/usuario. En Flask, una opción es "
                        "Flask-Limiter (ej. 5 intentos por minuto en la ruta de login), o un "
                        "bloqueo temporal tras N fallos. Considera también 2FA para cuentas "
                        "sensibles como las de administrador.",
        ))

    return findings

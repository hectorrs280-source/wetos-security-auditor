"""
checks/headers.py
=================
Revisa la respuesta HTTP de la página principal y reporta:

1. Cabeceras de seguridad que FALTAN (HSTS, CSP, X-Frame-Options, etc.).
2. Cabeceras que REVELAN información de más (versión de nginx, X-Powered-By).
3. Flags de seguridad en las cookies (Secure, HttpOnly, SameSite).

Es 100% pasivo: solo lee lo que el servidor envía.
"""

from __future__ import annotations

from ..core import Finding, Severity

# Cabecera -> (para qué sirve, cómo arreglarla en Nginx)
SECURITY_HEADERS = {
    "strict-transport-security": (
        "Obliga al navegador a usar siempre HTTPS (evita downgrade a HTTP).",
        'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
        Severity.MEDIUM,
    ),
    "content-security-policy": (
        "Limita de dónde se cargan scripts/recursos; principal defensa contra XSS.",
        "add_header Content-Security-Policy \"default-src 'self'\" always;",
        Severity.MEDIUM,
    ),
    "x-frame-options": (
        "Evita que tu sitio se cargue dentro de un iframe (clickjacking).",
        'add_header X-Frame-Options "SAMEORIGIN" always;',
        Severity.LOW,
    ),
    "x-content-type-options": (
        "Evita que el navegador 'adivine' tipos de archivo (MIME sniffing).",
        'add_header X-Content-Type-Options "nosniff" always;',
        Severity.LOW,
    ),
    "referrer-policy": (
        "Controla cuánta URL se filtra al navegar a otros sitios.",
        'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
        Severity.LOW,
    ),
    "permissions-policy": (
        "Desactiva APIs del navegador que no usas (cámara, micrófono, geo).",
        'add_header Permissions-Policy "geolocation=(), camera=(), microphone=()" always;',
        Severity.LOW,
    ),
}

# Cabeceras que filtran información del servidor.
DISCLOSURE_HEADERS = {
    "server": "Revela el software/versión del servidor (ej. nginx/1.18.0).",
    "x-powered-by": "Revela el framework/lenguaje (ej. PHP, Express).",
    "x-aspnet-version": "Revela la versión de ASP.NET.",
    "x-aspnetmvc-version": "Revela la versión de ASP.NET MVC.",
    "x-generator": "Revela el generador del sitio (ej. Drupal).",
}


def run(ctx) -> list[Finding]:
    findings: list[Finding] = []
    resp = ctx.get("/", allow_redirects=True)
    if resp is None:
        findings.append(Finding(
            title="No se pudo conectar a la página principal",
            severity=Severity.INFO,
            category="Cabeceras HTTP",
            description="No hubo respuesta HTTP. Verifica que el dominio/IP y el "
                        "puerto sean correctos y que el sitio esté en línea.",
            evidence=ctx.target.base_url,
            remediation="Confirma que el servicio web está corriendo.",
        ))
        return findings

    headers = {k.lower(): v for k, v in resp.headers.items()}

    # 1) Cabeceras de seguridad ausentes
    for name, (purpose, fix, severity) in SECURITY_HEADERS.items():
        if name not in headers:
            findings.append(Finding(
                title=f"Falta la cabecera {name}",
                severity=severity,
                category="Cabeceras HTTP",
                description=f"{purpose} El servidor no la está enviando.",
                evidence=f"No presente en la respuesta de {resp.url}",
                remediation="En tu bloque server de Nginx agrega:\n" + fix,
            ))

    # 2) Cabeceras que revelan información (fingerprinting)
    for name, why in DISCLOSURE_HEADERS.items():
        if name in headers:
            value = headers[name]
            # Tener "Server: nginx" sin versión es aceptable; con versión, no.
            reveals_version = any(ch.isdigit() for ch in value)
            severity = Severity.MEDIUM if reveals_version else Severity.LOW
            findings.append(Finding(
                title=f"Cabecera {name} expone información: {value}",
                severity=severity,
                category="Fingerprint del servidor",
                description=why + " Un atacante usa esto para buscar exploits "
                            "conocidos de esa versión exacta.",
                evidence=f"{name}: {value}",
                remediation=_disclosure_fix(name),
            ))

    # 3) Cookies sin flags de seguridad
    findings.extend(_check_cookies(resp))

    return findings


def _disclosure_fix(name: str) -> str:
    if name == "server":
        return ("En Nginx, dentro de http {} pon `server_tokens off;` para ocultar la "
                "versión. Para ocultar incluso la palabra 'nginx' necesitas el módulo "
                "headers-more (`more_clear_headers Server;`).")
    if name == "x-powered-by":
        return ("Elimina esta cabecera. En Flask/Gunicorn no suele aparecer; si la añade "
                "un proxy o PHP, quítala con `more_clear_headers X-Powered-By;` o "
                "`expose_php = Off` en php.ini.")
    return "Elimina o vacía esta cabecera en la configuración del servidor."


def _check_cookies(resp) -> list[Finding]:
    findings: list[Finding] = []
    # requests guarda las cookies, pero para ver los flags leemos Set-Cookie crudo.
    raw_cookies = resp.raw.headers.getlist("Set-Cookie") if hasattr(resp.raw, "headers") else []
    if not raw_cookies:
        # Fallback: la cabecera combinada.
        sc = resp.headers.get("Set-Cookie")
        raw_cookies = [sc] if sc else []

    for cookie in raw_cookies:
        lower = cookie.lower()
        name = cookie.split("=", 1)[0].strip()
        missing = []
        if "secure" not in lower:
            missing.append("Secure")
        if "httponly" not in lower:
            missing.append("HttpOnly")
        if "samesite" not in lower:
            missing.append("SameSite")
        if missing:
            findings.append(Finding(
                title=f"Cookie '{name}' sin flags: {', '.join(missing)}",
                severity=Severity.MEDIUM,
                category="Cookies / Sesión",
                description="Las cookies de sesión deben tener Secure (solo HTTPS), "
                            "HttpOnly (no accesible por JavaScript, frena el robo por XSS) "
                            "y SameSite (frena CSRF).",
                evidence=cookie[:120],
                remediation="En Flask configura: SESSION_COOKIE_SECURE=True, "
                            "SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax'.",
            ))
    return findings

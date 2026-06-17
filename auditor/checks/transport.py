"""
checks/transport.py
===================
Revisa la capa de transporte (TLS/SSL):

1. ¿El certificado es válido y para el dominio correcto?
2. ¿Está por vencer o vencido?
3. ¿Acepta protocolos viejos e inseguros (TLS 1.0 / 1.1)?
4. ¿El sitio HTTP redirige a HTTPS?

Todo no destructivo: solo abre conexiones TLS y lee.
"""

from __future__ import annotations

import datetime
import ssl

from ..core import Finding, Severity, get_tls_certificate, supports_tls_version


def run(ctx) -> list[Finding]:
    findings: list[Finding] = []
    target = ctx.target

    # La parte TLS solo aplica si el objetivo usa HTTPS / puerto seguro.
    if target.scheme == "https" or target.port in (443, 8443):
        findings.extend(_check_certificate(ctx))
        findings.extend(_check_old_protocols(ctx))

    findings.extend(_check_http_redirect(ctx))
    return findings


# ---------------------------------------------------------------------------
def _check_certificate(ctx) -> list[Finding]:
    findings: list[Finding] = []
    host, port = ctx.target.host, (ctx.target.port if ctx.target.port != 80 else 443)
    cert, version, cipher, error = get_tls_certificate(host, port)

    if error:
        findings.append(Finding(
            title="El certificado TLS no validó",
            severity=Severity.HIGH,
            category="TLS / Certificado",
            description="El navegador mostrará una advertencia de seguridad. Causas "
                        "típicas: certificado vencido, auto-firmado, o emitido para otro "
                        "dominio.",
            evidence=str(error)[:200],
            remediation="Usa un certificado válido y gratuito con Let's Encrypt "
                        "(`sudo certbot --nginx`). Renuévalo automáticamente.",
        ))
        return findings

    if not cert:
        return findings

    # Fecha de expiración.
    not_after = cert.get("notAfter")
    if not_after:
        try:
            expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days_left = (expiry - datetime.datetime.utcnow()).days
            if days_left < 0:
                findings.append(Finding(
                    title="El certificado TLS está vencido",
                    severity=Severity.CRITICAL,
                    category="TLS / Certificado",
                    description="El certificado caducó. Los visitantes ven una advertencia "
                                "grande de 'sitio no seguro'.",
                    evidence=f"Venció el {not_after}",
                    remediation="Renueva ya con `sudo certbot renew` y configura la "
                                "renovación automática.",
                ))
            elif days_left < 15:
                findings.append(Finding(
                    title=f"El certificado TLS vence pronto ({days_left} días)",
                    severity=Severity.MEDIUM,
                    category="TLS / Certificado",
                    description="Conviene renovar antes de que caduque para evitar caídas.",
                    evidence=f"Vence el {not_after}",
                    remediation="Verifica que la renovación automática de certbot funciona.",
                ))
        except ValueError:
            pass

    if version:
        findings.append(Finding(
            title=f"TLS negociado: {version}",
            severity=Severity.INFO,
            category="TLS / Certificado",
            description="Versión de TLS que el servidor usó por defecto.",
            evidence=f"{version}; cipher: {cipher[0] if cipher else 'desconocido'}",
            remediation="Lo ideal es TLS 1.2 o 1.3. Si aparece 1.0/1.1, revisa el "
                        "siguiente hallazgo.",
        ))
    return findings


# ---------------------------------------------------------------------------
def _check_old_protocols(ctx) -> list[Finding]:
    findings: list[Finding] = []
    host, port = ctx.target.host, (ctx.target.port if ctx.target.port != 80 else 443)

    old_versions = []
    for label, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            if supports_tls_version(host, port, ver):
                old_versions.append(label)
        except Exception:  # noqa: BLE001
            continue

    if old_versions:
        findings.append(Finding(
            title=f"Protocolos TLS antiguos aceptados: {', '.join(old_versions)}",
            severity=Severity.MEDIUM,
            category="TLS / Certificado",
            description="TLS 1.0 y 1.1 tienen debilidades conocidas y están obsoletos.",
            evidence=f"El servidor completó el handshake con {', '.join(old_versions)}.",
            remediation="En Nginx fuerza versiones modernas:\n"
                        "ssl_protocols TLSv1.2 TLSv1.3;",
        ))
    return findings


# ---------------------------------------------------------------------------
def _check_http_redirect(ctx) -> list[Finding]:
    """Comprueba que entrar por http:// redirige a https://."""
    findings: list[Finding] = []
    host = ctx.target.host
    http_url = f"http://{host}/"
    try:
        resp = ctx.session.get(http_url, timeout=ctx.timeout, verify=False, allow_redirects=False)
    except Exception:  # noqa: BLE001
        return findings  # quizá el puerto 80 está cerrado: eso lo cubre el escaneo de puertos

    location = resp.headers.get("Location", "")
    if resp.status_code in (301, 302, 307, 308) and location.startswith("https://"):
        return findings  # correcto: redirige a HTTPS

    if resp.status_code == 200:
        findings.append(Finding(
            title="El sitio responde por HTTP sin redirigir a HTTPS",
            severity=Severity.MEDIUM,
            category="TLS / Certificado",
            description="Servir contenido por HTTP plano permite que un atacante en la "
                        "red lea o modifique el tráfico (ataque man-in-the-middle).",
            evidence=f"GET {http_url} -> {resp.status_code} (sin redirección a HTTPS)",
            remediation="Configura una redirección 301 de HTTP a HTTPS en Nginx:\n"
                        "server { listen 80; server_name tu-dominio; "
                        "return 301 https://$host$request_uri; }",
        ))
    return findings

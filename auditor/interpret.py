"""
interpret.py
============
Capa de interpretación (lo que un experto hace al LEER los resultados crudos).
No escanea: razona sobre lo que los chequeos ya encontraron y le da sentido al
usuario que no sabe interpretar.

Principio de diseño: NO está atada a Cloudflare. Razona por SEÑALES GENÉRICAS:

  1. ¿Hay un intermediario (CDN/proxy/WAF) delante del origen? Se detecta por:
     - La cabecera `Server` contra una lista de CDNs conocidos (varios, no uno).
     - Cabeceras delatoras que ponen los proxies (CF-RAY, X-Cache, Via, etc.).
     Si el usuario NO usa CDN, esta capa lo nota y NO inventa falsos positivos.

  2. ¿Se escaneó por IP en vez de por dominio? Entonces el error de certificado y
     las cabeceras "faltantes" suelen ser FALSOS POSITIVOS (el servidor responde
     con un bloque por defecto distinto). Se anota como tal.

  3. ¿El origen responde directo? (la "joya") Si escaneas una IP y te responde un
     servidor real (nginx/apache, no un CDN), ese origen es alcanzable desde
     internet. Si está pensado para vivir detrás de un CDN/WAF, está EXPUESTO:
     alguien puede saltarse la protección. Esto funciona con cualquier CDN.

  4. Veredicto priorizado: en vez de 11 hallazgos planos, un resumen arriba con
     "lo único urgente es X; lo demás es ruido o falso positivo".
"""

from __future__ import annotations

from .core import Finding, Severity

# CDNs / WAFs conocidos por su cabecera `Server` (en minúsculas).
KNOWN_CDN_SERVERS = {
    "cloudflare": "Cloudflare",
    "akamai": "Akamai",
    "akamaighost": "Akamai",
    "fastly": "Fastly",
    "sucuri": "Sucuri",
    "incapsula": "Imperva Incapsula",
    "imperva": "Imperva",
    "bunnycdn": "Bunny CDN",
    "cachefly": "CacheFly",
    "keycdn": "KeyCDN",
    "stackpath": "StackPath",
    "vercel": "Vercel",
    "netlify": "Netlify",
    "cloudfront": "Amazon CloudFront",
    "gws": "Google",
    "googlefrontend": "Google Cloud",
}

# Cabeceras que delatan a un proxy/CDN aunque oculte el `Server`.
# (nombre de cabecera en minúsculas -> nombre del proveedor o pista genérica)
TELLTALE_HEADERS = {
    "cf-ray": "Cloudflare",
    "cf-cache-status": "Cloudflare",
    "x-amz-cf-id": "Amazon CloudFront",
    "x-amz-cf-pop": "Amazon CloudFront",
    "x-served-by": "Fastly/Varnish",
    "x-cache": "CDN/caché intermedia",
    "x-cache-hits": "CDN/caché intermedia",
    "fastly-debug-digest": "Fastly",
    "x-sucuri-id": "Sucuri",
    "x-iinfo": "Imperva Incapsula",
    "x-cdn": "CDN genérico",
    "via": "Proxy intermedio",
}


def analyze(ctx, findings: list[Finding]) -> dict:
    """
    Devuelve un diccionario con:
      signals          -> qué se detectó (CDN, escaneo por IP, origen directo...)
      extra_findings   -> hallazgos NUEVOS que la interpretación añade
      annotations      -> notas para pegar a hallazgos existentes (por título)
      verdict          -> {headline, urgent[], reassure[], notes[]}
    """
    target = ctx.target
    signals = _detect_signals(ctx, target)

    extra_findings: list[Finding] = []
    annotations: list[dict] = []

    # --- Anotaciones por escaneo via IP (falsos positivos típicos) ----------
    if signals["scanned_by_ip"]:
        for f in findings:
            title = f.title.lower()
            if "certificado" in title and f.category.lower().startswith("tls"):
                annotations.append({
                    "match": f.title,
                    "note": "Escaneaste por IP, no por dominio. El certificado está emitido "
                            "para el NOMBRE del dominio, así que por IP no coincide: esto suele "
                            "ser un FALSO POSITIVO. Vuelve a escanear usando el dominio para "
                            "confirmar el estado real del certificado.",
                })
            if f.category.lower().startswith("cabeceras") and "falta" in title:
                annotations.append({
                    "match": f.title,
                    "note": "Por IP, el servidor puede responder con un bloque por defecto sin "
                            "cabeceras. Si por el DOMINIO sí aparecen, esto es un falso positivo.",
                })

    # --- Detección de CDN: anotar puertos/fingerprint del proveedor ---------
    if signals["behind_cdn"]:
        cdn = signals["cdn_name"]
        for f in findings:
            t = f.title.lower()
            if "puerto 8080" in t or "puerto 8443" in t:
                annotations.append({
                    "match": f.title,
                    "note": f"Este puerto es del CDN/proxy ({cdn}), no de tu servidor. "
                            "No puedes (ni debes) cerrarlo: es de tu proveedor. Ignóralo.",
                })
            if f.category.lower().startswith("fingerprint") and cdn.lower() in (f.evidence or "").lower():
                annotations.append({
                    "match": f.title,
                    "note": f"En realidad es buena señal: {cdn} oculta tu servidor real. "
                            "Lo que ve un atacante es el CDN, no tu nginx/apache.",
                })

    # --- La JOYA: origen accesible directamente -----------------------------
    if signals["origin_directly_reachable"]:
        extra_findings.append(Finding(
            title="Origen accesible directamente (posible bypass de CDN/WAF)",
            severity=Severity.HIGH,
            category="Exposición del origen",
            description=(
                "Tu servidor de origen respondió directo a esta IP, sin pasar por un CDN/proxy. "
                "Si tu sitio vive detrás de un CDN o WAF (Cloudflare, etc.), esto significa que "
                "alguien que descubra esta IP puede SALTARSE esa protección y atacar tu servidor "
                "de frente. Es uno de los errores más comunes y peligrosos al desplegar."
            ),
            evidence=(
                f"La IP {target.host} respondió con un servidor de origen "
                f"({signals['origin_server'] or 'servidor web'}) sin señales de CDN."
            ),
            remediation=(
                "Si usas un CDN/WAF: configura el firewall del servidor (ufw/iptables o el panel "
                "de tu hosting) para que los puertos 80 y 443 solo acepten las IPs de tu CDN, y "
                "rechacen el resto. Así, aunque descubran tu IP, no podrán conectarse directo. "
                "Si NO usas CDN, esto es normal: tu origen es público a propósito (en ese caso, "
                "asegúrate de tener firewall, HTTPS y todo lo demás bien)."
            ),
        ))

    # --- Escudo de protección / DDoS ----------------------------------------
    # Solo tiene sentido hablar de "escudo delante" cuando se escanea por DOMINIO
    # (por IP estás mirando el origen directo, no la cara pública del sitio).
    if not signals["scanned_by_ip"]:
        if signals["behind_cdn"]:
            # Buena señal: hay un escudo, que de paso da protección DDoS.
            extra_findings.append(Finding(
                title=f"Escudo de protección detectado delante del sitio ({signals['cdn_name']})",
                severity=Severity.INFO,
                category="Protección DDoS / Escudo",
                description=(
                    "Tu sitio tiene un escudo (CDN/WAF) delante, que filtra el tráfico antes de "
                    "que llegue a tu servidor. Entre otras cosas, esto te da protección contra "
                    "ataques de saturación (DDoS), donde inundan tu sitio con tráfico falso para "
                    "tumbarlo. Es una buena base de protección."
                ),
                evidence=f"Se detectaron señales de {signals['cdn_name']} delante del sitio.",
                remediation=(
                    "Sin acción urgente. Verifica que en el panel de tu escudo (ej. Cloudflare) "
                    "la protección esté activa. Si usas un servidor propio, confirma que solo "
                    "acepte tráfico del escudo, para que nadie pueda saltárselo."
                ),
            ))
        else:
            # No se ve escudo: NO afirmamos que esté desprotegido (no se puede saber
            # con certeza por escaneo), pero avisamos para que lo confirme.
            extra_findings.append(Finding(
                title="No se detectó un escudo de protección (CDN/WAF) delante del sitio",
                severity=Severity.LOW,
                category="Protección DDoS / Escudo",
                description=(
                    "No vimos una capa intermedia (CDN/WAF) delante de tu sitio: parece responder "
                    "directo desde tu hosting. Esa capa es la que suele filtrar tráfico malicioso "
                    "y absorber ataques de saturación (DDoS), donde inundan tu sitio con tráfico "
                    "falso para tumbarlo. OJO: por escaneo NO se puede saber con certeza si estás "
                    "protegido o no; muchos hostings ya incluyen algo de protección. Esto es un "
                    "aviso para que lo confirmes, no una afirmación de que estás desprotegido."
                ),
                evidence="No se detectaron señales de un CDN/WAF conocido en las cabeceras del sitio.",
                remediation=(
                    "Pregúntale a tu hosting si incluyen protección DDoS. Si no, una opción gratuita "
                    "y sencilla es poner Cloudflare delante de tu dominio (sirve también para tiendas "
                    "en hosting, no solo para servidores propios): creas una cuenta, agregas tu "
                    "dominio y apuntas tus DNS a Cloudflare. Queda como un escudo automático."
                ),
            ))

    verdict = _build_verdict(findings, extra_findings, signals)

    return {
        "signals": signals,
        "extra_findings": extra_findings,
        "annotations": annotations,
        "verdict": verdict,
    }


# ---------------------------------------------------------------------------
def _detect_signals(ctx, target) -> dict:
    """Hace UNA petición a '/' y deduce el escenario a partir de las cabeceras."""
    signals = {
        "scanned_by_ip": bool(target.is_ip),
        "behind_cdn": False,
        "cdn_name": "",
        "origin_directly_reachable": False,
        "origin_server": "",
        "server_header": "",
    }

    resp = ctx.get("/", allow_redirects=True)
    if resp is None:
        return signals

    headers = {k.lower(): v for k, v in resp.headers.items()}
    server = headers.get("server", "")
    signals["server_header"] = server
    server_low = server.lower()

    # 1) ¿CDN por la cabecera Server?
    for key, name in KNOWN_CDN_SERVERS.items():
        if key in server_low:
            signals["behind_cdn"] = True
            signals["cdn_name"] = name
            break

    # 2) ¿CDN por cabeceras delatoras? (aunque el Server esté oculto)
    if not signals["behind_cdn"]:
        for h, name in TELLTALE_HEADERS.items():
            if h in headers:
                signals["behind_cdn"] = True
                signals["cdn_name"] = name
                break

    # 3) ¿Origen directo? Si escaneamos por IP y el servidor que responde es un
    #    origen real (nginx/apache/gunicorn/iis...), NO un CDN, entonces el origen
    #    es alcanzable directamente desde internet.
    origin_markers = ("nginx", "apache", "gunicorn", "iis", "express",
                      "werkzeug", "openresty", "litespeed", "caddy")
    looks_like_origin = any(m in server_low for m in origin_markers)
    if target.is_ip and looks_like_origin and not signals["behind_cdn"]:
        signals["origin_directly_reachable"] = True
        signals["origin_server"] = server

    return signals


# ---------------------------------------------------------------------------
def _build_verdict(findings, extra_findings, signals) -> dict:
    """Arma un veredicto priorizado y legible para un principiante."""
    all_findings = list(findings) + list(extra_findings)

    crit = [f for f in all_findings if f.severity == Severity.CRITICAL]
    high = [f for f in all_findings if f.severity == Severity.HIGH]

    urgent = [f.title for f in (crit + high)]
    reassure = []
    notes = []

    # Mensaje de contexto según el escenario detectado.
    if signals["scanned_by_ip"]:
        notes.append(
            "Escaneaste por IP. Algunos hallazgos (certificado, cabeceras faltantes) pueden "
            "ser falsos positivos: para el estado real, escanea también por el dominio."
        )
    if signals["behind_cdn"]:
        notes.append(
            f"Detectamos un CDN/proxy ({signals['cdn_name']}) delante. Lo que ves aquí es "
            "el borde del CDN, no tu servidor. Para auditar tu servidor real, escanea su IP de origen."
        )
    if not signals["behind_cdn"] and not signals["scanned_by_ip"]:
        notes.append(
            "No detectamos un CDN/proxy delante: parece que tu servidor responde directo. "
            "Eso es normal si no usas CDN; revisa que tengas firewall y HTTPS bien configurados."
        )

    # Titular según gravedad.
    if crit:
        headline = (f"Hay {len(crit)} hallazgo(s) CRÍTICO(s) que debes atender primero. "
                    "Empieza por esos antes que nada.")
    elif high:
        headline = (f"No hay críticos, pero sí {len(high)} hallazgo(s) ALTO(s) importantes. "
                    "Son la prioridad.")
    elif any(f.severity == Severity.MEDIUM for f in all_findings):
        headline = ("Sin críticos ni altos. Solo hay puntos de severidad media o baja: "
                    "mejoras recomendables, no emergencias.")
    else:
        headline = ("Sin hallazgos críticos, altos ni medios. Lo que aparece es informativo "
                    "o ruido esperable. Buena postura.")

    return {
        "headline": headline,
        "urgent": urgent[:6],
        "reassure": reassure,
        "notes": notes,
    }

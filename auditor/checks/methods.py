"""
checks/methods.py
=================
Tres revisiones de la "superficie HTTP", todas no destructivas:

1. Métodos HTTP peligrosos (PUT, DELETE, TRACE) -> usando OPTIONS y TRACE.
   NUNCA enviamos un PUT/DELETE real con cuerpo: solo leemos qué permite el
   servidor, para no modificar nada.
2. CORS mal configurado -> enviamos un Origin falso y vemos si lo refleja.
3. Listado de directorios (autoindex) -> revisamos carpetas comunes.
"""

from __future__ import annotations

from ..core import Finding, Severity

DANGEROUS_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT", "PATCH"}

COMMON_DIRS = ["/static/", "/uploads/", "/files/", "/images/", "/assets/",
               "/media/", "/backup/", "/tmp/"]


def run(ctx) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(_check_methods(ctx))
    findings.extend(_check_cors(ctx))
    findings.extend(_check_dir_listing(ctx))
    return findings


# ---------------------------------------------------------------------------
def _check_methods(ctx) -> list[Finding]:
    findings: list[Finding] = []
    resp = ctx.request("OPTIONS", "/")
    allowed = set()
    if resp is not None:
        allow = resp.headers.get("Allow") or resp.headers.get("Access-Control-Allow-Methods")
        if allow:
            allowed = {m.strip().upper() for m in allow.split(",") if m.strip()}

    dangerous_found = allowed & DANGEROUS_METHODS
    if dangerous_found:
        findings.append(Finding(
            title=f"Métodos HTTP peligrosos permitidos: {', '.join(sorted(dangerous_found))}",
            severity=Severity.MEDIUM,
            category="Métodos HTTP",
            description="El servidor declara permitir métodos que normalmente no se "
                        "necesitan en una web pública. PUT/DELETE mal protegidos pueden "
                        "permitir subir o borrar archivos.",
            evidence=f"Allow: {', '.join(sorted(allowed))}",
            remediation="En Nginx limita los métodos:\n"
                        "if ($request_method !~ ^(GET|POST|HEAD)$) { return 405; }",
        ))

    # TRACE merece prueba aparte (ataque Cross-Site Tracing / XST). Es inofensivo.
    trace = ctx.request("TRACE", "/")
    if trace is not None and trace.status_code == 200 and "TRACE" in (trace.text or "").upper()[:200]:
        findings.append(Finding(
            title="Método TRACE habilitado (riesgo de XST)",
            severity=Severity.MEDIUM,
            category="Métodos HTTP",
            description="TRACE devuelve la petición tal cual; combinado con otros fallos "
                        "puede usarse para robar cabeceras/cookies (Cross-Site Tracing).",
            evidence="El servidor respondió 200 a TRACE y reflejó la petición.",
            remediation="Desactiva TRACE. En Nginx: bloquea el método como arriba.",
        ))
    return findings


# ---------------------------------------------------------------------------
def _check_cors(ctx) -> list[Finding]:
    findings: list[Finding] = []
    evil = "https://atacante-wetos.example"
    resp = ctx.get("/", headers={"Origin": evil})
    if resp is None:
        return findings

    acao = resp.headers.get("Access-Control-Allow-Origin")
    acac = (resp.headers.get("Access-Control-Allow-Credentials") or "").lower()

    if acao == evil:
        sev = Severity.HIGH if acac == "true" else Severity.MEDIUM
        findings.append(Finding(
            title="CORS refleja cualquier origen",
            severity=sev,
            category="CORS",
            description="El servidor copió un origen atacante en "
                        "Access-Control-Allow-Origin. Si además permite credenciales, "
                        "un sitio malicioso podría leer datos de tus usuarios autenticados.",
            evidence=f"Origin enviado: {evil} -> ACAO: {acao}; "
                     f"Allow-Credentials: {acac or 'no'}",
            remediation="No reflejes el Origin recibido. Define una lista blanca fija de "
                        "dominios permitidos (por ejemplo solo https://tudominio.com).",
        ))
    elif acao == "*" and acac == "true":
        findings.append(Finding(
            title="CORS con comodín y credenciales",
            severity=Severity.HIGH,
            category="CORS",
            description="Combinar Allow-Origin '*' con Allow-Credentials 'true' es una "
                        "mala configuración peligrosa.",
            evidence="ACAO: *  +  Allow-Credentials: true",
            remediation="Nunca uses '*' junto con credenciales. Usa una lista blanca de orígenes.",
        ))
    return findings


# ---------------------------------------------------------------------------
def _check_dir_listing(ctx) -> list[Finding]:
    findings: list[Finding] = []
    for path in COMMON_DIRS:
        resp = ctx.get(path, allow_redirects=False)
        if resp is None or resp.status_code != 200:
            continue
        if ctx.looks_like_spa_catch_all(resp):
            continue  # falso positivo de la SPA
        body = (resp.text or "")[:2000].lower()
        if "index of /" in body or "<title>index of" in body:
            findings.append(Finding(
                title=f"Listado de directorio expuesto en {path}",
                severity=Severity.MEDIUM,
                category="Exposición de archivos",
                description="El servidor muestra el contenido de la carpeta (autoindex). "
                            "Un atacante puede navegar y encontrar archivos sensibles.",
                evidence=f"{ctx.target.url(path)} devuelve 'Index of /'",
                remediation="En Nginx desactiva el listado: `autoindex off;` (es el valor "
                            "por defecto, así que revisa si lo activaste en algún `location`).",
            ))
    return findings

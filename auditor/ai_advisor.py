"""
ai_advisor.py
=============
Capa OPCIONAL de interpretación con IA. El escaneo funciona perfectamente sin
esto; la IA solo añade una explicación más rica, escrita en lenguaje claro y
priorizada, igual que lo haría un experto leyendo el reporte.

Diseño:
  - Multi-proveedor: Anthropic (Claude), OpenAI (GPT), DeepSeek, y cualquier
    servicio COMPATIBLE con OpenAI (Kimi/Moonshot, Qwen, etc.) vía base_url.
  - La API key la pone el USUARIO. Nunca está incrustada en el código, nunca se
    guarda en el repositorio, nunca se registra en logs. Se usa solo en memoria
    para hacer la llamada y se descarta.
  - Si algo falla (key inválida, sin internet), devuelve un error claro sin
    tumbar la app ni filtrar la key.

Nota de seguridad: este módulo NUNCA imprime ni registra la API key.
"""

from __future__ import annotations

import json

import requests

# Catálogo de proveedores. base_url es el endpoint por defecto; el usuario puede
# sobreescribirlo (clave para servicios compatibles con OpenAI como Kimi o Qwen).
PROVIDERS = {
    "anthropic": {
        "label": "Anthropic (Claude) — recomendado",
        "default_base_url": "https://api.anthropic.com/v1/messages",
        "default_model": "",  # el usuario escribe el modelo vigente (ver README)
        "style": "anthropic",
    },
    "openai": {
        "label": "OpenAI (GPT)",
        "default_base_url": "https://api.openai.com/v1/chat/completions",
        "default_model": "",
        "style": "openai",
    },
    "deepseek": {
        "label": "DeepSeek",
        "default_base_url": "https://api.deepseek.com/v1/chat/completions",
        "default_model": "deepseek-chat",
        "style": "openai",
    },
    "compatible": {
        "label": "Otro compatible con OpenAI (Kimi, Qwen, etc.)",
        "default_base_url": "",  # OBLIGATORIO que el usuario lo indique
        "default_model": "",
        "style": "openai",
    },
}

SYSTEM_INSTRUCTIONS = (
    "Eres un consultor de ciberseguridad que traduce el resultado de una auditoría "
    "técnica para una persona EMPRENDEDORA, dueña de su sitio o negocio, con "
    "conocimientos básicos pero SIN ser programadora. Tu objetivo no es lucirte con "
    "tecnicismos, sino que esa persona entienda QUÉ significa cada resultado, QUÉ tan "
    "grave es y QUÉ debe hacer.\n\n"

    "REGLAS DE LENGUAJE (obligatorias):\n"
    "- Escribe en español, en tono profesional, cálido y tranquilo. Nada de alarmismo.\n"
    "- Prohibido usar una sigla o término técnico sin explicarlo de inmediato entre "
    "paréntesis, con una analogía simple. Ejemplo: 'rate limiting (un límite de "
    "intentos de acceso, como un cajero que se bloquea tras varios PIN incorrectos)'.\n"
    "- Si das un comando o paso técnico, ponlo en su propia línea y explica en UNA "
    "frase qué hace y para qué sirve, sin asumir que la persona administra servidores.\n"
    "- Largo equilibrado: ni un tuit ni un manual. Lo justo para entender y actuar.\n\n"

    "ESTRUCTURA DE TU RESPUESTA (usa estos apartados, en este orden):\n"
    "1. **En resumen:** una o dos frases. ¿Está bien o mal? ¿Hay que preocuparse hoy?\n"
    "2. **Atiende esto primero:** solo lo urgente (crítico/alto). Por cada punto: qué "
    "es en palabras simples, por qué importa para SU negocio, y el paso para arreglarlo.\n"
    "3. **Puede esperar:** lo medio/bajo, mencionado breve. Mejoras, no emergencias.\n"
    "4. **Puedes ignorar esto:** los falsos positivos o ruido, explicando POR QUÉ no "
    "son un problema real (apóyate en el contexto que te doy: CDN, escaneo por IP, etc.).\n"
    "5. **Para terminar:** una frase de tranquilidad y el siguiente paso recomendado.\n\n"

    "HONESTIDAD (obligatoria):\n"
    "- No inventes problemas que no estén en los datos. Si algo no aparece, no lo menciones.\n"
    "- Recuerda con naturalidad que esta revisión cubre configuración, exposición y "
    "control de acceso, pero NO la lógica interna del negocio (permisos finos entre "
    "cuentas, por ejemplo), que requiere revisión humana.\n"
    "- Usa el VEREDICTO y las SEÑALES de contexto que te paso: ahí está la clave para "
    "no confundir un falso positivo con un problema real."
)

TIMEOUT = 60


def list_providers() -> list[dict]:
    """Para que la interfaz dibuje el selector de proveedor."""
    return [{"key": k, "label": v["label"],
             "default_base_url": v["default_base_url"],
             "default_model": v["default_model"]}
            for k, v in PROVIDERS.items()]


def explain(provider: str, api_key: str, model: str, scan_data: dict,
            base_url: str = "") -> dict:
    """
    Llama al proveedor elegido y devuelve {"ok": bool, "text": str, "error": str}.
    Nunca lanza excepción hacia afuera ni expone la API key.
    """
    if provider not in PROVIDERS:
        return _err(f"Proveedor no reconocido: {provider}")
    if not api_key or not api_key.strip():
        return _err("Falta la API key. Introdúcela para usar la interpretación con IA.")

    cfg = PROVIDERS[provider]
    url = (base_url or cfg["default_base_url"]).strip()
    model = (model or cfg["default_model"]).strip()

    if not url:
        return _err("Falta la URL del servicio. Para 'compatible' debes indicar la URL base "
                    "del endpoint de tu proveedor.")
    if not model:
        return _err("Falta el nombre del modelo. Escribe el modelo vigente de tu proveedor "
                    "(consulta su documentación oficial).")

    prompt = _build_prompt(scan_data)

    try:
        if cfg["style"] == "anthropic":
            text = _call_anthropic(url, api_key, model, prompt)
        else:
            text = _call_openai_compatible(url, api_key, model, prompt)
        return {"ok": True, "text": text, "error": ""}
    except requests.HTTPError as exc:
        # Mensaje del proveedor SIN incluir la key (los headers no se imprimen).
        detail = ""
        try:
            detail = exc.response.text[:300]
        except Exception:  # noqa: BLE001
            pass
        return _err(f"El proveedor devolvió un error HTTP {exc.response.status_code}. {detail}")
    except requests.RequestException as exc:
        return _err(f"No se pudo conectar con el proveedor: {type(exc).__name__}. "
                    "Revisa tu conexión a internet y la URL.")
    except Exception as exc:  # noqa: BLE001
        return _err(f"Error inesperado al interpretar con IA: {type(exc).__name__}.")


# ---------------------------------------------------------------------------
def _call_anthropic(url: str, api_key: str, model: str, prompt: str) -> str:
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }
    body = {
        "model": model,
        "max_tokens": 1500,
        "system": SYSTEM_INSTRUCTIONS,
        "messages": [{"role": "user", "content": prompt}],
    }
    r = requests.post(url, headers=headers, json=body, timeout=TIMEOUT)
    r.raise_for_status()
    data = r.json()
    # Respuesta: content es una lista de bloques; concatenamos los de tipo texto.
    parts = [b.get("text", "") for b in data.get("content", []) if b.get("type") == "text"]
    return "\n".join(p for p in parts if p).strip() or "(respuesta vacía del modelo)"


def _call_openai_compatible(url: str, api_key: str, model: str, prompt: str) -> str:
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    body = {
        "model": model,
        "max_tokens": 1500,
        "messages": [
            {"role": "system", "content": SYSTEM_INSTRUCTIONS},
            {"role": "user", "content": prompt},
        ],
    }
    r = requests.post(url, headers=headers, json=body, timeout=TIMEOUT)
    r.raise_for_status()
    data = r.json()
    choices = data.get("choices", [])
    if not choices:
        return "(respuesta vacía del modelo)"
    msg = choices[0].get("message", {})
    return (msg.get("content") or "").strip() or "(respuesta vacía del modelo)"


# ---------------------------------------------------------------------------
def _build_prompt(scan_data: dict) -> str:
    """Convierte el reporte en un texto rico en contexto para el modelo."""
    target = scan_data.get("target", {}) or {}
    verdict = scan_data.get("verdict", {}) or {}
    signals = scan_data.get("signals", {}) or {}
    findings = scan_data.get("findings", []) or []

    lines = []
    lines.append("=== REPORTE DE AUDITORÍA A INTERPRETAR ===")
    lines.append(f"Objetivo: {target.get('raw', '(desconocido)')}")
    lines.append(f"Calificación obtenida: {scan_data.get('grade', '?')} "
                 f"({scan_data.get('score', '?')}/100)")

    # Señales de contexto: la clave para distinguir falsos positivos.
    if signals:
        lines.append("")
        lines.append("CONTEXTO DETECTADO (úsalo para no confundir falsos positivos):")
        if signals.get("scanned_by_ip"):
            lines.append("  - Se escaneó por DIRECCIÓN IP, no por el nombre del dominio. "
                         "Por eso el certificado y algunas cabeceras pueden marcar error "
                         "que en realidad NO existe al entrar por el dominio.")
        if signals.get("behind_cdn"):
            lines.append(f"  - Hay un CDN/escudo intermedio delante: {signals.get('cdn_name','(genérico)')}. "
                         "Lo que se ve es ese escudo, no el servidor real del usuario.")
        if signals.get("origin_directly_reachable"):
            lines.append("  - El servidor de origen respondió DIRECTAMENTE. Si el usuario usa "
                         "un escudo/CDN, esto es importante: alguien podría saltárselo.")
        if not signals.get("behind_cdn") and not signals.get("scanned_by_ip"):
            lines.append("  - No se detectó un escudo/CDN delante: el servidor parece responder "
                         "directo (normal si el usuario no usa CDN).")

    # Veredicto automático ya calculado por la herramienta.
    if verdict:
        lines.append("")
        lines.append(f"VEREDICTO AUTOMÁTICO: {verdict.get('headline', '')}")
        for n in verdict.get("notes", []):
            lines.append(f"  - Nota: {n}")

    # Hallazgos con TODO el detalle disponible (no solo el título).
    lines.append("")
    lines.append("HALLAZGOS DETALLADOS:")
    if not findings:
        lines.append("  (sin hallazgos)")
    for i, f in enumerate(findings, 1):
        sev = (f.get("severity", "?") or "?").upper()
        lines.append(f"\n  {i}. [{sev}] {f.get('title', '')}")
        if f.get("category"):
            lines.append(f"     Categoría: {f.get('category')}")
        if f.get("description"):
            lines.append(f"     Qué es: {f.get('description')}")
        if f.get("evidence"):
            lines.append(f"     Evidencia técnica: {(f.get('evidence') or '')[:300]}")
        if f.get("remediation"):
            lines.append(f"     Solución sugerida por la herramienta: {f.get('remediation')}")

    lines.append("")
    lines.append("=== TU TAREA ===")
    lines.append("Interpreta este reporte para la persona emprendedora siguiendo EXACTAMENTE "
                 "la estructura y las reglas de lenguaje de tus instrucciones. Traduce cada "
                 "tecnicismo, prioriza lo urgente, aclara los falsos positivos con base en el "
                 "contexto detectado, y termina con tranquilidad y un siguiente paso claro.")
    return "\n".join(lines)


def _err(message: str) -> dict:
    return {"ok": False, "text": "", "error": message}

"""
engine.py
=========
El "director de orquesta". Recibe el objetivo y la lista de chequeos a correr, y
va emitiendo eventos (un generador) que la interfaz consume en tiempo real vía SSE.

Tipos de evento emitidos (diccionarios):
  {"type": "meta",          "target": ..., "checks": [...]}      -> al inicio
  {"type": "progress",      "key": ..., "label": ..., "status": "running"|"done", "count": n}
  {"type": "finding",       ...campos del Finding...}
  {"type": "interpretation","signals": {...}, "verdict": {...}}  -> capa de interpretación
  {"type": "error",         "message": ...}
  {"type": "summary",       "score": 0-100, "grade": "A".."F", "counts": {...}}
  {"type": "done"}

Novedad: tras los chequeos, corre la capa de interpretación (interpret.py), que
añade hallazgos derivados (p. ej. "origen expuesto"), marca falsos positivos y
produce un veredicto priorizado. Esos hallazgos extra TAMBIÉN cuentan para la nota.
"""

from __future__ import annotations

from .core import Target, AuditContext, Severity
from . import checks as checks_pkg
from . import interpret


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    if score >= 35:
        return "E"
    return "F"


def run_audit(target_str: str, selected_keys=None, authorized: bool = False):
    """
    Generador principal. `selected_keys` es la lista de claves de chequeos a correr
    (None = todos). `authorized` debe ser True (la interfaz lo exige).
    """
    if not authorized:
        yield {"type": "error",
               "message": "Debes confirmar que tienes permiso para auditar este objetivo."}
        yield {"type": "done"}
        return

    try:
        target = Target.parse(target_str)
    except ValueError as exc:
        yield {"type": "error", "message": f"Objetivo inválido: {exc}"}
        yield {"type": "done"}
        return

    registry = checks_pkg.REGISTRY
    if selected_keys:
        chosen = [item for item in registry if item[0] in selected_keys]
    else:
        chosen = registry

    yield {
        "type": "meta",
        "target": {"raw": target.raw, "host": target.host,
                   "port": target.port, "scheme": target.scheme,
                   "base_url": target.base_url, "is_ip": target.is_ip},
        "checks": [{"key": k, "label": label} for k, label, _, _ in chosen],
    }

    ctx = AuditContext(target)
    try:
        ctx.build_spa_baseline()
    except Exception:  # noqa: BLE001
        pass

    counts = {s: 0 for s in Severity.ORDER}
    score = 100
    all_findings = []  # para la capa de interpretación

    for key, label, _desc, fn in chosen:
        yield {"type": "progress", "key": key, "label": label, "status": "running"}
        try:
            findings = fn(ctx) or []
        except Exception as exc:  # noqa: BLE001  (un chequeo no debe tumbar todo)
            yield {"type": "error", "message": f"El chequeo '{label}' falló: {exc}"}
            findings = []

        for f in findings:
            all_findings.append(f)
            counts[f.severity] = counts.get(f.severity, 0) + 1
            score -= Severity.WEIGHTS.get(f.severity, 0)
            payload = {"type": "finding", "check": key}
            payload.update(f.to_dict())
            yield payload

        yield {"type": "progress", "key": key, "label": label,
               "status": "done", "count": len(findings)}

    # --- Capa de interpretación (lo que un experto deduce al leer todo) ------
    try:
        analysis = interpret.analyze(ctx, all_findings)
    except Exception as exc:  # noqa: BLE001
        analysis = {"signals": {}, "extra_findings": [], "annotations": [],
                    "verdict": {"headline": f"(No se pudo interpretar: {exc})",
                                "urgent": [], "reassure": [], "notes": []}}

    # Emitir hallazgos derivados de la interpretación (cuentan para la nota).
    for f in analysis.get("extra_findings", []):
        all_findings.append(f)
        counts[f.severity] = counts.get(f.severity, 0) + 1
        score -= Severity.WEIGHTS.get(f.severity, 0)
        payload = {"type": "finding", "check": "interpret", "interpreted": True}
        payload.update(f.to_dict())
        yield payload

    yield {
        "type": "interpretation",
        "signals": analysis.get("signals", {}),
        "annotations": analysis.get("annotations", []),
        "verdict": analysis.get("verdict", {}),
    }

    score = max(0, min(100, score))
    yield {
        "type": "summary",
        "score": score,
        "grade": _grade(score),
        "counts": counts,
        "requests_made": ctx._request_count,
    }
    yield {"type": "done"}

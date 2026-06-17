"""
app.py
======
Servidor web local (Flask) que:
  - Sirve la interfaz visual (templates/index.html).
  - Expone /api/scan, que ejecuta la auditoría y transmite los resultados en
    tiempo real al navegador usando SSE (Server-Sent Events).
  - Expone /api/interpret (OPCIONAL), que envía el reporte al proveedor de IA
    elegido por el usuario, usando la API key del propio usuario.

Cómo correrlo:
  1) (Recomendado) crea un entorno virtual.
  2) pip install -r requirements.txt
  3) python app.py
  4) Abre http://127.0.0.1:5000 en tu navegador.

Arquitectura: el ESCANEO ocurre en el backend (Python), porque el navegador no
puede abrir puertos TCP ni hacer TLS crudo. El frontend solo muestra resultados.
La IA es una capa OPCIONAL: el escaneo funciona igual sin ella.

Seguridad: la API key del usuario se usa solo para la llamada y no se guarda en
disco ni se registra en logs.
"""

from __future__ import annotations

import json

from flask import Flask, Response, render_template, request, stream_with_context, jsonify

from auditor.engine import run_audit
from auditor import checks as checks_pkg
from auditor import ai_advisor

app = Flask(__name__)


@app.route("/")
def index():
    available = [{"key": k, "label": label, "desc": desc}
                 for k, label, desc, _ in checks_pkg.REGISTRY]
    providers = ai_advisor.list_providers()
    return render_template("index.html", checks=available, providers=providers)


@app.route("/api/scan")
def api_scan():
    """
    Endpoint de streaming. Query string:
      target      -> dominio/IP/URL a auditar
      authorized  -> "1" si el usuario confirmó tener permiso
      checks      -> claves separadas por coma (opcional; vacío = todos)
    Devuelve un flujo SSE de eventos JSON.
    """
    target = request.args.get("target", "").strip()
    authorized = request.args.get("authorized") == "1"
    checks_param = request.args.get("checks", "").strip()
    selected = [c for c in checks_param.split(",") if c] or None

    @stream_with_context
    def event_stream():
        yield "retry: 3000\n\n"
        try:
            for event in run_audit(target, selected, authorized):
                yield f"data: {json.dumps(event, ensure_ascii=False)}\n\n"
        except Exception as exc:  # noqa: BLE001
            err = {"type": "error", "message": f"Error interno: {exc}"}
            yield f"data: {json.dumps(err, ensure_ascii=False)}\n\n"

    headers = {
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
        "Connection": "keep-alive",
    }
    return Response(event_stream(), mimetype="text/event-stream", headers=headers)


@app.route("/api/interpret", methods=["POST"])
def api_interpret():
    """
    Capa OPCIONAL de IA. Recibe JSON:
      { provider, api_key, model, base_url?, scan_data }
    Devuelve { ok, text, error }. La API key NO se guarda ni se registra.
    """
    payload = request.get_json(silent=True) or {}
    provider = payload.get("provider", "")
    api_key = payload.get("api_key", "")
    model = payload.get("model", "")
    base_url = payload.get("base_url", "")
    scan_data = payload.get("scan_data", {})

    result = ai_advisor.explain(
        provider=provider, api_key=api_key, model=model,
        scan_data=scan_data, base_url=base_url,
    )
    return jsonify(result)


if __name__ == "__main__":
    # host=127.0.0.1 -> solo accesible desde TU equipo. NO uses 0.0.0.0 en un
    # servidor público: es una herramienta personal, no un servicio abierto.
    print("\n  Wetos Security Auditor")
    print("  Abre:  http://127.0.0.1:5000\n")
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)

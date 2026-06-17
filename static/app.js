/* =============================================================================
   Wetos Security Auditor — lógica de la interfaz (frontend)
   Consume el flujo SSE de /api/scan, anima el reactor, pinta hallazgos, aplica
   la capa de interpretación y gestiona el panel OPCIONAL de IA.
   Sin dependencias externas. Sin almacenamiento del navegador.
   ========================================================================== */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const GAUGE_CIRC = 2 * Math.PI * 80; // r=80 -> 502.65

  // Estado de la sesión de escaneo actual (para exportar y para la IA).
  const state = {
    target: null,
    findings: [],          // lista de hallazgos crudos
    findingEls: new Map(), // título -> elemento DOM (para anotaciones)
    verdict: null,
    signals: null,
    score: 0,
    grade: "—",
    counts: {},
    source: null,
  };

  // ---------------------------------------------------------------------------
  // Utilidades
  function esc(s) {
    const d = document.createElement("div");
    d.textContent = s == null ? "" : String(s);
    return d.innerHTML;
  }
  function logLine(text, cls) {
    const log = $("log");
    const div = document.createElement("div");
    div.className = "line";
    const t = new Date().toLocaleTimeString();
    div.innerHTML = `<span class="t">[${t}]</span> <span class="${cls || ""}">${esc(text)}</span>`;
    log.appendChild(div);
    log.scrollTop = log.scrollHeight;
  }
  function setStatus(mode, text) {
    const s = $("systemStatus");
    s.className = "status " + mode;
    $("statusText").textContent = text;
  }

  // ---------------------------------------------------------------------------
  // Reactor (gauge)
  function setGauge(score, grade, scanning) {
    const reactor = $("reactor");
    reactor.classList.toggle("scanning", !!scanning);
    const fill = $("gaugeFill");
    const offset = GAUGE_CIRC * (1 - Math.max(0, Math.min(100, score)) / 100);
    fill.style.strokeDashoffset = offset;

    let color = "var(--cyan)";
    if (grade === "A" || grade === "B") color = "#4be08b";
    else if (grade === "C") color = "var(--cyan)";
    else if (grade === "D") color = "var(--amber)";
    else if (grade === "E" || grade === "F") color = "var(--critical)";
    fill.style.stroke = color;
    $("grade").style.color = color;
    $("grade").textContent = grade || "—";
    $("score").textContent = Math.round(score);
  }
  function drawTicks() {
    const g = $("ticks");
    let html = "";
    for (let i = 0; i < 60; i++) {
      const a = (i / 60) * Math.PI * 2;
      const inner = i % 5 === 0 ? 68 : 72;
      const x1 = 120 + Math.cos(a) * inner, y1 = 120 + Math.sin(a) * inner;
      const x2 = 120 + Math.cos(a) * 76, y2 = 120 + Math.sin(a) * 76;
      html += `<line x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}"/>`;
    }
    g.innerHTML = html;
  }

  // ---------------------------------------------------------------------------
  // Hallazgos
  const SEV_LABEL = { critical: "Crítico", high: "Alto", medium: "Medio", low: "Bajo", info: "Info" };

  function renderFinding(f) {
    const el = document.createElement("div");
    el.className = "finding";
    el.dataset.sev = f.severity;
    el.innerHTML = `
      <div class="f-head">
        <div class="f-title">
          <span class="sev-tag" data-sev="${f.severity}">${SEV_LABEL[f.severity] || f.severity}</span>
          <span>${esc(f.title)}</span>
        </div>
        <span class="f-cat">${esc(f.category || "")} ▾</span>
      </div>
      <div class="f-body">
        ${f.description ? `<div class="f-section"><span class="lbl">Qué significa</span><p>${esc(f.description)}</p></div>` : ""}
        ${f.evidence ? `<div class="f-section"><span class="lbl">Evidencia</span><div class="f-evidence">${esc(f.evidence)}</div></div>` : ""}
        ${f.remediation ? `<div class="f-section"><span class="lbl">Cómo solucionarlo</span><div class="f-fix">${esc(f.remediation)}</div></div>` : ""}
      </div>`;
    el.querySelector(".f-head").addEventListener("click", () => el.classList.toggle("open"));
    $("findings").appendChild(el);
    state.findingEls.set(f.title, el);
  }

  function applyAnnotation(ann) {
    const el = state.findingEls.get(ann.match);
    if (!el) return;
    const body = el.querySelector(".f-body");
    const note = document.createElement("div");
    note.className = "f-annotation";
    note.innerHTML = `<span class="lbl">Interpretación</span>${esc(ann.note)}`;
    body.appendChild(note);
    el.classList.add("open"); // abrir para que se vea la nota importante
  }

  // ---------------------------------------------------------------------------
  // Veredicto
  function renderVerdict(verdict) {
    if (!verdict) return;
    $("verdict").hidden = false;
    $("verdictHeadline").textContent = verdict.headline || "";
    const u = $("verdictUrgent");
    u.innerHTML = "";
    (verdict.urgent || []).forEach((t) => {
      const d = document.createElement("div");
      d.className = "u";
      d.textContent = "▸ " + t;
      u.appendChild(d);
    });
    const n = $("verdictNotes");
    n.innerHTML = "";
    (verdict.notes || []).forEach((t) => {
      const li = document.createElement("li");
      li.textContent = t;
      n.appendChild(li);
    });
  }

  // ---------------------------------------------------------------------------
  // Eventos SSE
  function handleEvent(ev) {
    switch (ev.type) {
      case "meta":
        state.target = ev.target;
        $("reactorState").textContent = "ESCANEANDO";
        logLine(`Objetivo: ${ev.target.raw}  (host ${ev.target.host}:${ev.target.port})`, "ok");
        logLine(`Módulos: ${ev.checks.map((c) => c.label).join(", ")}`);
        break;
      case "progress":
        if (ev.status === "running") logLine(`▶ ${ev.label}…`);
        else logLine(`  ${ev.label}: ${ev.count} hallazgo(s)`, ev.count ? "warn" : "ok");
        break;
      case "finding":
        state.findings.push(ev);
        renderFinding(ev);
        updateCounts();
        break;
      case "interpretation":
        state.verdict = ev.verdict;
        state.signals = ev.signals;
        renderVerdict(ev.verdict);
        (ev.annotations || []).forEach(applyAnnotation);
        logLine("Interpretación aplicada. Veredicto generado.", "ok");
        break;
      case "summary":
        state.score = ev.score; state.grade = ev.grade; state.counts = ev.counts;
        setGauge(ev.score, ev.grade, false);
        $("reactorState").textContent = "ANÁLISIS COMPLETO";
        $("reqCount").textContent = `${ev.requests_made} peticiones · modo no destructivo`;
        logLine(`Postura: ${ev.grade} (${ev.score}/100)`, "ok");
        break;
      case "error":
        logLine("ERROR: " + ev.message, "err");
        break;
      case "done":
        finishScan();
        break;
    }
  }

  function updateCounts() {
    const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    state.findings.forEach((f) => { c[f.severity] = (c[f.severity] || 0) + 1; });
    Object.keys(c).forEach((k) => { $("c-" + k).textContent = c[k]; });
  }

  // ---------------------------------------------------------------------------
  // Control de escaneo
  function startScan() {
    if (!$("authorized").checked) {
      $("authzBox").classList.add("shake");
      setTimeout(() => $("authzBox").classList.remove("shake"), 400);
      return;
    }
    const target = $("target").value.trim();
    if (!target) { $("target").focus(); return; }

    // Reiniciar estado y UI
    state.findings = []; state.findingEls.clear();
    state.verdict = null; state.signals = null;
    $("findings").innerHTML = "";
    $("verdict").hidden = true;
    $("log").innerHTML = "";
    $("aiOutput").hidden = true;
    updateCounts();
    setGauge(0, "—", true);
    $("reactorState").textContent = "INICIANDO";

    const checks = Array.from(document.querySelectorAll("#checkChips input:checked")).map((i) => i.value);
    const params = new URLSearchParams({ target, authorized: "1", checks: checks.join(",") });

    setStatus("running", "ESCANEANDO");
    $("scanBtn").disabled = true; $("stopBtn").disabled = false;
    $("exportBtn").disabled = true; $("aiBtn").disabled = true;
    logLine("Conectando con el motor de auditoría…", "t");

    const src = new EventSource("/api/scan?" + params.toString());
    state.source = src;
    src.onmessage = (e) => {
      try { handleEvent(JSON.parse(e.data)); } catch (_) {}
    };
    src.onerror = () => {
      // EventSource cierra solo al terminar el stream; tratamos como fin.
      finishScan();
    };
  }

  function finishScan() {
    if (state.source) { state.source.close(); state.source = null; }
    setStatus("done", "COMPLETO");
    setGauge(state.score, state.grade, false);
    $("scanBtn").disabled = false; $("stopBtn").disabled = true;
    $("exportBtn").disabled = state.findings.length === 0;
    $("aiBtn").disabled = state.findings.length === 0;
  }

  function stopScan() {
    if (state.source) { state.source.close(); state.source = null; }
    setStatus("idle", "DETENIDO");
    logLine("Escaneo detenido por el usuario.", "warn");
    $("scanBtn").disabled = false; $("stopBtn").disabled = true;
  }

  // ---------------------------------------------------------------------------
  // Filtros
  function setFilter(sev) {
    document.querySelectorAll(".filter").forEach((b) => b.classList.toggle("active", b.dataset.filter === sev));
    document.querySelectorAll(".finding").forEach((el) => {
      el.style.display = (sev === "all" || el.dataset.sev === sev) ? "" : "none";
    });
  }

  // ---------------------------------------------------------------------------
  // Exportar
  function exportJson() {
    const data = {
      target: state.target, grade: state.grade, score: state.score,
      counts: state.counts, verdict: state.verdict, signals: state.signals,
      findings: state.findings.map((f) => ({
        severity: f.severity, title: f.title, category: f.category,
        description: f.description, evidence: f.evidence, remediation: f.remediation,
      })),
      generated_at: new Date().toISOString(),
    };
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `auditoria-${(state.target && state.target.host) || "objetivo"}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  // ---------------------------------------------------------------------------
  // Panel de IA (opcional)
  function onProviderChange() {
    const opt = $("aiProvider").selectedOptions[0];
    const isCompatible = $("aiProvider").value === "compatible";
    $("aiBaseUrlField").hidden = !isCompatible;
    if (opt.dataset.model) $("aiModel").value = opt.dataset.model;
  }

  async function interpretWithAI() {
    const provider = $("aiProvider").value;
    const api_key = $("aiKey").value.trim();
    const model = $("aiModel").value.trim();
    const base_url = $("aiBaseUrl").value.trim();
    const out = $("aiOutput");

    if (!api_key) { out.hidden = false; out.className = "ai-output err"; out.textContent = "Introduce tu API key para usar la interpretación con IA."; return; }

    const scan_data = {
      target: state.target, grade: state.grade, score: state.score,
      verdict: state.verdict, signals: state.signals,
      findings: state.findings.map((f) => ({
        severity: f.severity, title: f.title, category: f.category,
        description: f.description, evidence: f.evidence, remediation: f.remediation,
      })),
    };

    out.hidden = false; out.className = "ai-output";
    out.innerHTML = '<span class="ai-loading">Consultando al modelo…</span>';
    $("aiBtn").disabled = true;

    try {
      const r = await fetch("/api/interpret", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ provider, api_key, model, base_url, scan_data }),
      });
      const data = await r.json();
      if (data.ok) { out.className = "ai-output"; out.textContent = data.text; }
      else { out.className = "ai-output err"; out.textContent = data.error || "No se pudo interpretar."; }
    } catch (e) {
      out.className = "ai-output err";
      out.textContent = "No se pudo conectar con el servidor local.";
    } finally {
      $("aiBtn").disabled = false;
    }
  }

  // ---------------------------------------------------------------------------
  // Arranque
  function init() {
    drawTicks();
    setGauge(0, "—", false);
    setStatus("idle", "EN ESPERA");

    $("scanBtn").addEventListener("click", startScan);
    $("stopBtn").addEventListener("click", stopScan);
    $("exportBtn").addEventListener("click", exportJson);
    $("target").addEventListener("keydown", (e) => { if (e.key === "Enter") startScan(); });
    document.querySelectorAll(".filter").forEach((b) => b.addEventListener("click", () => setFilter(b.dataset.filter)));

    $("aiProvider").addEventListener("change", onProviderChange);
    $("aiBtn").addEventListener("click", interpretWithAI);
    onProviderChange();
  }

  document.addEventListener("DOMContentLoaded", init);
})();

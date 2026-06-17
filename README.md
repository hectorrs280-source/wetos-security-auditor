# Wetos Security Auditor · v2.0

Herramienta de **auto-auditoría de seguridad** para tu propio servidor, VPS o
página web. Pensada para programadores junior y para quienes despliegan sus apps
con ayuda de IA y no saben por dónde empezar a protegerse.

Tiene una interfaz visual estilo "panel de control" (HUD): escribes tu dominio o
IP, eliges qué revisar, y obtienes una **calificación de A a F**, una lista de
hallazgos con su solución, y un **veredicto interpretado** que te dice qué es
urgente y qué es ruido o falso positivo.

> **Filosofía:** es una herramienta **defensiva y no destructiva**. Detecta y
> verifica, pero **no ataca**: no hace fuerza bruta real, no inyecta payloads
> destructivos, no modifica ni borra datos.

---

## Qué revisa

**Configuración y exposición**
- Puertos de red abiertos y servicios riesgosos.
- Cabeceras de seguridad, fingerprint del servidor y flags de cookies.
- Métodos HTTP peligrosos, CORS y listado de directorios.
- Archivos sensibles accesibles (`.env`, `.git`…) y claves filtradas en el frontend.
- Certificado TLS, protocolos viejos y redirección HTTP→HTTPS.
- Fugas por modo debug (debugger de Flask, trazas de error).

**Control de acceso y autenticación** *(novedad v2.0)*
- **Rutas sensibles accesibles sin login** (Broken Access Control): toca puertas
  comunes de API/admin sin credenciales y avisa si devuelven datos reales.
- **Higiene del login**: HTTPS, token CSRF, cookies seguras.
- **Prueba controlada de rate limiting**: máximo 5 intentos con un usuario falso
  (`*.invalid`) para confirmar que tu defensa contra fuerza bruta responde. No es
  fuerza bruta: no puede bloquear cuentas reales.

**Capa de interpretación** *(novedad v2.0)*
- Detecta si hay un **CDN/proxy/WAF** delante (Cloudflare, Akamai, Fastly,
  Sucuri, CloudFront y más) por cabeceras genéricas, no por una sola marca.
- Marca **falsos positivos** típicos (p. ej. escanear por IP da error de
  certificado y cabeceras "faltantes" que por el dominio sí existen).
- Detecta **origen accesible directamente** (posible bypass del CDN): el error
  más común y peligroso al desplegar detrás de Cloudflare.
- Avisa sobre **protección DDoS / escudo**: detecta si hay un CDN/WAF delante del
  sitio (que da protección contra ataques de saturación). Si no lo hay, avisa
  para que lo confirmes con tu hosting — sin afirmar de forma tajante que estás
  desprotegido, porque eso no se puede saber con certeza solo escaneando.
- Da un **veredicto priorizado**: qué atender primero y qué ignorar.

**Interpretación con IA (opcional)** *(novedad v2.0)*
- Si quieres, conecta **tu propia API key** para una explicación más rica.
- Multi-proveedor: **Anthropic (Claude)**, OpenAI, DeepSeek, o cualquier servicio
  **compatible con OpenAI** (Kimi, Qwen…) indicando su URL base.
- La key **no se guarda en disco ni en el repositorio**: se usa solo para la
  llamada y se descarta.

---

## Qué NO cubre (con honestidad)

Ninguna herramienta automática reemplaza una auditoría humana. Esta herramienta
**no** detecta fallos de **lógica de negocio**, IDOR profundo entre cuentas,
condiciones de carrera, ni exploits encadenados. Para eso se necesita revisión
manual y, en su caso, un modo autenticado (previsto para una versión futura).

Posiciónala como lo que es: un **chequeo de configuración, exposición y control
de acceso** que saca tu proyecto del rango frágil donde un atacante lo liquida.

---

## Cómo ejecutarlo (Windows + VS Code)

1. Descarga y descomprime la carpeta `wetos-security-auditor` (clic derecho →
   "Extraer todo"). **Conserva la estructura de carpetas**; no muevas los archivos.
2. Ábrela en VS Code (Archivo → Abrir carpeta).
3. Abre la terminal integrada (Terminal → Nueva terminal) y crea el entorno
   virtual con Python 3.11 (o 3.10/3.12):
   ```
   py -3.11 -m venv venv
   venv\Scripts\activate
   ```
   En Linux/Mac: `python3 -m venv venv && source venv/bin/activate`
4. Instala las dependencias:
   ```
   pip install -r requirements.txt
   ```
5. Arranca:
   ```
   python app.py
   ```
6. Abre **http://127.0.0.1:5000** en tu navegador.

Para detener: en la terminal, `Ctrl + C`.

---

## Cómo usarlo

1. Marca la casilla de **autorización** (solo audita lo tuyo o con permiso escrito).
2. Escribe el **objetivo**: tu dominio (`cmms.tudominio.com`) o una IP.
   - **Dominio** → auditoría completa (lo que ve un atacante real, incluido tu CDN).
   - **IP** → revisa tu servidor de origen directo (útil para detectar exposición).
3. Elige los módulos y pulsa **Iniciar escaneo**.
4. Lee el **veredicto** arriba, revisa los **hallazgos** y, si quieres, usa la
   **interpretación con IA**.
5. **Exportar** guarda el reporte en JSON.

### Sobre el modelo de IA
La herramienta **no fija** un modelo concreto porque las versiones cambian seguido.
Escribe en el campo "Modelo" el nombre vigente de tu proveedor (consulta su
documentación oficial). Recomendado: un modelo de razonamiento de gama alta.

---

## Estructura del proyecto

```
wetos-security-auditor/
├── app.py                      # servidor Flask (UI + /api/scan + /api/interpret)
├── requirements.txt
├── README.md
├── auditor/
│   ├── __init__.py
│   ├── core.py                 # Severity, Finding, Target, AuditContext, helpers
│   ├── engine.py               # orquesta los chequeos + interpretación (SSE)
│   ├── interpret.py            # capa de interpretación (CDN, falsos positivos, veredicto)
│   ├── ai_advisor.py           # capa de IA opcional, multi-proveedor
│   └── checks/
│       ├── __init__.py         # REGISTRY de chequeos
│       ├── network.py
│       ├── headers.py
│       ├── methods.py
│       ├── exposure.py
│       ├── transport.py
│       ├── appsec.py           # debug + login + rate limiting
│       └── access_control.py   # rutas sensibles sin autenticación
├── templates/
│   └── index.html              # interfaz HUD
└── static/
    ├── style.css
    └── app.js
```

### Agregar tu propio chequeo
Crea `auditor/checks/mi_check.py` con una función `run(ctx) -> list[Finding]` y
regístralo en `auditor/checks/__init__.py`. El motor y la interfaz lo recogen solos.

---

## Aviso

Uso **autorizado únicamente**. Audita exclusivamente sistemas de tu propiedad o
para los que tengas permiso explícito por escrito. El autor no se hace responsable
del uso indebido de esta herramienta.

Licencia: MIT.

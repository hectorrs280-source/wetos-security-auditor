"""
checks/__init__.py
==================
Registro central de chequeos. Para agregar uno nuevo: crea tu módulo con una
función `run(ctx) -> list[Finding]` y añádelo a la lista REGISTRY. El motor y la
interfaz lo recogerán automáticamente. (Arquitectura abierta a extensión.)
"""

from . import (network, headers, methods, exposure, transport, appsec,
               access_control)

# (clave, etiqueta visible, descripción corta, función)
REGISTRY = [
    ("network",        "Puertos de red",          "Escaneo TCP de puertos comunes y servicios riesgosos.", network.run),
    ("headers",        "Cabeceras y cookies",     "Cabeceras de seguridad, fingerprint y flags de cookies.", headers.run),
    ("methods",        "Métodos, CORS, listados", "Métodos peligrosos, CORS y listado de directorios.", methods.run),
    ("exposure",       "Archivos y claves",       "Archivos sensibles y secretos filtrados en el frontend.", exposure.run),
    ("transport",      "TLS / Certificado",       "Validez del certificado, protocolos viejos y redirección.", transport.run),
    ("appsec",         "Debug y login",           "Fugas por modo debug, higiene y rate limiting del login.", appsec.run),
    ("access_control", "Control de acceso",       "Rutas sensibles accesibles sin autenticación (Broken Access Control).", access_control.run),
]


def get_check(key):
    for k, label, desc, fn in REGISTRY:
        if k == key:
            return (k, label, desc, fn)
    return None

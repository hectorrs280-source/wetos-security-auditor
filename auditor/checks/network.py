"""
checks/network.py
=================
Escaneo de puertos TCP comunes.

Hace una conexión TCP simple (no destructiva) a una lista curada de puertos.
Si el puerto acepta la conexión, lo reporta. Algunos servicios NO deberían
estar expuestos a internet (bases de datos, Redis, Docker API...), y eso es lo
que más nos interesa marcar.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from ..core import Finding, Severity, tcp_port_open

# Puerto -> (nombre del servicio, gravedad si está abierto a internet, nota)
COMMON_PORTS = {
    21:    ("FTP", Severity.MEDIUM, "FTP suele viajar sin cifrar."),
    22:    ("SSH", Severity.INFO, "Normal en un VPS; protégelo con llaves y fail2ban."),
    23:    ("Telnet", Severity.HIGH, "Telnet no cifra nada. No debería estar abierto."),
    25:    ("SMTP", Severity.LOW, "Servidor de correo."),
    80:    ("HTTP", Severity.INFO, "Web sin cifrar; debe redirigir a HTTPS."),
    110:   ("POP3", Severity.LOW, "Correo entrante."),
    143:   ("IMAP", Severity.LOW, "Correo entrante."),
    443:   ("HTTPS", Severity.INFO, "Web cifrada (correcto)."),
    445:   ("SMB", Severity.HIGH, "Compartir archivos Windows; peligroso si está expuesto."),
    1433:  ("MSSQL", Severity.HIGH, "Base de datos SQL Server expuesta."),
    2375:  ("Docker API", Severity.CRITICAL, "API de Docker sin TLS = control total del host."),
    2376:  ("Docker API (TLS)", Severity.HIGH, "API de Docker expuesta."),
    3306:  ("MySQL/MariaDB", Severity.HIGH, "La base de datos no debería ser pública."),
    3389:  ("RDP", Severity.HIGH, "Escritorio remoto de Windows expuesto."),
    5432:  ("PostgreSQL", Severity.HIGH, "Tu base de datos NO debe ser accesible desde internet."),
    5601:  ("Kibana", Severity.HIGH, "Panel de Kibana expuesto."),
    5900:  ("VNC", Severity.HIGH, "Escritorio remoto expuesto."),
    6379:  ("Redis", Severity.CRITICAL, "Redis suele venir sin contraseña; expuesto es crítico."),
    8000:  ("HTTP alternativo", Severity.LOW, "Posible app de desarrollo expuesta."),
    8080:  ("HTTP alternativo", Severity.LOW, "Proxy o app secundaria."),
    8443:  ("HTTPS alternativo", Severity.LOW, "Servicio HTTPS secundario."),
    9000:  ("PHP-FPM/Portainer", Severity.MEDIUM, "Panel o backend expuesto."),
    9200:  ("Elasticsearch", Severity.HIGH, "Elasticsearch sin auth = fuga de datos."),
    11211: ("Memcached", Severity.HIGH, "Memcached expuesto se usa para amplificar ataques."),
    27017: ("MongoDB", Severity.HIGH, "Mongo expuesto y sin auth filtra toda la base."),
}


def run(ctx) -> list[Finding]:
    host = ctx.target.host
    ports = list(COMMON_PORTS.keys())
    findings: list[Finding] = []

    # Escaneamos en paralelo para que sea rápido, pero con un límite de hilos.
    open_ports = []
    with ThreadPoolExecutor(max_workers=20) as pool:
        results = pool.map(lambda p: (p, tcp_port_open(host, p, timeout=1.5)), ports)
        for port, is_open in results:
            if is_open:
                open_ports.append(port)

    if not open_ports:
        findings.append(Finding(
            title="No se detectaron puertos comunes abiertos",
            severity=Severity.INFO,
            category="Red / Puertos",
            description="Ninguno de los puertos comunes respondió. Puede que un "
                        "firewall esté filtrando, lo cual es buena señal.",
            evidence=f"Host: {host}",
            remediation="Sin acción. Mantén cerrado todo lo que no uses.",
        ))
        return findings

    for port in sorted(open_ports):
        service, severity, note = COMMON_PORTS[port]
        findings.append(Finding(
            title=f"Puerto {port} abierto ({service})",
            severity=severity,
            category="Red / Puertos",
            description=note,
            evidence=f"{host}:{port} acepta conexiones TCP.",
            remediation=_remediation_for(port, service),
        ))
    return findings


def _remediation_for(port: int, service: str) -> str:
    db_like = {3306, 5432, 1433, 27017, 6379, 9200, 11211, 5601}
    if port in db_like:
        return (
            f"{service} no debe escuchar en la IP pública. Haz que solo escuche "
            f"en 127.0.0.1 (o en una red privada) y bloquea el puerto {port} en el "
            f"firewall (en Ubuntu: `sudo ufw deny {port}`). Tu app se conecta por "
            f"localhost, así que no perderás funcionalidad."
        )
    if port in (2375, 2376):
        return ("Nunca expongas la API de Docker a internet. Cierra el puerto en el "
                "firewall y administra Docker solo por SSH.")
    if port == 23:
        return "Desactiva Telnet y usa SSH. `sudo systemctl disable --now inetd` o similar."
    if port == 22:
        return ("Está bien tener SSH, pero usa autenticación por llave (sin contraseña), "
                "cambia el puerto por defecto si quieres reducir ruido y considera fail2ban.")
    return f"Cierra el puerto {port} con el firewall si este servicio no es necesario."

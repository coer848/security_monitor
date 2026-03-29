#!/usr/bin/env python3
"""
security_monitor.py — System Security Monitor
Autor: Gabo | github.com/coer848
Descripción: Analiza el sistema en busca de indicadores de compromiso (IoC).
             Monitorea procesos, puertos, conexiones y recursos del sistema.
"""

import psutil
import socket
import json
import argparse
import platform
from datetime import datetime

# ─── Colores ANSI ─────────────────────────────────────────────────────────────
class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    GRAY    = "\033[90m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"

BANNER = f"""
{C.CYAN}{C.BOLD}
 ███████╗███████╗ ██████╗    ███╗   ███╗ ██████╗ ███╗   ██╗
 ██╔════╝██╔════╝██╔════╝    ████╗ ████║██╔═══██╗████╗  ██║
 ███████╗█████╗  ██║         ██╔████╔██║██║   ██║██╔██╗ ██║
 ╚════██║██╔══╝  ██║         ██║╚██╔╝██║██║   ██║██║╚██╗██║
 ███████║███████╗╚██████╗    ██║ ╚═╝ ██║╚██████╔╝██║ ╚████║
 ╚══════╝╚══════╝ ╚═════╝    ╚═╝     ╚═╝ ╚═════╝ ╚═╝  ╚═══╝
{C.RESET}{C.GRAY}         System Security Monitor v1.0  |  github.com/coer848{C.RESET}
"""

# ─── Procesos considerados sospechosos ────────────────────────────────────────
# Esta lista es un punto de partida — puedes expandirla según el contexto
SUSPICIOUS_PROCESS_NAMES = [
    "netcat", "nc", "ncat",          # herramientas de red usadas en backdoors
    "nmap",                           # escáner de red
    "wireshark", "tcpdump",           # sniffers de paquetes
    "mimikatz",                       # robo de credenciales Windows
    "meterpreter",                    # payload de Metasploit
    "powersploit",                    # framework de ataque PowerShell
    "cryptominer", "xmrig", "minerd", # mineros de criptomonedas
    "hydra", "medusa",                # fuerza bruta
    "sqlmap",                         # inyección SQL
]

# Puertos que normalmente NO deberían estar abiertos en un equipo estándar
SUSPICIOUS_PORTS = {
    4444: "Metasploit default",
    1337: "Common backdoor",
    6666: "IRC/Backdoor",
    6667: "IRC",
    31337: "Back Orifice",
    12345: "NetBus",
    9999: "Common RAT",
    8888: "Alt HTTP / Jupyter sin auth",
    2222: "Alt SSH",
}

alerts = []  # Lista global donde acumulamos todas las alertas

# ─── Helpers ──────────────────────────────────────────────────────────────────
def section(title: str):
    print(f"\n  {C.BOLD}{C.BLUE}{'─' * 55}{C.RESET}")
    print(f"  {C.BOLD}{C.WHITE}  {title}{C.RESET}")
    print(f"  {C.BLUE}{'─' * 55}{C.RESET}")

def alert(level: str, msg: str):
    """Registra y muestra una alerta. level: 'HIGH', 'MEDIUM', 'LOW'"""
    colors = {"HIGH": C.RED, "MEDIUM": C.YELLOW, "LOW": C.CYAN}
    color  = colors.get(level, C.WHITE)
    print(f"  {color}[{level}]{C.RESET} {msg}")
    alerts.append({"level": level, "message": msg, "time": datetime.now().isoformat()})

def ok(msg: str):
    print(f"  {C.GREEN}[OK]{C.RESET}    {C.GRAY}{msg}{C.RESET}")

def info(msg: str):
    print(f"  {C.CYAN}[INFO]{C.RESET}  {msg}")

# ─── Módulo 1: Información del sistema ───────────────────────────────────────
def check_system_info():
    section("SYSTEM INFO")
    info(f"Host     : {socket.gethostname()}")
    info(f"OS       : {platform.system()} {platform.release()} ({platform.machine()})")
    info(f"Python   : {platform.python_version()}")
    info(f"Scan     : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

# ─── Módulo 2: Recursos del sistema ──────────────────────────────────────────
def check_resources():
    """
    Revisa CPU y RAM. Si el uso es excesivo, puede indicar:
    - Un cryptominer corriendo en background
    - Un proceso malicioso consumiendo recursos
    """
    section("RESOURCE USAGE")

    cpu = psutil.cpu_percent(interval=1)   # Mide CPU durante 1 segundo
    ram = psutil.virtual_memory()

    # CPU
    if cpu > 85:
        alert("HIGH",   f"CPU usage: {cpu}% — posible cryptominer o proceso fuera de control")
    elif cpu > 60:
        alert("MEDIUM", f"CPU usage: {cpu}% — uso elevado, revisar procesos")
    else:
        ok(f"CPU usage: {cpu}%")

    # RAM
    ram_pct = ram.percent
    if ram_pct > 90:
        alert("HIGH",   f"RAM usage: {ram_pct}% ({ram.used // 1024**2}MB / {ram.total // 1024**2}MB)")
    elif ram_pct > 75:
        alert("MEDIUM", f"RAM usage: {ram_pct}%")
    else:
        ok(f"RAM usage: {ram_pct}% ({ram.used // 1024**2}MB / {ram.total // 1024**2}MB)")

# ─── Módulo 3: Procesos sospechosos ──────────────────────────────────────────
def check_processes():
    """
    Itera todos los procesos activos y busca nombres que coincidan
    con herramientas de hacking conocidas.
    psutil.process_iter() devuelve un iterador de objetos Process.
    """
    section("PROCESS SCAN")

    found_suspicious = False
    high_cpu_procs   = []

    for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'username']):
        try:
            name     = proc.info['name'].lower() if proc.info['name'] else ""
            pid      = proc.info['pid']
            cpu      = proc.info['cpu_percent'] or 0
            username = proc.info['username'] or "unknown"

            # Chequeo por nombre sospechoso
            for sus in SUSPICIOUS_PROCESS_NAMES:
                if sus in name:
                    alert("HIGH", f"Proceso sospechoso: '{name}' (PID {pid}) — usuario: {username}")
                    found_suspicious = True
                    break

            # Chequeo por alto consumo de CPU individual
            if cpu > 70:
                high_cpu_procs.append((name, pid, cpu, username))

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            # Algunos procesos del sistema no son accesibles — es normal
            continue

    if high_cpu_procs:
        for name, pid, cpu, user in high_cpu_procs:
            alert("MEDIUM", f"Alto CPU: '{name}' (PID {pid}) = {cpu}% — usuario: {user}")

    if not found_suspicious:
        ok("No se encontraron procesos sospechosos conocidos")

# ─── Módulo 4: Puertos y conexiones ──────────────────────────────────────────
def check_network():
    """
    Revisa conexiones de red activas y puertos en escucha (LISTEN).
    Un puerto abierto inesperado puede ser una backdoor o un servicio mal configurado.
    
    psutil.net_connections() devuelve todas las conexiones TCP/UDP del sistema.
    """
    section("NETWORK CONNECTIONS")

    try:
        connections = psutil.net_connections(kind='inet')  # IPv4 + IPv6
    except psutil.AccessDenied:
        alert("LOW", "Acceso denegado para leer conexiones — ejecuta como administrador/root para análisis completo")
        return

    listening_ports = set()
    established     = []

    for conn in connections:
        # LISTEN = puerto abierto esperando conexiones
        if conn.status == 'LISTEN' and conn.laddr:
            port = conn.laddr.port
            listening_ports.add(port)

            if port in SUSPICIOUS_PORTS:
                alert("HIGH", f"Puerto sospechoso en escucha: {port} — {SUSPICIOUS_PORTS[port]}")

        # ESTABLISHED = conexión activa en este momento
        elif conn.status == 'ESTABLISHED' and conn.raddr:
            established.append(conn)

    info(f"Puertos en escucha: {len(listening_ports)}")
    info(f"Conexiones activas: {len(established)}")

    # Mostrar conexiones establecidas
    if established:
        print(f"\n  {C.GRAY}  {'IP Remota':<22} {'Puerto':>6}  {'PID':>6}{C.RESET}")
        print(f"  {C.GRAY}  {'─'*22} {'─'*6}  {'─'*6}{C.RESET}")
        for conn in established[:15]:  # Máximo 15 para no saturar la pantalla
            pid  = conn.pid or 0
            rip  = conn.raddr.ip
            rport= conn.raddr.port
            print(f"  {C.WHITE}  {rip:<22} {rport:>6}  {pid:>6}{C.RESET}")
        if len(established) > 15:
            info(f"... y {len(established) - 15} conexiones más")

    if not any(p in listening_ports for p in SUSPICIOUS_PORTS):
        ok("No se detectaron puertos sospechosos en escucha")

# ─── Módulo 5: Usuarios logueados ────────────────────────────────────────────
def check_users():
    """
    Lista usuarios con sesión activa en el sistema.
    Múltiples sesiones o usuarios desconocidos pueden indicar acceso no autorizado.
    """
    section("ACTIVE USERS")

    try:
        users = psutil.users()
        if not users:
            ok("No hay usuarios con sesión activa detectados")
            return

        for user in users:
            login_time = datetime.fromtimestamp(user.started).strftime('%Y-%m-%d %H:%M')
            info(f"Usuario: {C.WHITE}{user.name}{C.RESET}  |  Terminal: {user.terminal or 'N/A'}  |  Desde: {login_time}  |  Host: {user.host or 'local'}")

        if len(users) > 3:
            alert("MEDIUM", f"Múltiples sesiones activas: {len(users)} usuarios")

    except Exception as e:
        alert("LOW", f"No se pudo obtener usuarios: {e}")

# ─── Módulo 6: Resumen y reporte ─────────────────────────────────────────────
def print_summary():
    section("SUMMARY")

    high   = sum(1 for a in alerts if a["level"] == "HIGH")
    medium = sum(1 for a in alerts if a["level"] == "MEDIUM")
    low    = sum(1 for a in alerts if a["level"] == "LOW")

    print(f"\n  {C.RED}[HIGH]   {high} alerta(s){C.RESET}")
    print(f"  {C.YELLOW}[MEDIUM] {medium} alerta(s){C.RESET}")
    print(f"  {C.CYAN}[LOW]    {low} alerta(s){C.RESET}")

    if high == 0 and medium == 0:
        print(f"\n  {C.GREEN}{C.BOLD}  Sistema aparentemente limpio.{C.RESET}")
    elif high > 0:
        print(f"\n  {C.RED}{C.BOLD}  Atención requerida — se encontraron alertas de nivel HIGH.{C.RESET}")
    else:
        print(f"\n  {C.YELLOW}  Revisa las alertas MEDIUM antes de descartar.{C.RESET}")

def save_report(filename: str = None):
    if not filename:
        ts       = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"sec_report_{socket.gethostname()}_{ts}.json"

    report = {
        "host":      socket.gethostname(),
        "os":        f"{platform.system()} {platform.release()}",
        "scan_date": datetime.now().isoformat(),
        "alerts":    alerts,
        "summary": {
            "HIGH":   sum(1 for a in alerts if a["level"] == "HIGH"),
            "MEDIUM": sum(1 for a in alerts if a["level"] == "MEDIUM"),
            "LOW":    sum(1 for a in alerts if a["level"] == "LOW"),
        }
    }

    with open(filename, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    return filename

# ─── Entry point ──────────────────────────────────────────────────────────────
def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="Security Monitor — análisis de indicadores de compromiso",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--save",    action="store_true", help="Exportar reporte a JSON")
    parser.add_argument("--output",  type=str, default=None, help="Nombre del archivo de reporte")
    parser.add_argument("--no-net",  action="store_true", help="Omitir análisis de red")
    parser.add_argument("--no-proc", action="store_true", help="Omitir análisis de procesos")
    args = parser.parse_args()

    # Ejecutar módulos de análisis
    check_system_info()
    check_resources()

    if not args.no_proc:
        check_processes()

    if not args.no_net:
        check_network()

    check_users()
    print_summary()

    if args.save:
        filename = save_report(args.output)
        print(f"\n  {C.CYAN}[*] Reporte guardado: {filename}{C.RESET}")

    print()

if __name__ == "__main__":
    main()

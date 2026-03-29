# 🔒 security_monitor — System Security Monitor

> Analiza tu sistema en busca de indicadores de compromiso (IoC) en tiempo real.

![Python](https://img.shields.io/badge/Python-3.8+-cyan?style=flat-square&logo=python)
![License](https://img.shields.io/badge/License-MIT-gray?style=flat-square)
![Category](https://img.shields.io/badge/Category-Blue_Team-blue?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgray?style=flat-square)

---

## ¿Qué hace?

`security_monitor` realiza un análisis rápido del sistema local para detectar señales de compromiso:

- 🔴 **Procesos sospechosos** — detecta herramientas de hacking activas (netcat, mimikatz, xmrig, etc.)
- 🌐 **Puertos y conexiones** — identifica puertos asociados a backdoors y RATs conocidos
- ⚡ **Recursos del sistema** — detecta uso anómalo de CPU/RAM (posible cryptominer)
- 👤 **Usuarios activos** — lista sesiones y detecta accesos múltiples inusuales
- 📄 **Reporte JSON** — exporta todos los hallazgos con timestamp

```
  [HIGH]   Proceso sospechoso: 'ncat' (PID 4821) — usuario: root
  [HIGH]   Puerto sospechoso en escucha: 4444 — Metasploit default
  [MEDIUM] Alto CPU: 'xmrig' (PID 3910) = 92% — usuario: ubuntu
  [OK]     RAM usage: 42% (3412MB / 8192MB)
```

---

## Instalación

```bash
git clone https://github.com/coer848/security_monitor.git
cd security_monitor

pip install psutil
```

---

## Uso

```bash
# Análisis completo
python security_monitor.py

# Exportar reporte JSON
python security_monitor.py --save

# Solo recursos y usuarios (sin red ni procesos)
python security_monitor.py --no-net --no-proc

# Reporte con nombre personalizado
python security_monitor.py --save --output reporte_servidor.json
```

> ⚠️ En Linux/macOS se recomienda ejecutar con `sudo` para análisis completo de conexiones de red.

---

## Módulos

| Módulo | Descripción |
|--------|-------------|
| System Info | Hostname, OS, arquitectura |
| Resource Usage | CPU y RAM con umbrales de alerta |
| Process Scan | Búsqueda de procesos maliciosos conocidos |
| Network Connections | Puertos en escucha y conexiones activas |
| Active Users | Sesiones activas en el sistema |

---

## Niveles de alerta

| Nivel | Color | Significado |
|-------|-------|-------------|
| `HIGH` | 🔴 Rojo | Acción inmediata requerida |
| `MEDIUM` | 🟡 Amarillo | Revisar y evaluar |
| `LOW` | 🔵 Cyan | Informativo / limitación de permisos |

---

## Ejemplo de reporte JSON

```json
{
  "host": "DESKTOP-ABC123",
  "os": "Windows 11",
  "scan_date": "2026-03-28T21:00:00",
  "alerts": [
    {
      "level": "HIGH",
      "message": "Puerto sospechoso en escucha: 4444 — Metasploit default",
      "time": "2026-03-28T21:00:01"
    }
  ],
  "summary": { "HIGH": 1, "MEDIUM": 0, "LOW": 0 }
}
```

---

## ⚠️ Aviso legal

Herramienta de **Blue Team** para uso defensivo y educativo.  
Úsala únicamente en sistemas de tu propiedad o con autorización explícita.

---

## Autor

**Gabo** — Técnico en Programación de Software (SENA) · Redes de Telecomunicaciones (UNIMINUTO)  
Intereses: ciberseguridad, automatización, herramientas CLI.

---

*"The best offense is a good defense."*

# WebRecon

Herramienta automatizada de reconocimiento web (pasivo + activo + vulnerabilidades) para Kali Linux.

## Requisitos

- Python 3.11+
- Kali Linux (herramientas preinstaladas)
- Entorno virtual: `python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt`

## Instalacion

```bash
git clone <repo>
cd webrecon
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
chmod +x webrecon.py
```

## Uso

```bash
# Recon completo (pasivo + tech_recon + activo + vuln)
./webrecon.py -t example.com -a

# Solo pasivo
./webrecon.py -t example.com --passive

# Solo tecnologias
./webrecon.py -t example.com --tech-recon

# Solo activo
./webrecon.py -t example.com --active

# Solo vulnerabilidades
./webrecon.py -t example.com --vuln

# Multi-dominio
./webrecon.py -f targets.txt -a

# Modo seguro (solo nivel 1 de vulns)
./webrecon.py -t example.com -a --safe

# Salida detallada
./webrecon.py -t example.com -a -v

# Reportes especificos
./webrecon.py -t example.com -a -o json html
```

## Fases

| Fase | Descripcion | Herramientas |
|------|------------|--------------|
| passive | OSINT, DNS, subdominios, emails, WHOIS | dnsrecon, dig, subfinder, amass, theHarvester, whois |
| tech_recon | Fingerprinting de tecnologias web | whatweb, curl, openssl, patrones propios |
| active | Puertos, directorios, SSL, parametros | nmap, masscan, gobuster, ffuf, sslscan |
| vuln_scan | Escaneo de vulnerabilidades (3 niveles) | nmap vuln, nikto, nuclei, wpscan, sqlmap, searchsploit |

## Estructura

```
webrecon/
  webrecon.py        # Entry point
  config.yaml        # Configuracion global
  lib/passive/       # Reconocimiento pasivo
  lib/tech_recon/    # Fingerprinting tecnologias
  lib/active/        # Reconocimiento activo
  lib/vuln_scan/     # Vulnerabilidades
  lib/output/        # Reportes JSON, HTML, TXT
  output/            # Resultados organizados por dominio
```

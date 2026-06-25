import os
from datetime import datetime

from lib.utils.helpers import ensure_dir, safe_filename


class TXTReport:

    def __init__(self, output_dir: str):
        self.output_dir = output_dir

    def generate(self, target: str, data: dict) -> str:
        safe = safe_filename(target)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        dir_path = ensure_dir(os.path.join(self.output_dir, safe))
        filepath = os.path.join(dir_path, f"webrecon_{timestamp}.txt")

        lines = []
        lines.append("=" * 70)
        lines.append(f"  WebRecon - Reporte de Reconocimiento Web")
        lines.append("=" * 70)
        lines.append(f"  Target:       {target}")
        lines.append(f"  Fecha:        {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("=" * 70)

        if "passive" in data:
            lines.extend(self._format_passive(data["passive"]))
        if "tech_recon" in data:
            lines.extend(self._format_tech(data["tech_recon"]))
        if "active" in data:
            lines.extend(self._format_active(data["active"]))
        if "vuln_scan" in data:
            lines.extend(self._format_vuln(data["vuln_scan"]))

        lines.append("=" * 70)
        lines.append("  Fin del reporte")
        lines.append("=" * 70)

        content = "\n".join(lines)
        with open(filepath, "w") as f:
            f.write(content)

        return filepath

    def _format_passive(self, p: dict) -> list:
        lines = ["", "--- RECONOCIMIENTO PASIVO ---"]
        subs = p.get("subdomains", {}).get("subdomains", [])
        lines.append(f"  Subdominios encontrados: {len(subs)}")
        for s in subs[:20]:
            lines.append(f"    - {s}")
        if len(subs) > 20:
            lines.append(f"    ... y {len(subs) - 20} mas")

        whois = p.get("whois", {})
        if whois.get("registrar"):
            lines.append(f"  Registrar: {whois['registrar']}")
            lines.append(f"  Creacion: {whois.get('creation_date', 'N/A')}")

        emails = p.get("emails", {})
        lines.append(f"  Emails: {emails.get('count', 0)}")
        for e in emails.get("emails", []):
            lines.append(f"    - {e}")

        return lines

    def _format_tech(self, tr: dict) -> list:
        lines = ["", "--- TECNOLOGIAS DETECTADAS ---"]
        for tech in tr.get("technologies", []):
            name = tech.get("name", "")
            version = tech.get("version", "")
            confidence = tech.get("confidence", "")
            version_str = f" v{version}" if version else ""
            lines.append(f"  [{confidence}] {name}{version_str}")
        return lines

    def _format_active(self, a: dict) -> list:
        lines = ["", "--- RECONOCIMIENTO ACTIVO ---"]
        ports = a.get("ports", {}).get("open_ports", [])
        lines.append(f"  Puertos abiertos: {len(ports)}")
        for p in ports[:30]:
            lines.append(f"    {p.get('port')}/{p.get('protocol')}  {p.get('service')} {p.get('product', '')}")

        dirs = a.get("directories", {}).get("directories", [])
        lines.append(f"  Directorios: {len(dirs)}")
        for d in dirs[:20]:
            lines.append(f"    /{d}")
        return lines

    def _format_vuln(self, v: dict) -> list:
        lines = ["", "--- VULNERABILIDADES ---"]
        summary = v.get("summary", {})
        lines.append(f"  Criticas: {summary.get('critical', 0)}")
        lines.append(f"  Altas:    {summary.get('high', 0)}")
        lines.append(f"  Medias:   {summary.get('medium', 0)}")
        lines.append(f"  Bajas:    {summary.get('low', 0)}")

        if v.get("waf", {}).get("detected"):
            lines.append(f"  WAF Detectado: {v['waf']['name']}")

        lines.append("")
        for vuln in v.get("vulnerabilities", []):
            sev = vuln.get("severity", "low").upper()
            name = vuln.get("name", "")
            cve = vuln.get("cve", "")
            cve_str = f" [{cve}]" if cve else ""
            lines.append(f"  [{sev}]{cve_str} {name}")

        if v.get("exploits", []):
            lines.append("")
            lines.append(f"  Exploits relacionados: {len(v['exploits'])}")
            for e in v["exploits"][:10]:
                lines.append(f"    EDB-{e.get('edb_id', 'N/A')} - {e.get('title', '')[:80]}")

        return lines

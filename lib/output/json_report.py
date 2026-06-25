import os
from datetime import datetime

from lib.utils.helpers import save_json, ensure_dir, safe_filename


class JSONReport:

    def __init__(self, output_dir: str):
        self.output_dir = output_dir

    def generate(self, target: str, data: dict) -> str:
        safe = safe_filename(target)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        dir_path = ensure_dir(os.path.join(self.output_dir, safe))
        filepath = os.path.join(dir_path, f"webrecon_{timestamp}.json")

        report = {
            "tool": "webrecon",
            "version": "1.0.0",
            "target": target,
            "timestamp": datetime.now().isoformat(),
            "summary": self._build_summary(data),
            "data": data,
        }

        save_json(filepath, report)
        return filepath

    def _build_summary(self, data: dict) -> dict:
        summary = {
            "passive": {},
            "tech_recon": {},
            "active": {},
            "vuln_scan": {},
        }

        if "passive" in data:
            p = data["passive"]
            summary["passive"]["subdomains"] = len(
                p.get("subdomains", {}).get("subdomains", [])
            )
            summary["passive"]["dns_records"] = sum(
                len(v) for v in p.get("dns", {}).items()
                if isinstance(v, list)
            )
            summary["passive"]["emails"] = p.get("emails", {}).get("count", 0)
            summary["passive"]["urls"] = p.get("urls", {}).get("total", 0)

        if "tech_recon" in data:
            tr = data["tech_recon"]
            summary["tech_recon"]["technologies"] = len(
                tr.get("technologies", [])
            )

        if "active" in data:
            a = data["active"]
            summary["active"]["open_ports"] = a.get("ports", {}).get("total_open", 0)
            summary["active"]["directories"] = a.get("directories", {}).get("total", 0)

        if "vuln_scan" in data:
            v = data["vuln_scan"]
            summary["vuln_scan"]["total_vulnerabilities"] = v.get("total_vulnerabilities", 0)
            summary["vuln_scan"]["total_exploits"] = v.get("total_exploits", 0)
            summary["vuln_scan"]["severity"] = v.get("summary", {})

        return summary

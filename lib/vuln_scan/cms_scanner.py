from lib.utils.helpers import run_cmd


class CMSScanner:

    def __init__(self, target: str, timeout: int = 300):
        self.target = target
        self.timeout = timeout

    def wpscan(self) -> list[dict]:
        vulns = []
        try:
            cmd = ["wpscan", "--url", f"https://{self.target}",
                   "--no-banner", "--format", "json",
                   "--api-token", ""]
            r = run_cmd(cmd, timeout=self.timeout)
            if r.returncode == 0:
                import json
                try:
                    data = json.loads(r.stdout)
                    for v in data.get("vulnerabilities", []):
                        vulns.append({
                            "name": v.get("title", ""),
                            "severity": v.get("severity", "medium"),
                            "cve": v.get("cve", ""),
                            "description": v.get("description", ""),
                            "fixed_in": v.get("fixed_in", ""),
                            "tool": "wpscan",
                        })
                except json.JSONDecodeError:
                    pass
        except Exception:
            pass
        return vulns

    def joomscan(self) -> list[dict]:
        vulns = []
        try:
            cmd = ["joomscan", "-u", self.target, "--json"]
            r = run_cmd(cmd, timeout=self.timeout)
            if r.returncode == 0:
                import json
                try:
                    data = json.loads(r.stdout)
                    for v in data.get("vulnerabilities", []):
                        vulns.append({
                            "name": v.get("name", ""),
                            "severity": v.get("risk", "medium"),
                            "cve": v.get("cve", ""),
                            "description": v.get("description", ""),
                            "tool": "joomscan",
                        })
                except json.JSONDecodeError:
                    pass
        except Exception:
            pass
        return vulns

    def run(self, cms_type: str = "") -> list[dict]:
        vulns = []
        cms_lower = cms_type.lower()
        if cms_lower in ("", "wordpress"):
            wp = self.wpscan()
            vulns.extend(wp)
        if cms_lower in ("", "joomla"):
            jm = self.joomscan()
            vulns.extend(jm)
        return vulns

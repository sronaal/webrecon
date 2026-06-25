import json
import re

from lib.utils.helpers import run_cmd


class NmapVulnScanner:

    def __init__(self, target: str, timeout: int = 600):
        self.target = target
        self.timeout = timeout

    def scan(self) -> list[dict]:
        vulns = []
        try:
            cmd = ["nmap", "-sV", "--script", "vuln", "--script-args",
                   "unsafe=1", self.target, "-oX", "-"]
            r = run_cmd(cmd, timeout=self.timeout)
            if r.returncode == 0:
                vulns = self._parse_nmap_vulns(r.stdout)
        except Exception:
            pass
        return vulns

    def _parse_nmap_vulns(self, xml: str) -> list[dict]:
        vulns = []
        vuln_blocks = re.finditer(
            r'<table class="[^"]*">(.*?)</table>',
            xml, re.DOTALL
        )
        for block in vuln_blocks:
            content = block.group(1)
            title_match = re.search(r'<caption>(.*?)</caption>', content)
            if not title_match:
                continue

            vuln = {
                "name": title_match.group(1).strip(),
                "severity": "medium",
                "cve": "",
                "description": "",
                "port": "",
                "evidence": "",
                "tool": "nmap",
            }

            elem_match = re.search(
                r'<elem key="([^"]*)">([^<]*)</elem>', content
            )
            if elem_match:
                vuln[elem_match.group(1)] = elem_match.group(2)

            state_match = re.search(r'<state>(.*?)</state>', content)
            if state_match:
                state = state_match.group(1).lower()
                if "vulner" in state or "high" in state:
                    vuln["severity"] = "high"
                elif "medium" in state:
                    vuln["severity"] = "medium"
                else:
                    vuln["severity"] = "low"

            cve_match = re.search(r'(CVE-\d{4}-\d+)', content, re.IGNORECASE)
            if cve_match:
                vuln["cve"] = cve_match.group(1).upper()

            vulns.append(vuln)

        return vulns

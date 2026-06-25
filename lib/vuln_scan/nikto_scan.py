import json
import re

from lib.utils.helpers import run_cmd


class NiktoScanner:

    def __init__(self, target: str, timeout: int = 180):
        self.target = target
        self.timeout = timeout

    def scan(self) -> list[dict]:
        vulns = []
        try:
            cmd = ["nikto", "-h", self.target, "-Format", "json",
                   "-nointeractive", "-nolookup"]
            r = run_cmd(cmd, timeout=self.timeout)
            if r.returncode == 0:
                vulns = self._parse_nikto(r.stdout)
        except Exception:
            pass
        return vulns

    def _parse_nikto(self, output: str) -> list[dict]:
        vulns = []
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue
            if line.startswith("{"):
                try:
                    entry = json.loads(line)
                    vulns.append({
                        "name": entry.get("message", ""),
                        "severity": self._map_severity(entry.get("severity", 2)),
                        "description": entry.get("message", ""),
                        "url": entry.get("host", ""),
                        "port": entry.get("port", 443),
                        "evidence": entry.get("method", "") + " " + entry.get("uri", ""),
                        "tool": "nikto",
                    })
                except json.JSONDecodeError:
                    pass
            else:
                match = re.search(
                    r'\+ (OSVDB-\d+|CVE-\d+-\d+):?\s*(.*?)(?=\+ |$)',
                    line
                )
                if match:
                    vulns.append({
                        "name": match.group(2).strip(),
                        "severity": "medium",
                        "id": match.group(1),
                        "evidence": line,
                        "tool": "nikto",
                    })
        return vulns

    def _map_severity(self, level: int) -> str:
        if level >= 3:
            return "high"
        elif level == 2:
            return "medium"
        return "low"

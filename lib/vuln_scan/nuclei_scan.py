import json
import re

from lib.utils.helpers import run_cmd


class NucleiScanner:

    def __init__(self, target: str, timeout: int = 600):
        self.target = target
        self.timeout = timeout

    def scan(self, templates: str = "http") -> list[dict]:
        vulns = []
        try:
            cmd = ["nuclei", "-u", f"https://{self.target}",
                   "-t", templates,
                   "-json", "-silent",
                   "-timeout", "10"]
            r = run_cmd(cmd, timeout=self.timeout)
            if r.returncode == 0:
                for line in r.stdout.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                        vulns.append({
                            "name": entry.get("info", {}).get("name", ""),
                            "severity": entry.get("info", {}).get("severity", "medium"),
                            "cve": ", ".join(entry.get("info", {}).get("classification", {}).get("cve-id", [])),
                            "description": entry.get("info", {}).get("description", ""),
                            "template": entry.get("template", ""),
                            "url": entry.get("matched-at", ""),
                            "tool": "nuclei",
                            "tags": entry.get("info", {}).get("tags", []),
                        })
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass
        return vulns

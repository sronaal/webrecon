import json
import re

from lib.utils.helpers import run_cmd


class SQLMapChecker:

    def __init__(self, target: str, timeout: int = 300):
        self.target = target
        self.timeout = timeout

    def check_urls(self, urls: list[str] = None) -> list[dict]:
        results = []
        targets = urls or [f"https://{self.target}"]

        for url in targets:
            try:
                cmd = ["sqlmap", "-u", url, "--batch", "--smart",
                       "--level", "1", "--risk", "1",
                       "--output-dir", "/dev/null"]
                r = run_cmd(cmd, timeout=self.timeout)
                if r.returncode == 0:
                    output = r.stdout
                    if "parameter" in output.lower() and "vuln" in output.lower():
                        param_match = re.search(
                            r"Parameter: (\w+)", output
                        )
                        vuln_match = re.search(
                            r"Type: (\w+)", output
                        )
                        results.append({
                            "url": url,
                            "tool": "sqlmap",
                            "vulnerable": True,
                            "parameter": param_match.group(1) if param_match else "",
                            "type": vuln_match.group(1) if vuln_match else "",
                            "severity": "critical",
                        })
            except Exception:
                pass

        return results

import re
import json

from lib.utils.helpers import run_cmd


class SearchsploitLookup:

    def __init__(self, timeout: int = 30):
        self.timeout = timeout

    def search(self, term: str) -> list[dict]:
        results = []
        try:
            cmd = ["searchsploit", "-t", term, "--json"]
            r = run_cmd(cmd, timeout=self.timeout)
            if r.returncode == 0:
                try:
                    data = json.loads(r.stdout)
                    for entry in data.get("RESULTS_EXPLOIT", []):
                        results.append({
                            "title": entry.get("Title", ""),
                            "edb_id": entry.get("EDB-ID", ""),
                            "cve": entry.get("CVE", ""),
                            "type": entry.get("Type", ""),
                            "platform": entry.get("Platform", ""),
                            "path": entry.get("Path", ""),
                        })
                except json.JSONDecodeError:
                    pass
        except Exception:
            pass
        return results

    def lookup_tech(self, technologies: list[dict]) -> list[dict]:
        exploits = []
        for tech in technologies:
            name = tech.get("name", "")
            version = tech.get("version", "")
            terms = [name]
            if version:
                terms.append(f"{name} {version}")

            for t in terms:
                found = self.search(t)
                for e in found:
                    e["matched_tech"] = t
                    exploits.append(e)

        seen = set()
        unique = []
        for e in exploits:
            key = e.get("edb_id", "")
            if key and key not in seen:
                seen.add(key)
                unique.append(e)

        return unique

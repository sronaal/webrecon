import json
import re

from lib.utils.helpers import run_cmd


class WhatwebWrapper:

    def __init__(self, target: str, timeout: int = 60):
        self.target = target
        self.timeout = timeout

    def scan(self, aggressive: bool = False) -> list[dict]:
        results = []
        try:
            cmd = ["whatweb", "-a", "3" if aggressive else "1", "--no-errors",
                   "--log-json", "/dev/stdout", self.target]
            r = run_cmd(cmd, timeout=self.timeout)
            if r.returncode == 0 and r.stdout.strip():
                raw = r.stdout.strip()
                if raw.startswith("["):
                    data = json.loads(raw)
                elif raw.startswith("{"):
                    data = [json.loads(raw)]
                else:
                    data = self._parse_text(raw)

                for entry in data if isinstance(data, list) else [data]:
                    for plugin, info in entry.items():
                        if plugin in ("target", "http_status", "ip", "country", "timestamp"):
                            continue
                        version = ""
                        certainty = "medium"
                        if isinstance(info, dict):
                            version = info.get("version", [""])[0] if isinstance(info.get("version"), list) else info.get("version", "")
                            certainty = "high" if info.get("certainty", 50) > 75 else "medium"
                        elif isinstance(info, list):
                            version = info[0] if info else ""
                        results.append({
                            "name": plugin,
                            "version": str(version) if version else "",
                            "source": "whatweb",
                            "confidence": certainty,
                        })
        except Exception:
            pass
        return results

    def _parse_text(self, text: str) -> list[dict]:
        entries = []
        for line in text.splitlines():
            parts = line.split(",")
            entry = {"target": parts[0] if parts else self.target}
            for part in parts[1:]:
                part = part.strip()
                if ":" in part:
                    key, val = part.split(":", 1)
                    entry[key.strip()] = val.strip()
            if len(entry) > 1:
                entries.append(entry)
        return entries

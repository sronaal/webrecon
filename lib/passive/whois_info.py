from lib.utils.helpers import run_cmd


class WhoisLookup:

    def __init__(self, target: str, timeout: int = 30):
        self.target = target
        self.timeout = timeout

    def lookup(self) -> dict:
        result = {
            "registrar": "",
            "creation_date": "",
            "expiration_date": "",
            "name_servers": [],
            "organization": "",
            "country": "",
            "raw_lines": []
        }
        try:
            r = run_cmd(["whois", self.target], timeout=self.timeout)
            if r.returncode == 0:
                result["raw_lines"] = r.stdout.splitlines()
                for line in r.stdout.splitlines():
                    low = line.lower()
                    if "registrar:" in low and not result["registrar"]:
                        result["registrar"] = line.split(":", 1)[1].strip()
                    elif "creation date:" in low and not result["creation_date"]:
                        result["creation_date"] = line.split(":", 1)[1].strip()
                    elif "expiration date:" in low and not result["expiration_date"]:
                        result["expiration_date"] = line.split(":", 1)[1].strip()
                    elif "name server:" in low:
                        ns = line.split(":", 1)[1].strip().lower()
                        if ns not in result["name_servers"]:
                            result["name_servers"].append(ns)
                    elif "orgname:" in low or "org-name:" in low:
                        if not result["organization"]:
                            result["organization"] = line.split(":", 1)[1].strip()
                    elif "country:" in low:
                        if not result["country"]:
                            result["country"] = line.split(":", 1)[1].strip()
        except Exception:
            pass
        return result

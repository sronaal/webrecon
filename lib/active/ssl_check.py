import json
import re

from lib.utils.helpers import run_cmd


class SSLChecker:

    def __init__(self, target: str, port: int = 443, timeout: int = 120):
        self.target = target
        self.port = port
        self.timeout = timeout
        self.results = {
            "certificate": {},
            "protocols": [],
            "vulnerabilities": [],
            "cipher_suites": [],
        }

    def sslscan(self) -> dict:
        result = {"protocols": [], "ciphers": [], "vulns": []}
        try:
            r = run_cmd(
                ["sslscan", "--no-colour", f"{self.target}:{self.port}"],
                timeout=self.timeout
            )
            if r.returncode == 0:
                output = r.stdout

                proto_matches = re.finditer(
                    r'(TLSv1\.[0-3]|SSLv[0-9])\s+(\w+)',
                    output
                )
                for m in proto_matches:
                    result["protocols"].append({
                        "protocol": m.group(1),
                        "status": m.group(2)
                    })

                cipher_matches = re.finditer(
                    r'(\w+-\w+-[\w-]+)\s+(\w+)\s+(\w+)',
                    output
                )
                for m in cipher_matches:
                    result["ciphers"].append({
                        "cipher": m.group(1),
                        "status": m.group(2)
                    })

                if "heartbleed" in output.lower():
                    result["vulns"].append({
                        "name": "Heartbleed",
                        "severity": "high",
                        "cve": "CVE-2014-0160"
                    })
        except Exception:
            pass
        return result

    def testssl(self) -> list[dict]:
        vulns = []
        try:
            result = run_cmd(
                ["testssl.sh", "--quiet", "--jsonfile", "/dev/stdout",
                 f"{self.target}:{self.port}"],
                timeout=self.timeout * 2
            )
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    if line.strip().startswith("{"):
                        try:
                            entry = json.loads(line)
                            if entry.get("severity") in ("HIGH", "CRITICAL"):
                                vulns.append(entry)
                        except json.JSONDecodeError:
                            pass
        except Exception:
            pass
        return vulns

    def run(self) -> dict:
        scan = self.sslscan()
        self.results["protocols"] = scan.get("protocols", [])
        self.results["cipher_suites"] = scan.get("ciphers", [])
        self.results["vulnerabilities"] = scan.get("vulns", [])

        tssl = self.testssl()
        if tssl:
            self.results["vulnerabilities"].extend(tssl)

        self.results["weak_protocols"] = [
            p["protocol"] for p in self.results["protocols"]
            if p["status"].lower() == "enabled"
            and p["protocol"] in ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1")
        ]

        return self.results

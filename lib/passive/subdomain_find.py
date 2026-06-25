import json
import re

import requests

from lib.utils.helpers import run_cmd


class SubdomainFinder:

    def __init__(self, target: str, timeout: int = 60):
        self.target = target
        self.timeout = timeout
        self.results = {
            "subdomains": [],
            "sources": {}
        }

    def crt_sh(self) -> list[str]:
        subdomains = []
        try:
            r = requests.get(
                f"https://crt.sh/?q=%25.{self.target}&output=json",
                timeout=self.timeout,
                headers={"User-Agent": "Mozilla/5.0"}
            )
            if r.status_code == 200:
                data = r.json()
                for entry in data:
                    name = entry.get("name_value", "")
                    for sub in name.split("\n"):
                        sub = sub.strip().lower()
                        if sub.endswith(f".{self.target}") and sub not in subdomains:
                            subdomains.append(sub)
        except Exception:
            pass
        return subdomains

    def subfinder(self) -> list[str]:
        subdomains = []
        try:
            result = run_cmd(
                ["subfinder", "-d", self.target, "-silent"],
                timeout=self.timeout
            )
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    s = line.strip().lower()
                    if s and s not in subdomains:
                        subdomains.append(s)
        except Exception:
            pass
        return subdomains

    def amass(self) -> list[str]:
        subdomains = []
        try:
            result = run_cmd(
                ["amass", "enum", "-passive", "-d", self.target,
                 "-o", "/dev/stdout"],
                timeout=self.timeout * 2
            )
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    s = line.strip().lower()
                    if re.match(r'^[a-z0-9].*' + re.escape(self.target) + r'$', s):
                        if s not in subdomains:
                            subdomains.append(s)
        except Exception:
            pass
        return subdomains

    def run(self) -> dict:
        crt = self.crt_sh()
        if crt:
            self.results["sources"]["crt.sh"] = crt
            self.results["subdomains"].extend(crt)

        subs = self.subfinder()
        if subs:
            self.results["sources"]["subfinder"] = subs
            self.results["subdomains"].extend(subs)

        amass = self.amass()
        if amass:
            self.results["sources"]["amass"] = amass
            self.results["subdomains"].extend(amass)

        self.results["subdomains"] = sorted(set(self.results["subdomains"]))
        return self.results

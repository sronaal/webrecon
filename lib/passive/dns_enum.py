import subprocess
import json
import re

from lib.utils.helpers import run_cmd


class DNSEnumerator:

    def __init__(self, target: str, timeout: int = 30):
        self.target = target
        self.timeout = timeout
        self.results = {
            "a": [],
            "aaaa": [],
            "mx": [],
            "ns": [],
            "txt": [],
            "cname": [],
            "soa": {},
        }

    def dig_all(self) -> dict:
        records = {}
        for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]:
            try:
                result = run_cmd(
                    ["dig", self.target, rtype, "+short"],
                    timeout=self.timeout
                )
                if result.returncode == 0 and result.stdout.strip():
                    lines = [l.strip() for l in result.stdout.splitlines() if l.strip()]
                    if rtype.lower() == "soa":
                        records["soa"] = {"raw": lines}
                    else:
                        records[rtype.lower()] = lines
            except Exception:
                pass
        return records

    def dig_axfr(self) -> list[str] | None:
        try:
            result = run_cmd(
                ["dig", "axfr", self.target],
                timeout=self.timeout
            )
            if result.returncode == 0 and "Transfer failed" not in result.stdout:
                lines = [l.strip() for l in result.stdout.splitlines()
                         if l.strip() and not l.startswith(";")]
                return lines if lines else None
        except Exception:
            pass
        return None

    def dnsrecon_std(self) -> list[str]:
        subdomains = []
        try:
            result = run_cmd(
                ["dnsrecon", "-d", self.target, "-t", "std"],
                timeout=self.timeout
            )
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    if "A " in line or "CNAME " in line:
                        parts = line.split()
                        for p in parts:
                            if self.target in p and p != self.target:
                                subdomains.append(p)
        except Exception:
            pass
        return list(set(subdomains))

    def dnsrecon_dnssec(self) -> dict:
        result = {"dnssec": False, "records": []}
        try:
            r = run_cmd(
                ["dnsrecon", "-d", self.target, "-t", "dnssec"],
                timeout=self.timeout
            )
            if r.returncode == 0:
                result["dnssec"] = "DNSSEC" in r.stdout or "RRSIG" in r.stdout
        except Exception:
            pass
        return result

    def dnsenum(self) -> list[str]:
        subdomains = []
        try:
            result = run_cmd(
                ["dnsenum", "--enum", "-f", "/usr/share/dnsenum/dnsenum.txt",
                 self.target, "-o", "/dev/null"],
                timeout=self.timeout * 2
            )
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    if "->" in line and self.target in line:
                        parts = line.split("->")[0].strip()
                        if parts not in subdomains and parts != self.target:
                            subdomains.append(parts)
        except Exception:
            pass
        return list(set(subdomains))

    def run(self) -> dict:
        records = self.dig_all()
        self.results.update(records)

        axfr = self.dig_axfr()
        if axfr:
            self.results["axfr"] = axfr

        dnssec = self.dnsrecon_dnssec()
        self.results["dnssec"] = dnssec["dnssec"]

        dnsrecon_subs = self.dnsrecon_std()
        dnsenum_subs = self.dnsenum()
        self.results["extra_subdomains"] = list(
            set(dnsrecon_subs + dnsenum_subs)
        )

        return self.results

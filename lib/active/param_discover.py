import json
import re

from lib.utils.helpers import run_cmd


class ParamDiscoverer:

    def __init__(self, target: str, timeout: int = 120):
        self.target = target
        self.timeout = timeout
        self.results = {"parameters": [], "urls_with_params": []}

    def ffuf_params(self, wordlist: str = "") -> list[str]:
        params = []
        if not wordlist:
            wordlist = "/usr/share/wordlists/dirbuster/params.txt"
        try:
            cmd = ["ffuf", "-u", f"https://{self.target}/?FUZZ=test",
                   "-w", wordlist, "-t", "50", "-ac", "-s",
                   "-mc", "200,301,302,403,500"]
            r = run_cmd(cmd, timeout=self.timeout)
            if r.returncode == 0:
                for line in r.stdout.splitlines():
                    line = line.strip()
                    if line:
                        params.append(line)
        except Exception:
            pass
        return params

    def run(self) -> dict:
        params = self.ffuf_params()
        self.results["parameters"] = params
        self.results["total"] = len(params)
        return self.results

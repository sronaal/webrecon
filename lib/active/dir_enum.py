import json
import re

from lib.utils.helpers import run_cmd


class DirEnumerator:

    def __init__(self, target: str, timeout: int = 120):
        self.target = target
        self.timeout = timeout
        self.results = {"directories": [], "total": 0}

    def gobuster(self, wordlist: str = "",
                  extensions: str = "php,asp,html,txt") -> list[str]:
        found = []
        if not wordlist:
            wordlist = "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt"
        try:
            cmd = ["gobuster", "dir", "-u", f"https://{self.target}",
                   "-w", wordlist, "-x", extensions,
                   "-t", "50", "-q", "-o", "/dev/stdout"]
            r = run_cmd(cmd, timeout=self.timeout)
            if r.returncode == 0:
                for line in r.stdout.splitlines():
                    match = re.match(r'/(\S+)', line.strip())
                    if match:
                        found.append(match.group(1))
        except Exception:
            pass
        return found

    def ffuf(self, wordlist: str = "",
             extensions: str = "php,asp,html,txt") -> list[dict]:
        found = []
        if not wordlist:
            wordlist = "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt"
        try:
            ext_list = extensions.split(",")
            for ext in ext_list:
                cmd = ["ffuf", "-u", f"https://{self.target}/FUZZ",
                       "-w", wordlist, "-e", f".{ext}",
                       "-t", "50", "-ac", "-s"]
                r = run_cmd(cmd, timeout=self.timeout)
                if r.returncode == 0:
                    for line in r.stdout.splitlines():
                        line = line.strip()
                        if line:
                            found.append({"url": line, "extension": ext})
        except Exception:
            pass
        return found

    def run(self, wordlist: str = "", extensions: str = "php,asp,html,txt") -> dict:
        dirs = self.gobuster(wordlist=wordlist, extensions=extensions)
        if not dirs:
            ffuf_results = self.ffuf(wordlist=wordlist, extensions=extensions)
            for entry in ffuf_results:
                dirs.append(entry["url"])

        self.results["directories"] = sorted(set(dirs))
        self.results["total"] = len(self.results["directories"])
        return self.results

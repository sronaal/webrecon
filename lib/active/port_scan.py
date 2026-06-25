import json
import re

from lib.utils.helpers import run_cmd


class PortScanner:

    def __init__(self, target: str, timeout: int = 300):
        self.target = target
        self.timeout = timeout
        self.results = {
            "open_ports": [],
            "os_detection": {},
            "scan_stats": {},
        }

    def nmap_scan(self, ports: str = "top-1000") -> dict:
        result = {"open_ports": [], "os": {}, "raw": ""}
        try:
            cmd = ["nmap", "-sS", "-sV", "-sC", "-O", "--open", "-T4"]
            if ports == "top-1000":
                cmd.extend(["--top-ports", "1000"])
            elif ports != "all":
                cmd.extend(["-p", ports])
            cmd.extend([self.target, "-oX", "-"])

            r = run_cmd(cmd, timeout=self.timeout)
            if r.returncode == 0:
                result["raw"] = r.stdout
                result["open_ports"] = self._parse_nmap_xml(r.stdout)
                result["os"] = self._parse_os(r.stdout)
        except Exception:
            pass
        return result

    def _parse_nmap_xml(self, xml: str) -> list[dict]:
        ports = []
        port_pattern = re.compile(
            r'<port protocol="(\w+)" portid="(\d+)">'
            r'.*?<state state="open"[^>]*>'
            r'.*?<service name="([^"]*)"'
            r'(?: product="([^"]*)")?'
            r'(?: version="([^"]*)")?',
            re.DOTALL
        )
        for match in port_pattern.finditer(xml):
            proto = match.group(1)
            port = int(match.group(2))
            service = match.group(3) or ""
            product = match.group(4) or ""
            version = match.group(5) or ""

            ports.append({
                "port": port,
                "protocol": proto,
                "service": service,
                "product": product,
                "version": version,
            })
        return ports

    def _parse_os(self, xml: str) -> dict:
        os_match = re.search(
            r'<osmatch name="([^"]*)"[^>]*accuracy="(\d+)"',
            xml
        )
        if os_match:
            return {
                "name": os_match.group(1),
                "accuracy": int(os_match.group(2)),
            }
        return {}

    def masscan_scan(self, ports: str = "top-1000") -> list[dict]:
        open_ports = []
        try:
            rate = "--rate=1000"
            if ports == "top-1000":
                port_arg = "--top-ports=1000"
            elif ports == "all":
                port_arg = "-p0-65535"
            else:
                port_arg = f"-p{ports}"

            cmd = ["masscan", port_arg, rate, self.target,
                   "--output-format", "json", "--output-file", "/dev/stdout"]

            r = run_cmd(cmd, timeout=self.timeout)
            if r.returncode == 0 and r.stdout.strip():
                for line in r.stdout.splitlines():
                    line = line.strip()
                    if line.startswith("{"):
                        try:
                            entry = json.loads(line)
                            open_ports.append({
                                "port": entry.get("port"),
                                "protocol": entry.get("proto", "tcp"),
                                "service": entry.get("service", ""),
                                "source": "masscan",
                            })
                        except json.JSONDecodeError:
                            pass
        except Exception:
            pass
        return open_ports

    def run(self, ports: str = "top-1000") -> dict:
        nmap = self.nmap_scan(ports=ports)
        self.results["open_ports"] = nmap["open_ports"]
        self.results["os_detection"] = nmap["os"]
        self.results["nmap_raw"] = nmap["raw"]

        if not nmap["open_ports"]:
            masscan = self.masscan_scan(ports=ports)
            if masscan:
                self.results["open_ports"] = masscan

        self.results["total_open"] = len(self.results["open_ports"])
        return self.results

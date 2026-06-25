from lib.active.port_scan import PortScanner
from lib.active.dir_enum import DirEnumerator
from lib.active.ssl_check import SSLChecker
from lib.active.param_discover import ParamDiscoverer


def run_active(target: str, ports: str = "top-1000",
               wordlist: str = "", timeout: int = 120) -> dict:
    results = {"target": target}

    port_scan = PortScanner(target, timeout=timeout)
    results["ports"] = port_scan.run(ports=ports)

    ssl = SSLChecker(target, timeout=timeout)
    results["ssl"] = ssl.run()

    dirs = DirEnumerator(target, timeout=timeout)
    results["directories"] = dirs.run(wordlist=wordlist)

    params = ParamDiscoverer(target, timeout=timeout)
    results["parameters"] = params.run()

    return results

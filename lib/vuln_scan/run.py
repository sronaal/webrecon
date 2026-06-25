from lib.vuln_scan.core import VulnScanner


def run_vuln(target: str, level: int = 3, tech_data: dict = None,
             port_data: dict = None, timeout: int = 300) -> dict:
    scanner = VulnScanner(
        target=target,
        tech_data=tech_data or {},
        port_data=port_data or {},
        timeout=timeout
    )
    return scanner.run(level=level)

import shutil
import subprocess

TOOLS = {
    "passive": {
        "dnsrecon": "dnsrecon",
        "dig": "dig",
        "dnsenum": "dnsenum",
        "subfinder": "subfinder",
        "amass": "amass",
        "theHarvester": "theHarvester",
        "whois": "whois",
    },
    "tech_recon": {
        "whatweb": "whatweb",
        "curl": "curl",
        "openssl": "openssl",
    },
    "active": {
        "nmap": "nmap",
        "masscan": "masscan",
        "gobuster": "gobuster",
        "ffuf": "ffuf",
        "sslscan": "sslscan",
        "testssl": "testssl.sh",
    },
    "vuln_scan": {
        "nmap_vuln": "nmap",
        "nikto": "nikto",
        "nuclei": "nuclei",
        "wpscan": "wpscan",
        "sqlmap": "sqlmap",
        "searchsploit": "searchsploit",
    },
}


def check_tool(name: str) -> bool:
    return shutil.which(name) is not None


def verify_phase(phase: str) -> dict:
    results = {}
    tools = TOOLS.get(phase, {})
    for label, binary in tools.items():
        found = check_tool(binary)
        results[label] = {"binary": binary, "found": found}
    return results


def verify_all() -> dict:
    results = {}
    for phase in TOOLS:
        results[phase] = verify_phase(phase)
    return results


def missing_summary(results: dict) -> list[str]:
    missing = []
    for phase, tools in results.items():
        for label, info in tools.items():
            if not info["found"]:
                missing.append(f"[{phase}] {label} ({info['binary']})")
    return missing

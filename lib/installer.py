import os
import shutil
import subprocess
import sys

APT_TOOLS = {
    "dnsrecon": "dnsrecon",
    "dnsenum": "dnsenum",
    "dnsmap": "dnsmap",
    "dmitry": "dmitry",
    "amass": "amass",
    "theharvester": "theharvester",
    "whois": "whois",
    "recon-ng": "recon-ng",
    "lbd": "lbd",
    "whatweb": "whatweb",
    "nmap": "nmap",
    "masscan": "masscan",
    "gobuster": "gobuster",
    "ffuf": "ffuf",
    "dirb": "dirb",
    "dirbuster": "dirbuster",
    "sslscan": "sslscan",
    "nikto": "nikto",
    "wpscan": "wpscan",
    "sqlmap": "sqlmap",
    "testssl.sh": "testssl.sh",
    "exploitdb": "exploitdb",
    "dnsutils": "dnsutils",
}

GO_TOOLS = {
    "subfinder": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "nuclei": "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    "waybackurls": "github.com/tomnomnom/waybackurls@latest",
    "gau": "github.com/lc/gau/v2/cmd/gau@latest",
    "httpx": "github.com/projectdiscovery/httpx/cmd/httpx@latest",
}


def color(text: str, code: str) -> str:
    codes = {
        "green": "\033[92m",
        "red": "\033[91m",
        "yellow": "\033[93m",
        "cyan": "\033[96m",
        "reset": "\033[0m",
    }
    return f"{codes.get(code, '')}{text}{codes['reset']}"


def run(cmd: list[str], timeout: int = 120) -> bool:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0
    except Exception:
        return False


def check_tool(name: str) -> bool:
    return shutil.which(name) is not None


def install_apt(package: str) -> bool:
    return run(["apt", "install", "-y", package], timeout=300)


def install_go_tool(path: str) -> bool:
    return run(["go", "install", path], timeout=300)


def install_pip_deps(venv_python: str) -> bool:
    req = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "requirements.txt")
    if os.path.isfile(req):
        return run([venv_python, "-m", "pip", "install", "-r", req], timeout=120)
    return True


def ensure_go() -> bool:
    if check_tool("go"):
        return True
    print(f"  {color('[!]', 'yellow')} golang not found, installing...")
    if run(["apt", "install", "-y", "golang-go"], timeout=300):
        return check_tool("go")
    return False


def print_status(tool: str, success: bool):
    status = color("OK", "green") if success else color("FAIL", "red")
    print(f"  [{status}] {tool}")


def install_all():
    print()
    print(color("WebRecon - Requirements Installer", "cyan"))
    print(color("=" * 45, "cyan"))
    print()

    venv_python = sys.executable
    is_root = os.geteuid() == 0
    total = 0
    ok = 0

    # --- apt packages ---
    print(color("[1/4] Installing apt packages...", "yellow"))
    if not is_root:
        print(f"  {color('[!]', 'yellow')} not root, skipping apt (use sudo webrecon --requirements-install)")
    else:
        run(["apt", "update", "-qq"], timeout=300)
        for label, pkg in sorted(APT_TOOLS.items()):
            total += 1
            if check_tool(label):
                print_status(label, True)
                ok += 1
                continue
            success = install_apt(pkg)
            if not success:
                alt = label.replace("testssl.sh", "testssl")
                if alt != label and not check_tool(alt):
                    pass
                elif alt != label:
                    success = True
            print_status(label, success)
            if success:
                ok += 1
    print()

    # --- Go tools ---
    print(color("[2/4] Installing Go tools...", "yellow"))
    has_go = ensure_go()
    for label, path in sorted(GO_TOOLS.items()):
        total += 1
        if check_tool(label):
            print_status(label, True)
            ok += 1
            continue
        if has_go:
            success = install_go_tool(path)
        else:
            success = False
            print(f"  {color('[!]', 'yellow')} golang not available, skipping {label}")
        print_status(label, success)
        if success:
            ok += 1
    print()

    # --- Python deps ---
    print(color("[3/4] Installing Python dependencies...", "yellow"))
    pip_ok = install_pip_deps(venv_python)
    print_status("requirements.txt", pip_ok)
    print()

    # --- Summary ---
    print(color("[4/4] Verification", "yellow"))
    failed = []
    for label in sorted(APT_TOOLS):
        if not check_tool(label):
            alt = label.replace("testssl.sh", "testssl")
            if not check_tool(alt):
                failed.append(label)
    for label in sorted(GO_TOOLS):
        if not check_tool(label):
            failed.append(label)

    print()
    print(color("=" * 45, "cyan"))
    if failed:
        print(f"  {color(f'{len(failed)} tool(s) still missing:', 'red')}")
        for f in failed:
            print(f"    - {f}")
    else:
        print(f"  {color('All tools installed successfully!', 'green')}")
    print(color("=" * 45, "cyan"))
    print()

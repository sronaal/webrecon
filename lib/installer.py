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

ALL_TOOLS = sorted(APT_TOOLS) + sorted(GO_TOOLS)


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


def validate_all() -> list[str]:
    missing = []
    print()
    print(color("  Tool                      Status", "cyan"))
    print(color("  ------------------------- ---------", "cyan"))

    for label in sorted(APT_TOOLS):
        found = check_tool(label)
        if not found:
            alt = label.replace("testssl.sh", "testssl")
            if alt != label and check_tool(alt):
                found = True
        status = color("INSTALLED", "green") if found else color("MISSING", "red")
        print(f"  {label:<25} {status}")
        if not found:
            missing.append(label)

    for label in sorted(GO_TOOLS):
        found = check_tool(label)
        status = color("INSTALLED", "green") if found else color("MISSING", "red")
        print(f"  {label:<25} {status}")
        if not found:
            missing.append(label)

    print()
    print(f"  Total: {len(ALL_TOOLS) - len(missing)}/{len(ALL_TOOLS)} installed")
    return missing


def install_all(auto_yes: bool = False):
    print()
    print(color("WebRecon - Requirements Installer", "cyan"))
    print(color("=" * 50, "cyan"))
    print()

    venv_python = sys.executable
    is_root = os.geteuid() == 0

    # --- Phase 1: Validation ---
    print(color("[1/4] Validating installed tools...", "yellow"))
    missing = validate_all()
    print()

    if not missing:
        print(f"  {color('All tools already installed!', 'green')}")
        print()

        print(color("[2/4] Installing Python dependencies...", "yellow"))
        pip_ok = run([venv_python, "-m", "pip", "install", "-r",
                      os.path.join(os.path.dirname(os.path.dirname(
                          os.path.abspath(__file__))), "requirements.txt")], timeout=120)
        print_status("requirements.txt", pip_ok)
        print()

        print(color("[3/4] Done", "yellow"))
        print()
        print(color("=" * 50, "cyan"))
        print(f"  {color('Everything is up to date.', 'green')}")
        print(color("=" * 50, "cyan"))
        print()
        return

    # --- Phase 2: Installation plan ---
    print(color("[2/4] Installation plan", "yellow"))
    print(f"  Tools to install: {len(missing)}")
    for t in missing:
        print(f"    - {t}")
    print()

    if not auto_yes:
        try:
            confirm = input(f"  {color('Proceed with installation? [Y/n]: ', 'yellow')}")
            if confirm.lower() not in ("", "y", "yes"):
                print(f"  {color('Installation cancelled.', 'red')}")
                return
        except (EOFError, KeyboardInterrupt):
            print()
            print(f"  {color('Installation cancelled.', 'red')}")
            return
    print()

    # --- Phase 3: Install apt packages ---
    print(color("[3/4] Installing apt packages...", "yellow"))
    if not is_root:
        print(f"  {color('[!]', 'yellow')} not root, skipping apt (use: sudo webrecon --requirements-install)")
    else:
        run(["apt", "update", "-qq"], timeout=300)
        for label in sorted(APT_TOOLS):
            if label not in missing:
                print_status(label, True)
                continue
            pkg = APT_TOOLS[label]
            success = install_apt(pkg)
            if not success:
                alt = label.replace("testssl.sh", "testssl")
                if alt != label and check_tool(alt):
                    success = True
            print_status(label, success)
    print()

    print(color("Installing Go tools...", "yellow"))
    has_go = ensure_go()
    for label in sorted(GO_TOOLS):
        if label not in missing:
            print_status(label, True)
            continue
        path = GO_TOOLS[label]
        if has_go:
            success = install_go_tool(path)
        else:
            success = False
            print(f"  {color('[!]', 'yellow')} golang not available, skipping {label}")
        print_status(label, success)
    print()

    # --- Phase 4: Python dependencies ---
    print(color("Installing Python dependencies...", "yellow"))
    req_file = os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "requirements.txt")
    pip_ok = run([venv_python, "-m", "pip", "install", "-r", req_file], timeout=120)
    print_status("requirements.txt", pip_ok)
    print()

    # --- Phase 5: Final verification ---
    print(color("Final verification...", "yellow"))
    still_missing = []
    for label in sorted(APT_TOOLS):
        if not check_tool(label):
            alt = label.replace("testssl.sh", "testssl")
            if not check_tool(alt):
                still_missing.append(label)
    for label in sorted(GO_TOOLS):
        if not check_tool(label):
            still_missing.append(label)

    print()
    print(color("=" * 50, "cyan"))
    if still_missing:
        print(f"  {color(f'{len(still_missing)} tool(s) still missing:', 'red')}")
        for f in still_missing:
            print(f"    - {f}")
        print(f"  {color('Try installing manually or with sudo.', 'yellow')}")
    else:
        print(f"  {color('All tools installed successfully!', 'green')}")
    print(color("=" * 50, "cyan"))
    print()

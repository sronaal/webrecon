import pyfiglet


BANNER = None


def get_banner() -> str:
    global BANNER
    if BANNER is not None:
        return BANNER

    title = pyfiglet.figlet_format("WebRecon", font="slant")
    info = (
        "Web Recon Automation  |  Passive Recon  |  Active Recon  |  Vuln Scan"
    )
    credits = "github.com/sronaal"
    BANNER = f"{title}\n{info}\nCredits: {credits}\n"
    return BANNER

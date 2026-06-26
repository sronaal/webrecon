import argparse
import sys

from lib.banner import get_banner


DESCRIPTION = "WebRecon - Web Recon Automation Tool"

EPILOG = """\
EXAMPLES:
  # Full recon on a single domain
  ./webrecon -t example.com -a

  # Stealth scan (avoid detection)
  ./webrecon -t example.com --stealth

  # Aggressive full audit
  ./webrecon -t example.com --aggressive -o json html

  # Multi-domain with web focus
  ./webrecon -f targets.txt --web-focus --vuln-level 2

  # Passive + tech recon only
  ./webrecon -t example.com --passive --tech-recon

  # Bug bounty quick scan
  ./webrecon -t target.com --quick -o json

TOOLS BY PHASE:
  PASSIVE:    dnsrecon, dig, dnsenum, subfinder, amass, theHarvester, whois,
              waybackurls, gau, crt.sh, dmitry, dnsmap, recon-ng
  TECH:       whatweb, curl, openssl, lbd, pattern DB (CMS/frameworks/analytics)
  ACTIVE:     nmap, masscan, gobuster, ffuf, dirb, dirbuster, sslscan, testssl.sh
  VULN:       nmap --script vuln, nikto, nuclei, wpscan, sqlmap, searchsploit

Credits: github.com/sronaal
"""


class HelpFormatter(argparse.RawDescriptionHelpFormatter):
    pass


class HelpAction(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        print(get_banner())
        parser.print_help()
        sys.exit(0)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="webrecon",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=HelpFormatter,
        add_help=False,
    )

    parser.add_argument(
        "-h", "--help",
        action=HelpAction,
        nargs=0,
        help="Show this help message and exit"
    )

    target_group = parser.add_argument_group("TARGET SELECTION")
    target_group.add_argument(
        "-t", "--targets",
        nargs="+",
        dest="targets",
        metavar="<domain>",
        help="Target domain(s) (e.g. -t example.com test.com)"
    )
    target_group.add_argument(
        "-f", "--targets-file",
        dest="targets_file",
        metavar="<file>",
        help="File with domain list (one per line)"
    )

    strategy_group = parser.add_argument_group("SCAN STRATEGIES")
    strategy_group.add_argument(
        "--stealth",
        action="store_true",
        help="Avoid detection: slow rate, minimal tools"
    )
    strategy_group.add_argument(
        "--quick",
        action="store_true",
        help="Quick scan (~2-5 min per domain)"
    )
    strategy_group.add_argument(
        "--aggressive",
        action="store_true",
        help="Full intensity: parallel, high rate, all tools"
    )
    strategy_group.add_argument(
        "--full",
        action="store_true",
        help="Complete audit (default)"
    )
    strategy_group.add_argument(
        "--safe",
        action="store_true",
        help="Non-intrusive: passive + nmap --script safe"
    )
    strategy_group.add_argument(
        "--web-focus",
        action="store_true",
        help="Web app focused: dirb, nikto, wpscan, nuclei"
    )
    strategy_group.add_argument(
        "--infra",
        action="store_true",
        help="Infrastructure focused: nmap, masscan, sslscan"
    )
    strategy_group.add_argument(
        "--osint",
        action="store_true",
        help="Passive recon only: theHarvester, whois, crt.sh"
    )

    phase_group = parser.add_argument_group("INDIVIDUAL PHASES")
    phase_group.add_argument(
        "-a", "--all",
        action="store_true",
        help="Run all phases (passive + tech_recon + active + vuln)"
    )
    phase_group.add_argument(
        "--passive",
        action="store_true",
        help="Passive reconnaissance (OSINT, DNS, subdomains, WHOIS)"
    )
    phase_group.add_argument(
        "--tech-recon",
        action="store_true",
        help="Web technology fingerprinting"
    )
    phase_group.add_argument(
        "--active",
        action="store_true",
        help="Active reconnaissance (ports, dirs, SSL, params)"
    )
    phase_group.add_argument(
        "--vuln",
        action="store_true",
        help="Vulnerability scanning (levels 1-3)"
    )

    vuln_group = parser.add_argument_group("VULNERABILITY SCANNING")
    vuln_group.add_argument(
        "--vuln-level",
        type=int,
        choices=[1, 2, 3],
        default=3,
        metavar="{1,2,3}",
        help="Scan depth (default: 3)"
    )
    vuln_group.add_argument(
        "--vuln-only",
        action="store_true",
        help="Vulns only (requires previous phase results)"
    )

    output_group = parser.add_argument_group("OUTPUT & REPORTS")
    output_group.add_argument(
        "-o", "--output",
        nargs="+",
        choices=["json", "html", "txt"],
        default=["json", "html", "txt"],
        metavar="{json,html,txt}",
        help="Output formats (default: json html txt)"
    )
    output_group.add_argument(
        "--output-dir",
        dest="output_dir",
        default="output",
        metavar="<dir>",
        help="Output directory (default: output)"
    )
    output_group.add_argument(
        "--export-csv",
        action="store_true",
        help="Also export tables as CSV"
    )

    setup_group = parser.add_argument_group("SETUP")
    setup_group.add_argument(
        "--requirements-install",
        action="store_true",
        help="Install all required Kali tools and Python dependencies"
    )
    setup_group.add_argument(
        "-y", "--yes",
        action="store_true",
        help="Skip confirmation prompt (use with --requirements-install)"
    )

    config_group = parser.add_argument_group("CONFIGURATION")
    config_group.add_argument(
        "-c", "--config",
        default="config.yaml",
        metavar="<file>",
        help="Config YAML path (default: config.yaml)"
    )

    misc_group = parser.add_argument_group("GENERAL")
    misc_group.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Verbose output (debug)"
    )
    misc_group.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Quiet mode (errors and summary only)"
    )

    return parser


def resolve_strategy(args) -> str:
    if args.stealth:
        return "stealth"
    if args.quick:
        return "quick"
    if args.aggressive:
        return "aggressive"
    if args.safe:
        return "safe"
    if args.web_focus:
        return "web_focus"
    if args.infra:
        return "infra"
    if args.osint:
        return "osint"
    return "full"

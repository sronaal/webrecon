import sys
from datetime import datetime

from colorama import init, Fore, Style

init(autoreset=True)


class Logger:

    def __init__(self, verbose: bool = False, quiet: bool = False):
        self.verbose = verbose
        self.quiet = quiet

    def _timestamp(self) -> str:
        return datetime.now().strftime("%H:%M:%S")

    def _prefix(self, tag: str, color: str) -> str:
        return f"{Fore.CYAN}[{self._timestamp()}]{Style.RESET_ALL} {color}[{tag}]{Style.RESET_ALL}"

    def info(self, msg: str):
        if not self.quiet:
            print(f"{self._prefix('INFO', Fore.BLUE)} {msg}")

    def success(self, msg: str):
        if not self.quiet:
            print(f"{self._prefix('OK', Fore.GREEN)} {msg}")

    def warn(self, msg: str):
        if not self.quiet:
            print(f"{self._prefix('WARN', Fore.YELLOW)} {msg}")

    def error(self, msg: str):
        print(f"{self._prefix('ERROR', Fore.RED)} {msg}", file=sys.stderr)

    def debug(self, msg: str):
        if self.verbose:
            print(f"{self._prefix('DEBUG', Fore.MAGENTA)} {msg}")

    def section(self, msg: str):
        if not self.quiet:
            print()
            print(f"{Fore.CYAN}{'='*60}")
            print(f"  {msg}")
            print(f"{'='*60}{Style.RESET_ALL}")
            print()

    def step(self, msg: str):
        if not self.quiet:
            print(f"{Fore.YELLOW}[>] {msg}{Style.RESET_ALL}")

    def raw(self, msg: str):
        if not self.quiet:
            print(msg)

    def result(self, key: str, value: str):
        if not self.quiet:
            print(f"  {Fore.GREEN}{key}:{Style.RESET_ALL} {value}")

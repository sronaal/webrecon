import re

from lib.utils.helpers import run_cmd


class EmailHarvester:

    def __init__(self, target: str, timeout: int = 120):
        self.target = target
        self.timeout = timeout

    def the_harvester(self) -> list[str]:
        emails = []
        try:
            result = run_cmd(
                ["theHarvester", "-d", self.target, "-b", "all", "-f", "/dev/null"],
                timeout=self.timeout
            )
            if result.returncode == 0:
                in_emails = False
                for line in result.stdout.splitlines():
                    if "Emails found:" in line or "Users found:" in line:
                        in_emails = True
                        continue
                    if in_emails and "@" in line:
                        emails_match = re.findall(
                            r'[\w.+-]+@[\w-]+\.[\w.-]+', line
                        )
                        emails.extend(emails_match)
                    elif in_emails and line.strip() == "":
                        in_emails = False
        except Exception:
            pass
        return list(set(emails))

    def run(self) -> dict:
        emails = self.the_harvester()
        return {"emails": emails, "count": len(emails)}

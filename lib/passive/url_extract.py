from lib.utils.helpers import run_cmd


class URLExtractor:

    def __init__(self, target: str, timeout: int = 120):
        self.target = target
        self.timeout = timeout

    def waybackurls(self) -> list[str]:
        urls = []
        try:
            result = run_cmd(
                ["waybackurls", self.target],
                timeout=self.timeout
            )
            if result.returncode == 0:
                urls = [u.strip() for u in result.stdout.splitlines()
                        if u.strip()]
        except Exception:
            pass
        return urls

    def gau(self) -> list[str]:
        urls = []
        try:
            result = run_cmd(
                ["gau", self.target],
                timeout=self.timeout
            )
            if result.returncode == 0:
                urls = [u.strip() for u in result.stdout.splitlines()
                        if u.strip()]
        except Exception:
            pass
        return urls

    def run(self) -> dict:
        all_urls = []

        wb = self.waybackurls()
        if wb:
            all_urls.extend(wb)

        gau = self.gau()
        if gau:
            all_urls.extend(gau)

        return {
            "urls": sorted(set(all_urls)),
            "total": len(set(all_urls)),
            "sources": {
                "waybackurls": len(wb),
                "gau": len(gau)
            }
        }

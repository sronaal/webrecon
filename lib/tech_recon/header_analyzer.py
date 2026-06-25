import re

import requests


class HeaderAnalyzer:

    def __init__(self, target: str, timeout: int = 30):
        self.target = target
        self.timeout = timeout
        self.results = {
            "headers": {},
            "technologies": [],
            "security_headers": {},
            "cookies": [],
        }

    def _request(self, url: str) -> requests.Response | None:
        try:
            r = requests.get(
                url,
                timeout=self.timeout,
                headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"},
                allow_redirects=True,
                verify=False
            )
            return r
        except requests.exceptions.RequestException:
            return None

    def _parse_security(self, headers: dict):
        checks = {
            "strict-transport-security": {"present": "HSTS" in str(headers)},
            "content-security-policy": {"present": False},
            "x-frame-options": {"present": False},
            "x-content-type-options": {"present": False},
            "x-xss-protection": {"present": False},
            "referrer-policy": {"present": False},
            "permissions-policy": {"present": False},
        }
        for h in headers:
            hl = h.lower()
            if hl in checks:
                checks[hl]["present"] = True
                checks[hl]["value"] = headers[h]
        self.results["security_headers"] = checks

    def _parse_technologies_from_headers(self, headers: dict):
        techs = []
        for key, value in headers.items():
            hl = key.lower()
            hv = value.lower()
            if hl == "server":
                techs.append({"name": value, "source": "header:server", "confidence": "high"})
            if hl == "x-powered-by":
                techs.append({"name": value, "source": "header:x-powered-by", "confidence": "high"})
            if hl == "x-generator":
                techs.append({"name": value, "source": "header:x-generator", "confidence": "high"})
            if hl == "x-aspnet-version":
                techs.append({"name": f"ASP.NET {value}", "source": "header:x-aspnet-version", "confidence": "high"})
            if hl == "x-drupal-cache":
                techs.append({"name": "Drupal", "source": "header:x-drupal-cache", "confidence": "high"})
            if hl == "x-joomla-cache":
                techs.append({"name": "Joomla", "source": "header:x-joomla-cache", "confidence": "high"})
            if "cloudflare" in hv:
                techs.append({"name": "Cloudflare", "source": "header:server", "confidence": "high"})
        self.results["technologies"].extend(techs)

    def _parse_cookies(self, cookies: dict):
        known = {
            "PHPSESSID": "PHP",
            "JSESSIONID": "Java/J2EE",
            "ASP.NET_SessionId": "ASP.NET",
            "laravel_session": "Laravel",
            "wordpress_": "WordPress",
            "wp-settings-": "WordPress",
            "drupal": "Drupal",
            "joomla_user_state": "Joomla",
            "magento": "Magento",
            "prestashop": "PrestaShop",
            "csrftoken": "Django",
            "_session_id": "Ruby on Rails",
            "connect.sid": "Express",
            "sails.sid": "Sails.js",
            "YSC": "YouTube",
        }
        parsed = []
        for name in cookies:
            parsed.append({"name": name, "value": cookies[name]})
            for pattern, tech in known.items():
                if pattern.lower() in name.lower():
                    self.results["technologies"].append({
                        "name": tech, "source": f"cookies:{name}", "confidence": "high"
                    })
        self.results["cookies"] = parsed

    def run(self) -> dict:
        for scheme in ["https", "http"]:
            url = f"{scheme}://{self.target}"
            r = self._request(url)
            if r is not None:
                self.results["headers"] = dict(r.headers)
                self.results["status_code"] = r.status_code
                self._parse_security(r.headers)
                self._parse_technologies_from_headers(r.headers)
                self._parse_cookies(r.cookies.get_dict())
                break

        self.results["technologies"] = list({
            f"{t['name']}|{t['source']}": t
            for t in self.results["technologies"]
        }.values())

        return self.results

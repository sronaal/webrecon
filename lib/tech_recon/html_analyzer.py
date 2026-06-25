import re

import requests

from lib.tech_recon.patterns.loader import get_all_patterns


class HTMLAnalyzer:

    def __init__(self, target: str, timeout: int = 30):
        self.target = target
        self.timeout = timeout
        self.patterns = get_all_patterns()
        self.results = {
            "technologies": [],
            "meta_tags": {},
            "scripts": [],
            "title": "",
        }

    def _fetch_html(self, url: str) -> str | None:
        try:
            r = requests.get(
                url,
                timeout=self.timeout,
                headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"},
                verify=False
            )
            if r.status_code == 200:
                return r.text
        except Exception:
            pass
        return None

    def _match_patterns(self, html: str, category: str, patterns: list) -> list:
        found = []
        html_lower = html.lower()
        for pattern in patterns:
            conditions = []
            if "html" in pattern:
                conditions.append(pattern["html"].lower() in html_lower)
            if "js" in pattern:
                conditions.append(pattern["js"].lower() in html_lower)
            if "url_path" in pattern:
                conditions.append(pattern["url_path"].lower() in html_lower)

            if any(conditions):
                found.append({
                    "name": pattern["name"],
                    "source": f"html:{category}",
                    "confidence": "high" if pattern.get("priority") == 1 else "medium",
                    "matched_on": [k for k in ["html", "js", "url_path"] if k in pattern]
                })
        return found

    def _extract_meta(self, html: str):
        metas = re.findall(
            r'<meta[^>]+(?:name|property)=["\']([^"\']+)["\'][^>]+content=["\']([^"\']+)["\']',
            html, re.IGNORECASE
        )
        for name, content in metas:
            self.results["meta_tags"][name.lower()] = content

    def _extract_scripts(self, html: str):
        scripts = re.findall(
            r'<script[^>]+src=["\']([^"\']+)["\']',
            html, re.IGNORECASE
        )
        for src in scripts:
            src_lower = src.lower()
            self.results["scripts"].append(src)
            known_libs = {
                "jquery": "jQuery",
                "angular": "Angular",
                "react": "React",
                "vue": "Vue.js",
                "bootstrap": "Bootstrap",
                "moment": "Moment.js",
                "lodash": "Lodash",
                "axios": "Axios",
                "d3": "D3.js",
                "chart": "Chart.js",
            }
            for key, name in known_libs.items():
                if key in src_lower:
                    self.results["technologies"].append({
                        "name": name, "source": f"script:{src}", "confidence": "high"
                    })

    def _extract_title(self, html: str):
        match = re.search(r'<title>([^<]+)</title>', html, re.IGNORECASE)
        if match:
            self.results["title"] = match.group(1).strip()

    def run(self) -> dict:
        for scheme in ["https", "http"]:
            url = f"{scheme}://{self.target}"
            html = self._fetch_html(url)
            if html:
                self._extract_meta(html)
                self._extract_scripts(html)
                self._extract_title(html)

                for category, patterns in self.patterns.items():
                    found = self._match_patterns(html, category, patterns)
                    self.results["technologies"].extend(found)
                break

        self.results["technologies"] = list({
            f"{t['name']}|{t['source']}": t
            for t in self.results["technologies"]
        }.values())

        return self.results

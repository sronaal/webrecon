from lib.tech_recon.header_analyzer import HeaderAnalyzer
from lib.tech_recon.html_analyzer import HTMLAnalyzer
from lib.tech_recon.whatweb_wrapper import WhatwebWrapper
from lib.tech_recon.cert_analyzer import CertAnalyzer


class TechRecon:

    def __init__(self, target: str, timeout: int = 30, deep: bool = True):
        self.target = target
        self.timeout = timeout
        self.deep = deep

    def _consolidate(self, *sources: list) -> list:
        seen = {}
        for tech_list in sources:
            for tech in tech_list:
                key = tech["name"].lower()
                if key in seen:
                    existing = seen[key]
                    if tech.get("confidence") == "high":
                        existing["confidence"] = "high"
                    if tech.get("version") and not existing.get("version"):
                        existing["version"] = tech["version"]
                    if tech["source"] not in existing.get("sources", []):
                        existing.setdefault("sources", []).append(tech["source"])
                    existing["detections"] = existing.get("detections", 1) + 1
                else:
                    tech["sources"] = [tech.get("source", "unknown")]
                    tech["detections"] = 1
                    seen[key] = tech

        return list(seen.values())

    def run(self) -> dict:
        header = HeaderAnalyzer(self.target, timeout=self.timeout)
        header_data = header.run()

        html = HTMLAnalyzer(self.target, timeout=self.timeout)
        html_data = html.run()

        whatweb = WhatwebWrapper(self.target, timeout=self.timeout)
        whatweb_data = whatweb.scan(aggressive=self.deep)

        cert = CertAnalyzer(self.target)
        cert_data = cert.analyze()

        all_techs = self._consolidate(
            header_data.get("technologies", []),
            html_data.get("technologies", []),
            whatweb_data,
        )

        return {
            "target": self.target,
            "technologies": all_techs,
            "headers": header_data.get("headers", {}),
            "status_code": header_data.get("status_code"),
            "security_headers": header_data.get("security_headers", {}),
            "cookies": header_data.get("cookies", []),
            "meta_tags": html_data.get("meta_tags", {}),
            "scripts": html_data.get("scripts", []),
            "title": html_data.get("title", ""),
            "certificate": cert_data,
            "raw_sources": {
                "header_analyzer": header_data,
                "html_analyzer": html_data,
                "whatweb": whatweb_data,
            }
        }

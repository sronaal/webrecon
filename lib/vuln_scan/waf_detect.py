import re

import requests


class WAFDetector:

    def __init__(self, target: str, timeout: int = 30):
        self.target = target
        self.timeout = timeout

    SIGNATURES = [
        {"name": "Cloudflare", "patterns": ["cloudflare", "cf-ray", "__cfduid"]},
        {"name": "ModSecurity", "patterns": ["mod_security", "modsecurity", "OWASP_ModSecurity"]},
        {"name": "Akamai", "patterns": ["akamaighost", "akamai"]},
        {"name": "AWS WAF", "patterns": ["awswaf", "x-amzn-", "x-amz-"]},
        {"name": "Sucuri", "patterns": ["sucuri", "cloudproxy"]},
        {"name": "Barracuda", "patterns": ["barracuda"]},
        {"name": "F5 BIG-IP", "patterns": ["bigip", "tsessionid"]},
        {"name": "Imperva", "patterns": ["incapsula", "imperva"]},
        {"name": "Wordfence", "patterns": ["wordfence"]},
        {"name": "Fastly", "patterns": ["fastly"]},
        {"name": "StackPath", "patterns": ["stackpath"]},
    ]

    def detect(self) -> dict:
        result = {"detected": False, "name": "", "details": []}
        try:
            r = requests.get(
                f"https://{self.target}",
                timeout=self.timeout,
                headers={"User-Agent": "Mozilla/5.0"},
                verify=False
            )
            response_data = {
                "headers": dict(r.headers),
                "body": r.text[:5000].lower(),
                "status": r.status_code,
                "cookies": list(r.cookies.keys()),
            }

            for waf in self.SIGNATURES:
                matched = []
                combined = (
                    str(response_data["headers"]).lower()
                    + response_data["body"]
                    + str(response_data["cookies"]).lower()
                )
                for pattern in waf["patterns"]:
                    if pattern in combined:
                        matched.append(pattern)
                if matched:
                    result["detected"] = True
                    result["name"] = waf["name"]
                    result["details"].append({
                        "waf": waf["name"],
                        "matched_patterns": matched
                    })

            result["response_status"] = response_data["status"]

        except Exception:
            pass
        return result

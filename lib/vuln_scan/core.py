from lib.vuln_scan.nmap_vuln import NmapVulnScanner
from lib.vuln_scan.nikto_scan import NiktoScanner
from lib.vuln_scan.nuclei_scan import NucleiScanner
from lib.vuln_scan.cms_scanner import CMSScanner
from lib.vuln_scan.sqlmap_check import SQLMapChecker
from lib.vuln_scan.searchsploit_lookup import SearchsploitLookup
from lib.vuln_scan.waf_detect import WAFDetector


class VulnScanner:

    def __init__(self, target: str, tech_data: dict = None,
                 port_data: dict = None, timeout: int = 300):
        self.target = target
        self.tech_data = tech_data or {}
        self.port_data = port_data or {}
        self.timeout = timeout

    def level1(self) -> dict:
        results = {"vulnerabilities": [], "waf": {}}

        waf = WAFDetector(self.target)
        results["waf"] = waf.detect()

        nmap = NmapVulnScanner(self.target, timeout=self.timeout)
        results["vulnerabilities"].extend(nmap.scan())

        nikto = NiktoScanner(self.target, timeout=self.timeout)
        results["vulnerabilities"].extend(nikto.scan())

        return results

    def level2(self) -> dict:
        results = {"vulnerabilities": []}

        nuclei = NucleiScanner(self.target, timeout=self.timeout)
        results["vulnerabilities"].extend(nuclei.scan())

        techs = self.tech_data.get("technologies", [])
        cms_type = ""
        for t in techs:
            name_lower = t.get("name", "").lower()
            if name_lower in ("wordpress", "joomla", "drupal"):
                cms_type = name_lower
                break

        if cms_type:
            cms = CMSScanner(self.target, timeout=self.timeout)
            results["vulnerabilities"].extend(cms.run(cms_type=cms_type))

        urls = self.port_data.get("urls", [])
        if urls:
            sql = SQLMapChecker(self.target, timeout=self.timeout)
            results["vulnerabilities"].extend(sql.check_urls(urls=urls[:3]))

        return results

    def level3(self, technologies: list[dict] = None) -> dict:
        results = {"exploits": []}

        techs = technologies or self.tech_data.get("technologies", [])
        if techs:
            sploit = SearchsploitLookup(timeout=self.timeout)
            results["exploits"] = sploit.lookup_tech(techs)

        return results

    def run(self, level: int = 3) -> dict:
        results = {
            "target": self.target,
            "levels_run": [],
            "vulnerabilities": [],
            "exploits": [],
            "waf": {},
            "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        }

        if level >= 1:
            l1 = self.level1()
            results["vulnerabilities"].extend(l1.get("vulnerabilities", []))
            results["waf"] = l1.get("waf", {})
            results["levels_run"].append(1)

        if level >= 2:
            l2 = self.level2()
            results["vulnerabilities"].extend(l2.get("vulnerabilities", []))
            results["levels_run"].append(2)

        if level >= 3:
            l3 = self.level3()
            results["exploits"] = l3.get("exploits", [])
            results["levels_run"].append(3)

        for v in results["vulnerabilities"]:
            sev = v.get("severity", "low").lower()
            if sev in results["summary"]:
                results["summary"][sev] += 1
            else:
                results["summary"]["info"] += 1

        results["total_vulnerabilities"] = len(results["vulnerabilities"])
        results["total_exploits"] = len(results["exploits"])

        return results

from lib.passive.dns_enum import DNSEnumerator
from lib.passive.subdomain_find import SubdomainFinder
from lib.passive.whois_info import WhoisLookup
from lib.passive.email_harvest import EmailHarvester
from lib.passive.url_extract import URLExtractor
from lib.utils.helpers import merge_results


def run_passive(target: str, timeout: int = 60) -> dict:
    results = {"target": target}

    dns = DNSEnumerator(target, timeout=timeout)
    results["dns"] = dns.run()

    subs = SubdomainFinder(target, timeout=timeout)
    results["subdomains"] = subs.run()

    whois = WhoisLookup(target, timeout=timeout)
    results["whois"] = whois.lookup()

    email = EmailHarvester(target, timeout=timeout)
    results["emails"] = email.run()

    urls = URLExtractor(target, timeout=timeout)
    results["urls"] = urls.run()

    return results

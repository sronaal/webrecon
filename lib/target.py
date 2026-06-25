import os
import re


DOMAIN_REGEX = re.compile(
    r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
)


class TargetLoader:

    @staticmethod
    def validate_domain(domain: str) -> bool:
        return bool(DOMAIN_REGEX.match(domain.strip()))

    @staticmethod
    def load(domains: list[str] | None = None,
             filepath: str | None = None) -> list[str]:
        targets = []
        seen = set()

        if domains:
            for d in domains:
                d = d.strip().lower()
                if TargetLoader.validate_domain(d):
                    if d not in seen:
                        targets.append(d)
                        seen.add(d)

        if filepath:
            if not os.path.isfile(filepath):
                print(f"[!] Archivo no encontrado: {filepath}")
                return targets
            with open(filepath) as f:
                for line in f:
                    d = line.strip().lower()
                    if d and not d.startswith("#"):
                        if TargetLoader.validate_domain(d) and d not in seen:
                            targets.append(d)
                            seen.add(d)

        return targets

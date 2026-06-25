import json
import os


PATTERNS_DIR = os.path.dirname(os.path.abspath(__file__))

PATTERN_FILES = {
    "cms": "cms.json",
    "frameworks": "frameworks.json",
    "servers": "servers.json",
    "analytics": "analytics.json",
}


def load_patterns(category: str = None) -> dict:
    patterns = {}
    if category:
        files = {category: PATTERN_FILES.get(category)}
    else:
        files = PATTERN_FILES

    for key, filename in files.items():
        if filename is None:
            continue
        path = os.path.join(PATTERNS_DIR, filename)
        if os.path.isfile(path):
            with open(path) as f:
                patterns[key] = json.load(f)
        else:
            patterns[key] = []
    return patterns


def get_all_patterns() -> dict:
    return load_patterns()

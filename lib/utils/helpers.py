import os
import json
import subprocess
from datetime import datetime


def ensure_dir(path: str) -> str:
    os.makedirs(path, exist_ok=True)
    return path


def run_cmd(cmd: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout
    )


def safe_filename(domain: str) -> str:
    return domain.replace(".", "_").replace(":", "_")


def timestamp_now() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def output_path(base_dir: str, domain: str, subdir: str = "") -> str:
    safe = safe_filename(domain)
    path = os.path.join(base_dir, safe, subdir)
    return ensure_dir(path)


def load_json(path: str) -> dict | None:
    if not os.path.isfile(path):
        return None
    with open(path) as f:
        return json.load(f)


def save_json(path: str, data: dict):
    with open(path, "w") as f:
        json.dump(data, f, indent=2, default=str)


def merge_results(base: dict, new: dict) -> dict:
    merged = base.copy()
    for key, value in new.items():
        if key in merged:
            if isinstance(merged[key], list) and isinstance(value, list):
                merged[key] = list(set(merged[key] + value))
            elif isinstance(merged[key], dict) and isinstance(value, dict):
                merged[key] = merge_results(merged[key], value)
            else:
                merged[key] = value
        else:
            merged[key] = value
    return merged

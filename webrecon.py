#!/usr/bin/env python3

import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import yaml

from lib.banner import get_banner
from lib.cli import build_parser, resolve_strategy
from lib.utils.logger import Logger
from lib.utils.helpers import output_path, save_json, merge_results
from lib.utils.check_deps import verify_phase
from lib.target import TargetLoader


STRATEGY_CONFIGS = {
    "stealth": {
        "phases": ["passive", "tech_recon", "active", "vuln_scan"],
        "vuln_level": 1,
        "parallel": False,
        "rate_limit": 1,
        "nmap_opts": "-T1 -sS -sV",
        "dir_tool": "dirb",
        "dir_threads": 10,
    },
    "quick": {
        "phases": ["passive", "tech_recon", "active", "vuln_scan"],
        "vuln_level": 2,
        "parallel": True,
        "rate_limit": 0,
        "nmap_opts": "-T4 -sS -sV --top-ports 100",
        "dir_tool": "gobuster",
        "dir_threads": 50,
    },
    "aggressive": {
        "phases": ["passive", "tech_recon", "active", "vuln_scan"],
        "vuln_level": 3,
        "parallel": True,
        "rate_limit": 5000,
        "nmap_opts": "-T5 -sS -sV -sC -O --min-rate=10000",
        "dir_tool": "ffuf",
        "dir_threads": 200,
    },
    "full": {
        "phases": ["passive", "tech_recon", "active", "vuln_scan"],
        "vuln_level": 3,
        "parallel": True,
        "rate_limit": 0,
        "nmap_opts": "-sS -sV -sC -O",
        "dir_tool": "gobuster",
        "dir_threads": 50,
    },
    "safe": {
        "phases": ["passive", "tech_recon", "active"],
        "vuln_level": 1,
        "parallel": False,
        "rate_limit": 0,
        "nmap_opts": "-T3 -sV --script safe",
        "dir_tool": "dirb",
        "dir_threads": 20,
    },
    "web_focus": {
        "phases": ["tech_recon", "active", "vuln_scan"],
        "vuln_level": 3,
        "parallel": True,
        "rate_limit": 0,
        "nmap_opts": "-T4 -sV -p 80,443,8080,8443",
        "dir_tool": "ffuf",
        "dir_threads": 100,
    },
    "infra": {
        "phases": ["passive", "active", "vuln_scan"],
        "vuln_level": 2,
        "parallel": True,
        "rate_limit": 1000,
        "nmap_opts": "-T4 -sS -sV -O --top-ports 1000",
        "dir_tool": "gobuster",
        "dir_threads": 50,
    },
    "osint": {
        "phases": ["passive"],
        "vuln_level": 1,
        "parallel": False,
        "rate_limit": 0,
        "nmap_opts": "",
        "dir_tool": "",
        "dir_threads": 0,
    },
}


def load_config(path: str) -> dict:
    if os.path.isfile(path):
        with open(path) as f:
            return yaml.safe_load(f) or {}
    return {}


def resolve_phases(args) -> list[str]:
    strategy = resolve_strategy(args)
    strat_cfg = STRATEGY_CONFIGS.get(strategy, STRATEGY_CONFIGS["full"])

    order = strat_cfg["phases"]

    if args.all:
        return ["passive", "tech_recon", "active", "vuln_scan"]

    selected = []
    if args.passive and "passive" in order:
        selected.append("passive")
    if args.tech_recon and "tech_recon" in order:
        selected.append("tech_recon")
    if args.active and "active" in order:
        selected.append("active")
    if args.vuln and "vuln_scan" in order:
        selected.append("vuln_scan")

    for phase in order:
        if phase not in selected:
            selected.append(phase)

    return selected


def run_phase(phase: str, target: str, logger: Logger,
              prev_data: dict, config: dict, vuln_level: int,
              strategy_cfg: dict) -> dict:
    logger.step(f"Running phase: {phase}")

    deps = verify_phase(phase)
    missing = [t for t, v in deps.items() if not v["found"]]
    if missing:
        logger.warn(f"Missing tools: {', '.join(missing)}")

    timeout = config.get("general", {}).get("timeout", 60)

    if phase == "passive":
        from lib.passive.run import run_passive
        return run_passive(target, timeout=timeout)

    elif phase == "tech_recon":
        from lib.tech_recon.core import TechRecon
        deep = config.get("tech_recon", {}).get("deep_detect", True)
        recon = TechRecon(target, timeout=timeout, deep=deep)
        return recon.run()

    elif phase == "active":
        from lib.active.run import run_active
        active_config = config.get("active", {})
        ports_cfg = active_config.get("port_scan", {}).get("ports", "top-1000")
        wordlist = active_config.get("dir_enum", {}).get("wordlist", "")
        return run_active(target, ports=ports_cfg, wordlist=wordlist, timeout=timeout)

    elif phase == "vuln_scan":
        from lib.vuln_scan.run import run_vuln
        tech_data = prev_data.get("tech_recon", {})
        port_data = prev_data.get("active", {})
        return run_vuln(target, level=vuln_level, tech_data=tech_data,
                        port_data=port_data, timeout=timeout * 2)

    return {}


def generate_reports(target: str, all_data: dict, phases: list[str],
                     formats: list[str], base_output: str, logger: Logger):
    for fmt in formats:
        try:
            if fmt == "json":
                from lib.output.json_report import JSONReport
                path = JSONReport(base_output).generate(target, all_data)
            elif fmt == "txt":
                from lib.output.txt_report import TXTReport
                path = TXTReport(base_output).generate(target, all_data)
            elif fmt == "html":
                from lib.output.html_report import HTMLReport
                path = HTMLReport(base_output).generate(target, all_data, phases)
            logger.success(f"Report {fmt.upper()} generated: {path}")
        except Exception as e:
            logger.error(f"Error generating {fmt} report: {e}")


def main():
    parser = build_parser()

    if len(sys.argv) == 1:
        print(get_banner())
        parser.print_help()
        sys.exit(0)

    args = parser.parse_args()

    if args.requirements_install:
        from lib.installer import install_all
        install_all(auto_yes=args.yes)
        sys.exit(0)

    if not args.targets and not args.targets_file:
        print(get_banner())
        parser.print_help()
        sys.exit(1)

    logger = Logger(verbose=args.verbose, quiet=args.quiet)

    strategy = resolve_strategy(args)
    strategy_cfg = STRATEGY_CONFIGS.get(strategy, STRATEGY_CONFIGS["full"])

    config = load_config(args.config)
    logger.debug(f"Config loaded from: {args.config}")

    loader = TargetLoader()
    targets = loader.load(domains=args.targets, filepath=args.targets_file)

    if not targets:
        logger.error("No valid targets found")
        sys.exit(1)

    logger.info(f"Targets loaded: {len(targets)}")
    for t in targets:
        logger.info(f"  -> {t}")

    phases = resolve_phases(args)
    if not phases:
        logger.info("No phases selected. Use -a to run all.")
        sys.exit(0)

    vuln_level = strategy_cfg["vuln_level"]
    if args.safe:
        vuln_level = 1

    output_formats = getattr(args, "output", ["json", "html", "txt"])
    base_output = getattr(args, "output_dir", "output")

    logger.info(f"Strategy: {strategy.upper()} | Phases: {', '.join(phases)}")
    logger.info(f"Vuln level: {vuln_level} | Output: {', '.join(output_formats)} in {base_output}")

    for target in targets:
        start = time.time()
        logger.section(f"Starting webrecon on: {target}")

        session_data = {}

        for phase in phases:
            try:
                phase_data = run_phase(
                    phase, target, logger, session_data, config,
                    vuln_level, strategy_cfg
                )
                session_data[phase] = phase_data
                logger.success(f"Phase '{phase}' completed for {target}")
            except Exception as e:
                logger.error(f"Error in phase '{phase}' for {target}: {e}")
                if args.verbose:
                    import traceback
                    logger.debug(traceback.format_exc())

        elapsed = time.time() - start
        logger.info(f"Total time for {target}: {elapsed:.1f}s")

        if session_data:
            generate_reports(target, session_data, phases,
                             output_formats, base_output, logger)

    logger.section("Process completed")
    logger.result("Targets processed", str(len(targets)))
    logger.result("Phases executed", ", ".join(phases))
    logger.result("Strategy", strategy.upper())


if __name__ == "__main__":
    main()

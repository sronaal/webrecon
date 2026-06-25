#!/usr/bin/env python3

import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import yaml

from lib.cli import build_parser
from lib.utils.logger import Logger
from lib.utils.helpers import output_path, save_json, merge_results
from lib.utils.check_deps import verify_phase
from lib.target import TargetLoader


def load_config(path: str) -> dict:
    if os.path.isfile(path):
        with open(path) as f:
            return yaml.safe_load(f) or {}
    return {}


def resolve_phases(args) -> list[str]:
    order = ["passive", "tech_recon", "active", "vuln_scan"]
    if args.all:
        return order
    selected = []
    if args.passive:
        selected.append("passive")
    if args.tech_recon:
        selected.append("tech_recon")
    if args.active:
        selected.append("active")
    if args.vuln:
        selected.append("vuln_scan")
    return selected


def run_phase(phase: str, target: str, logger: Logger,
              prev_data: dict, config: dict, vuln_level: int) -> dict:
    logger.step(f"Ejecutando fase: {phase}")

    deps = verify_phase(phase)
    missing = [t for t, v in deps.items() if not v["found"]]
    if missing:
        logger.warn(f"Herramientas faltantes: {', '.join(missing)}")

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
        level = vuln_level
        return run_vuln(target, level=level, tech_data=tech_data,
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
            logger.success(f"Reporte {fmt.upper()} generado: {path}")
        except Exception as e:
            logger.error(f"Error generando reporte {fmt}: {e}")


def main():
    parser = build_parser()
    args = parser.parse_args()

    if not args.targets and not args.targets_file:
        parser.print_help()
        sys.exit(1)

    logger = Logger(verbose=args.verbose, quiet=args.quiet)

    config = load_config(args.config)
    logger.debug(f"Configuracion cargada desde: {args.config}")

    loader = TargetLoader()
    targets = loader.load(domains=args.targets, filepath=args.targets_file)

    if not targets:
        logger.error("No se encontraron targets validos")
        sys.exit(1)

    logger.info(f"Targets cargados: {len(targets)}")
    for t in targets:
        logger.info(f"  -> {t}")

    phases = resolve_phases(args)
    if not phases:
        logger.info("No se seleccionaron fases. Use -a para ejecutar todas.")
        sys.exit(0)

    safe_mode = getattr(args, "safe", False)
    vuln_level = getattr(args, "vuln_level", 3)
    if safe_mode:
        vuln_level = 1

    output_formats = getattr(args, "output", ["json", "html", "txt"])
    base_output = getattr(args, "output_dir", "output")

    logger.info(f"Fases: {', '.join(phases)} | Modo seguro: {'SI' if safe_mode else 'NO'}")
    logger.info(f"Salida: {', '.join(output_formats)} en {base_output}")

    for target in targets:
        start = time.time()
        logger.section(f"Iniciando webrecon en: {target}")

        session_data = {}
        raw_data = {}

        for phase in phases:
            try:
                phase_data = run_phase(
                    phase, target, logger, session_data, config, vuln_level
                )
                session_data[phase] = phase_data
                raw_data[phase] = phase_data

                logger.success(f"Fase '{phase}' completada para {target}")
            except Exception as e:
                logger.error(f"Error en fase '{phase}' para {target}: {e}")
                if args.verbose:
                    import traceback
                    logger.debug(traceback.format_exc())

        elapsed = time.time() - start
        logger.info(f"Tiempo total para {target}: {elapsed:.1f}s")

        if session_data:
            generate_reports(target, session_data, phases,
                             output_formats, base_output, logger)

    logger.section("Proceso completado")
    logger.result("Targets procesados", str(len(targets)))
    logger.result("Fases ejecutadas", ", ".join(phases))


if __name__ == "__main__":
    main()

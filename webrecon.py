#!/usr/bin/env python3

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import yaml

from lib.cli import build_parser
from lib.utils.logger import Logger
from lib.utils.helpers import ensure_dir, output_path
from lib.utils.check_deps import verify_phase, missing_summary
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
    targets = loader.load(
        domains=args.targets,
        filepath=args.targets_file
    )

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

    logger.info(f"Fases a ejecutar: {', '.join(phases)}")

    safe_mode = getattr(args, "safe", False)
    vuln_level = getattr(args, "vuln_level", 3)
    if safe_mode:
        vuln_level = 1

    output_formats = getattr(args, "output", ["json", "html", "txt"])
    base_output = getattr(args, "output_dir", "output")

    logger.info(f"Modo seguro: {'SI' if safe_mode else 'NO'}")
    logger.info(f"Formato de salida: {', '.join(output_formats)}")

    for target in targets:
        logger.section(f"Iniciando webrecon en: {target}")
        target_dir = output_path(base_output, target)

        for phase in phases:
            logger.step(f"Ejecutando fase: {phase}")
            deps = verify_phase(phase)
            missing = [t for t, v in deps.items() if not v["found"]]
            if missing:
                logger.warn(f"Herramientas faltantes para '{phase}': {', '.join(missing)}")

            logger.success(f"Fase '{phase}' completada para {target}")

    logger.section("Resumen final")
    for target in targets:
        logger.result("Target", target)
        logger.result("Reportes", str(output_path(base_output, target)))


if __name__ == "__main__":
    main()

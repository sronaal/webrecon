#!/usr/bin/env python3

import argparse
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib.cli import build_parser
from lib.utils.logger import Logger
from lib.target import TargetLoader


def main():
    parser = build_parser()
    args = parser.parse_args()

    if not args.targets and not args.targets_file:
        parser.print_help()
        sys.exit(1)

    logger = Logger(verbose=args.verbose, quiet=args.quiet)

    loader = TargetLoader()
    targets = loader.load(
        domains=args.targets,
        filepath=args.targets_file
    )

    logger.info(f"Targets cargados: {len(targets)}")
    for t in targets:
        logger.info(f"  -> {t}")

    phase_modules = []

    if args.passive or args.all:
        phase_modules.append("passive")
    if args.tech_recon or args.all:
        phase_modules.append("tech_recon")
    if args.active or args.all:
        phase_modules.append("active")
    if args.vuln or args.all:
        phase_modules.append("vuln_scan")
    if args.all:
        phase_modules = ["passive", "tech_recon", "active", "vuln_scan"]

    logger.info(f"Fases a ejecutar: {', '.join(phase_modules) if phase_modules else 'ninguna'}")

    for target in targets:
        logger.section(f"Iniciando webrecon en: {target}")
        for phase in phase_modules:
            logger.step(f"Ejecutando fase: {phase}")
            logger.info(f"Fase {phase} completada")


if __name__ == "__main__":
    main()

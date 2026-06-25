import argparse


def build_parser():
    parser = argparse.ArgumentParser(
        prog="webrecon",
        description="Herramienta automatizada de reconocimiento web (pasivo + activo + vulnerabilidades)",
        epilog="Ejemplo: %(prog)s -t example.com -a"
    )

    target_group = parser.add_argument_group("Targets")
    target_group.add_argument(
        "-t", "--targets",
        nargs="+",
        dest="targets",
        help="Dominios objetivo (ej: -t example.com test.com)"
    )
    target_group.add_argument(
        "-f", "--targets-file",
        dest="targets_file",
        help="Archivo con lista de dominios (uno por linea)"
    )

    phase_group = parser.add_argument_group("Fases")
    phase_group.add_argument(
        "-a", "--all",
        action="store_true",
        help="Ejecutar todas las fases (pasivo + tech_recon + activo + vuln)"
    )
    phase_group.add_argument(
        "--passive",
        action="store_true",
        help="Ejecutar solo reconocimiento pasivo"
    )
    phase_group.add_argument(
        "--tech-recon",
        action="store_true",
        help="Ejecutar solo reconocimiento de tecnologias"
    )
    phase_group.add_argument(
        "--active",
        action="store_true",
        help="Ejecutar solo reconocimiento activo"
    )
    phase_group.add_argument(
        "--vuln",
        action="store_true",
        help="Ejecutar solo escaneo de vulnerabilidades"
    )

    vuln_group = parser.add_argument_group("Escaneo de vulnerabilidades")
    vuln_group.add_argument(
        "--vuln-level",
        type=int,
        choices=[1, 2, 3],
        default=3,
        help="Nivel de profundidad del escaneo de vulnerabilidades (1-3)"
    )
    vuln_group.add_argument(
        "--vuln-only",
        action="store_true",
        help="Ejecutar solo escaneo de vulnerabilidades (requiere resultados previos)"
    )
    vuln_group.add_argument(
        "--safe",
        action="store_true",
        help="Modo seguro: solo nivel 1 de vulnerabilidades (no intrusivo)"
    )

    output_group = parser.add_argument_group("Salida")
    output_group.add_argument(
        "-o", "--output",
        nargs="+",
        choices=["json", "html", "txt"],
        default=["json", "html", "txt"],
        help="Formatos de salida (default: json html txt)"
    )
    output_group.add_argument(
        "--output-dir",
        dest="output_dir",
        default="output",
        help="Directorio de salida para los reportes"
    )

    config_group = parser.add_argument_group("Configuracion")
    config_group.add_argument(
        "-c", "--config",
        default="config.yaml",
        help="Ruta al archivo de configuracion YAML"
    )

    misc_group = parser.add_argument_group("General")
    misc_group.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Salida detallada (debug)"
    )
    misc_group.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Modo silencioso (solo errores y resumen)"
    )

    return parser

"""Linea de comandos:

    python -m fgaudit auditar --config datos/fortigate_inseguro.conf --salida salida
    python -m fgaudit listar

Codigos de salida de `auditar` (para usarlo en un pipeline de CI o en un script):
    0  sin hallazgos de la severidad indicada en --falla-desde (por defecto: critica) o mas grave
    1  hay hallazgos de esa severidad o mas grave
    2  error: el archivo no existe o los argumentos estan mal
"""

import argparse
import sys
from pathlib import Path

from fgaudit import informe
from fgaudit.auditoria import auditar
from fgaudit.chequeos import TODOS
from fgaudit.modelos import SEVERIDADES
from fgaudit.parser import leer_archivo


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fgaudit", description="Auditor de configuracion de FortiGate (FortiOS 7.x)")
    sub = parser.add_subparsers(dest="comando", required=True)

    p_aud = sub.add_parser("auditar", help="revisa un backup o 'show full-configuration' y escribe los informes")
    p_aud.add_argument("--config", required=True, help="archivo de configuracion de FortiOS")
    p_aud.add_argument("--salida", default="salida", help="carpeta para informe.md y hallazgos.json")
    p_aud.add_argument("--falla-desde", choices=SEVERIDADES, default="critica",
                       help="severidad minima que hace salir con codigo 1 (por defecto: critica)")

    sub.add_parser("listar", help="muestra los chequeos disponibles")

    args = parser.parse_args(argv)
    if args.comando == "listar":
        return _listar()
    return _auditar(Path(args.config), Path(args.salida), args.falla_desde)


def _listar() -> int:
    for c in TODOS:
        print(informe.sin_tildes(f"{c.id} [{c.severidad:>7}] {c.titulo}  (ISO 27001: {', '.join(c.iso)})"))
    return 0


def _auditar(ruta: Path, carpeta: Path, falla_desde: str) -> int:
    if not ruta.is_file():
        print(f"error: el archivo {ruta} no existe", file=sys.stderr)
        return 2

    config = leer_archivo(ruta)
    auditoria = auditar(config, ruta.as_posix())

    carpeta.mkdir(parents=True, exist_ok=True)
    (carpeta / "hallazgos.json").write_text(informe.a_json(auditoria), encoding="utf-8")
    (carpeta / "informe.md").write_text(informe.a_markdown(auditoria), encoding="utf-8")

    print(informe.a_consola(auditoria))
    # un "0 hallazgos" sobre un archivo mal leido pareceria un firewall limpio: por eso se avisa
    for aviso in auditoria.avisos:
        print(f"aviso: {informe.sin_tildes(aviso)}")
    print(f"informe en {(carpeta / 'informe.md').as_posix()} y {(carpeta / 'hallazgos.json').as_posix()}")

    limite = SEVERIDADES.index(falla_desde)
    graves = [r for r in auditoria.fallas if SEVERIDADES.index(r.chequeo.severidad) <= limite]
    if graves:
        print(f"resultado: {len(graves)} chequeos de severidad {falla_desde} o mas grave -> codigo de salida 1")
        return 1
    print(f"resultado: sin hallazgos de severidad {falla_desde} o mas grave -> codigo de salida 0")
    return 0

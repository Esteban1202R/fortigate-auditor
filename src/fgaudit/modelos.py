"""Las piezas de una auditoria: el chequeo (la regla), la evidencia (donde se ve) y el resultado."""

from collections.abc import Callable
from dataclasses import dataclass, field

from fgaudit.parser import Configuracion

SEVERIDADES = ("critica", "alta", "media", "baja")


class NoEvaluable(Exception):
    """El chequeo no se puede decidir con lo que trae el archivo (por ejemplo, falta el encabezado de version).

    No es un "cumple" ni un "falla": se reporta aparte para que el analista lo verifique a mano.
    """


@dataclass(frozen=True)
class Evidencia:
    """Donde se ve el problema dentro del archivo, para que cualquiera lo pueda comprobar."""

    seccion: str  # por ejemplo "firewall policy"
    objeto: str  # por ejemplo 'politica 3 "lan a internet"' o 'interfaz "wan1"'
    linea: int | None  # None cuando el problema es que algo NO esta configurado
    detalle: str
    vdom: str | None = None

    def a_dict(self) -> dict:
        return {"seccion": self.seccion, "objeto": self.objeto, "linea": self.linea, "detalle": self.detalle,
                "vdom": self.vdom}


@dataclass(frozen=True)
class Chequeo:
    """Una regla de auditoria con todo lo que necesita el informe: que revisa, por que y como se corrige."""

    id: str
    titulo: str
    severidad: str
    iso: tuple[str, ...]  # controles del Anexo A de ISO/IEC 27001:2022
    cis: str  # seccion y recomendacion del CIS FortiGate Benchmark a la que se parece
    explicacion: str
    recomendacion: str
    correccion: str  # comandos de la CLI de FortiOS
    revisar: Callable[[Configuracion], list[Evidencia]] = field(repr=False, compare=False)


@dataclass(frozen=True)
class Resultado:
    chequeo: Chequeo
    estado: str  # "cumple", "falla" o "no_evaluable"
    evidencias: list[Evidencia]
    nota: str = ""  # por que no se pudo evaluar

    def a_dict(self) -> dict:
        c = self.chequeo
        return {"id": c.id, "titulo": c.titulo, "severidad": c.severidad, "estado": self.estado,
                "iso27001": list(c.iso), "cis": c.cis, "explicacion": c.explicacion,
                "recomendacion": c.recomendacion, "correccion_cli": c.correccion, "nota": self.nota,
                "evidencias": [e.a_dict() for e in self.evidencias]}

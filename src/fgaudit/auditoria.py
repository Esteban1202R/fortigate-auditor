"""Corre los chequeos sobre una configuracion y calcula el cumplimiento."""

from dataclasses import dataclass, field
from datetime import UTC, datetime

from fgaudit.chequeos import TODOS
from fgaudit.modelos import SEVERIDADES, Chequeo, NoEvaluable, Resultado
from fgaudit.parser import Configuracion


@dataclass
class Auditoria:
    archivo: str
    hostname: str | None
    modelo: str | None
    version: str | None
    vdoms: list[str]
    total_lineas: int
    resultados: list[Resultado]
    avisos: list[str]
    fecha: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def fallas(self) -> list[Resultado]:
        """Los chequeos que fallan, de lo mas grave a lo menos grave."""
        fallan = [r for r in self.resultados if r.estado == "falla"]
        return sorted(fallan, key=lambda r: (SEVERIDADES.index(r.chequeo.severidad), r.chequeo.id))

    @property
    def evaluados(self) -> list[Resultado]:
        return [r for r in self.resultados if r.estado != "no_evaluable"]

    @property
    def cumplimiento(self) -> float:
        """Porcentaje de chequeos evaluados que cumplen. Lo no evaluable no suma ni resta."""
        if not self.evaluados:
            return 0.0
        cumplen = sum(1 for r in self.evaluados if r.estado == "cumple")
        return round(100 * cumplen / len(self.evaluados), 1)

    def por_severidad(self) -> dict[str, int]:
        conteo = dict.fromkeys(SEVERIDADES, 0)
        for r in self.fallas:
            conteo[r.chequeo.severidad] += 1
        return conteo

    @property
    def hay_criticos(self) -> bool:
        return self.por_severidad()["critica"] > 0


def auditar(config: Configuracion, archivo: str = "", chequeos: list[Chequeo] | None = None) -> Auditoria:
    resultados = []
    for chequeo in TODOS if chequeos is None else chequeos:
        try:
            evidencias = chequeo.revisar(config)
        except NoEvaluable as e:
            resultados.append(Resultado(chequeo, "no_evaluable", [], str(e)))
            continue
        except Exception as e:  # un chequeo con un bug no debe esconder los resultados de los demas
            resultados.append(Resultado(chequeo, "no_evaluable", [], f"error interno del chequeo: {e!r}"))
            continue
        resultados.append(Resultado(chequeo, "falla" if evidencias else "cumple", evidencias))

    glob = config.seccion("system global")
    enc = config.encabezado
    return Auditoria(
        archivo=archivo,
        hostname=glob.valor("hostname") if glob else None,
        modelo=enc.modelo if enc else None,
        version=enc.version_texto if enc else None,
        vdoms=config.vdoms(),
        total_lineas=config.total_lineas,
        resultados=resultados,
        avisos=list(config.avisos),
    )

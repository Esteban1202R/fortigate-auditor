from pathlib import Path

from fgaudit.auditoria import auditar
from fgaudit.chequeos import TODOS
from fgaudit.modelos import Evidencia, NoEvaluable
from fgaudit.parser import leer, leer_archivo

EJEMPLOS = Path(__file__).parent.parent / "datos"


def test_hay_al_menos_doce_chequeos_completos_y_sin_ids_repetidos():
    assert len(TODOS) >= 12
    assert len({c.id for c in TODOS}) == len(TODOS)
    for c in TODOS:
        assert c.severidad in ("critica", "alta", "media", "baja")
        assert c.iso and c.cis and c.explicacion and c.recomendacion and c.correccion


def test_la_configuracion_insegura_falla_todos_los_chequeos():
    auditoria = auditar(leer_archivo(EJEMPLOS / "fortigate_inseguro.conf"), "fortigate_inseguro.conf")

    assert [r.chequeo.id for r in auditoria.resultados if r.estado != "falla"] == []
    assert auditoria.cumplimiento == 0.0
    assert auditoria.hay_criticos
    assert auditoria.hostname == "fw-sucursal-lab"
    assert auditoria.version == "7.0.12"
    assert auditoria.avisos == []


def test_la_configuracion_endurecida_cumple_todo():
    auditoria = auditar(leer_archivo(EJEMPLOS / "fortigate_endurecido.conf"), "fortigate_endurecido.conf")

    assert [(r.chequeo.id, r.evidencias) for r in auditoria.resultados if r.estado != "cumple"] == []
    assert auditoria.cumplimiento == 100.0
    assert not auditoria.hay_criticos
    assert auditoria.avisos == []


def test_cumplimiento_excluye_lo_no_evaluable_y_cuenta_por_severidad():
    # sin encabezado (FG-017) ni bloque ntp (FG-015): esos dos no se pueden evaluar
    auditoria = auditar(leer("config system global\n    set admintimeout 60\nend\n"))

    estados = {r.chequeo.id: r.estado for r in auditoria.resultados}
    assert estados["FG-015"] == "no_evaluable" and estados["FG-017"] == "no_evaluable"
    assert estados["FG-013"] == "falla"
    evaluados = len(TODOS) - 2
    fallan = sum(1 for r in auditoria.resultados if r.estado == "falla")
    assert auditoria.cumplimiento == round(100 * (evaluados - fallan) / evaluados, 1)
    assert sum(auditoria.por_severidad().values()) == fallan
    assert set(auditoria.por_severidad()) == {"critica", "alta", "media", "baja"}


def test_los_hallazgos_salen_ordenados_por_severidad():
    auditoria = auditar(leer_archivo(EJEMPLOS / "fortigate_inseguro.conf"))

    orden = ["critica", "alta", "media", "baja"]
    severidades = [orden.index(r.chequeo.severidad) for r in auditoria.fallas]
    assert severidades == sorted(severidades)


def test_un_chequeo_que_explota_no_tumba_la_auditoria():
    from fgaudit.modelos import Chequeo

    def roto(config):
        raise ValueError("dato inesperado")

    def sin_datos(config):
        raise NoEvaluable("falta algo")

    def bien(config) -> list[Evidencia]:
        return []

    base = {"titulo": "t", "severidad": "baja", "iso": ("8.9",), "cis": "c", "explicacion": "e",
            "recomendacion": "r", "correccion": "x"}
    chequeos = [Chequeo(id="X-1", revisar=roto, **base), Chequeo(id="X-2", revisar=sin_datos, **base),
                Chequeo(id="X-3", revisar=bien, **base)]

    auditoria = auditar(leer(""), chequeos=chequeos)

    assert [r.estado for r in auditoria.resultados] == ["no_evaluable", "no_evaluable", "cumple"]
    assert "dato inesperado" in auditoria.resultados[0].nota
    assert auditoria.cumplimiento == 100.0


def test_las_evidencias_dicen_de_que_vdom_vienen():
    texto = ("config vdom\nedit root\nnext\nedit dmz\nnext\nend\n"
             "config vdom\nedit dmz\nconfig firewall policy\n    edit 9\n        set status disable\n"
             "    next\nend\nend\n")

    auditoria = auditar(leer(texto))

    [fg005] = [r for r in auditoria.fallas if r.chequeo.id == "FG-005"]
    assert fg005.evidencias[0].vdom == "dmz"
    assert auditoria.vdoms == ["root", "dmz"]

import json
from pathlib import Path

from fgaudit import informe
from fgaudit.auditoria import auditar
from fgaudit.parser import leer, leer_archivo

EJEMPLOS = Path(__file__).parent.parent / "datos"


def _auditoria(nombre: str):
    return auditar(leer_archivo(EJEMPLOS / nombre), f"datos/{nombre}")


def test_json_trae_resumen_equipo_y_evidencias_con_linea():
    datos = json.loads(informe.a_json(_auditoria("fortigate_inseguro.conf")))

    assert datos["equipo"] == {"hostname": "fw-sucursal-lab", "modelo": "FGT60F", "version": "7.0.12",
                               "vdoms": []}
    assert datos["resumen"]["cumplimiento"] == 0.0
    assert datos["resumen"]["por_severidad"]["critica"] == 3
    fg001 = next(r for r in datos["resultados"] if r["id"] == "FG-001")
    assert fg001["estado"] == "falla"
    assert fg001["iso27001"] == ["5.15", "8.20", "8.22"]
    assert fg001["evidencias"][0]["linea"] > 0
    assert "config firewall policy" in fg001["correccion_cli"]


def test_markdown_tiene_resumen_tabla_detalle_y_mapeo_iso():
    md = informe.a_markdown(_auditoria("fortigate_inseguro.conf"))

    assert md.startswith("# Informe de auditoría de configuración FortiGate")
    for titulo in ("## Resumen ejecutivo", "## Hallazgos", "## Detalle y corrección", "## Mapeo a ISO/IEC 27001:2022"):
        assert titulo in md
    assert "| FG-001 | crítica |" in md
    assert "```\nconfig firewall policy" in md
    assert "| 8.15 | Registro de eventos |" in md


def test_markdown_de_una_configuracion_limpia_lo_dice():
    md = informe.a_markdown(_auditoria("fortigate_endurecido.conf"))

    assert "100.0 %" in md
    assert "No se encontraron hallazgos" in md


def test_consola_resume_en_pocas_lineas():
    texto = informe.a_consola(_auditoria("fortigate_inseguro.conf"))

    assert "cumplimiento 0.0 %" in texto
    assert "[critica] FG-001" in texto
    assert len(texto.splitlines()) < 40


def test_markdown_agrega_la_columna_vdom_solo_si_hace_falta():
    texto = ("config vdom\nedit dmz\nconfig firewall policy\n    edit 9\n        set status disable\n"
             "    next\nend\nend\n")
    md =informe.a_markdown(auditar(leer(texto), "vdoms.conf"))

    assert "| Línea | Sección | Objeto | Detalle | VDOM |" in md
    assert "| 5 | firewall policy | política 9 | set status disable | dmz |" in md

import json
from pathlib import Path

from fgaudit.cli import main

EJEMPLOS = Path(__file__).parent.parent / "datos"


def test_auditar_configuracion_insegura_escribe_informes_y_sale_con_1(tmp_path, capsys):
    codigo = main(["auditar", "--config", str(EJEMPLOS / "fortigate_inseguro.conf"), "--salida", str(tmp_path)])

    assert codigo == 1  # hay hallazgos criticos: un pipeline de CI debe detenerse
    datos = json.loads((tmp_path / "hallazgos.json").read_text(encoding="utf-8"))
    assert datos["resumen"]["fallan"] == 17
    assert (tmp_path / "informe.md").read_text(encoding="utf-8").startswith("# Informe de auditoría")
    assert "codigo de salida 1" in capsys.readouterr().out


def test_auditar_configuracion_endurecida_sale_con_0(tmp_path):
    assert main(["auditar", "--config", str(EJEMPLOS / "fortigate_endurecido.conf"), "--salida", str(tmp_path)]) == 0


def test_falla_desde_permite_un_umbral_mas_estricto(tmp_path, datos):
    config = tmp_path / "solo_media.conf"
    config.write_text("config system global\n    set admintimeout 60\nend\n"
                      "config system ntp\n    set ntpsync enable\nend\n"
                      'config log syslogd setting\n    set status enable\n    set server "192.168.50.10"\nend\n'
                      "config system password-policy\n    set status enable\n    set minimum-length 14\nend\n",
                      encoding="utf-8")

    assert main(["auditar", "--config", str(config), "--salida", str(tmp_path / "a")]) == 0
    assert main(["auditar", "--config", str(config), "--salida", str(tmp_path / "b"), "--falla-desde", "media"]) == 1


def test_archivo_inexistente_sale_con_2(tmp_path, capsys):
    assert main(["auditar", "--config", str(tmp_path / "no-existe.conf"), "--salida", str(tmp_path)]) == 2
    assert "no existe" in capsys.readouterr().err


def test_avisa_lo_que_no_pudo_leer(tmp_path, capsys, datos):
    config = tmp_path / "roto.conf"
    config.write_text("config system global\n    set admintimeout 5\n", encoding="utf-8")

    main(["auditar", "--config", str(config), "--salida", str(tmp_path / "s")])

    assert "aviso:" in capsys.readouterr().out


def test_listar_muestra_los_chequeos(capsys):
    assert main(["listar"]) == 0
    salida = capsys.readouterr().out
    assert "FG-001" in salida and "FG-017" in salida

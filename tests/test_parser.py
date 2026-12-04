import pytest

from fgaudit.parser import dividir, leer, leer_archivo


@pytest.mark.parametrize(("linea", "esperado"), [
    ('set srcaddr "all"', ["set", "srcaddr", "all"]),
    ("set allowaccess ping https ssh", ["set", "allowaccess", "ping", "https", "ssh"]),
    ('set member "LAN corp" "VPN usuarios"', ["set", "member", "LAN corp", "VPN usuarios"]),
    ('set comments "dice \\"hola\\""', ["set", "comments", 'dice "hola"']),
    ('set alias ""', ["set", "alias", ""]),
    ("set trusthost1 192.168.10.0 255.255.255.0", ["set", "trusthost1", "192.168.10.0", "255.255.255.0"]),
    ("set name 'comilla simple'", ["set", "name", "comilla simple"]),
    ("   set   espacios    de   sobra  ", ["set", "espacios", "de", "sobra"]),
])
def test_dividir_respeta_comillas_y_varios_valores(linea, esperado):
    assert dividir(linea) == esperado


def test_bloque_con_entradas_y_numeros_de_linea():
    config = leer(
        "config firewall address\n"
        '    edit "red-lan"\n'
        "        set subnet 192.168.10.0 255.255.255.0\n"
        "    next\n"
        "end\n"
    )

    bloque = config.seccion("firewall address")
    entrada = bloque.entrada("red-lan")
    assert bloque.linea == 1
    assert entrada.linea == 2
    assert entrada.valores("subnet") == ["192.168.10.0", "255.255.255.0"]
    assert entrada.ajuste("subnet").linea == 3
    assert entrada.ajuste("subnet").texto == "set subnet 192.168.10.0 255.255.255.0"
    assert config.avisos == []


def test_ajustes_directos_en_un_bloque_sin_edit():
    config = leer('config system global\n    set admintimeout 30\n    set hostname "fw-lab"\nend\n')

    glob = config.seccion("system global")
    assert glob.valor("admintimeout") == "30"
    assert glob.valor("hostname") == "fw-lab"
    assert glob.valor("no-existe", "defecto") == "defecto"
    assert glob.valores("no-existe") == []


def test_config_anidado_dentro_de_un_edit_vuelve_al_edit_al_cerrar():
    config = leer(
        "config system interface\n"
        '    edit "port1"\n'
        "        set role lan\n"
        "        config ipv6\n"
        "            set ip6-mode static\n"
        "        end\n"
        "        set allowaccess ping\n"
        "    next\n"
        "end\n"
    )

    puerto = config.seccion("system interface").entrada("port1")
    assert puerto.valor("allowaccess") == "ping"  # el set despues del end anidado es del edit, no del config
    assert puerto.bloque("ipv6").valor("ip6-mode") == "static"


def test_config_anidado_directo_en_un_bloque():
    config = leer(
        "config system sdwan\n"
        "    set status enable\n"
        "    config zone\n"
        '        edit "virtual-wan-link"\n'
        "        next\n"
        "    end\n"
        "end\n"
    )

    sdwan = config.seccion("system sdwan")
    assert sdwan.valor("status") == "enable"
    assert list(sdwan.bloque("zone").entradas) == ["virtual-wan-link"]


def test_unset_borra_el_valor_y_queda_registrado():
    config = leer("config system global\n    set admintimeout 480\n    unset admintimeout\nend\n")

    glob = config.seccion("system global")
    assert glob.valor("admintimeout") is None
    assert glob.anulados == {"admintimeout": 3}


def test_append_agrega_valores():
    config = leer('config firewall policy\n    edit 1\n        set service "HTTPS"\n        append service "DNS"\n'
                  "    next\nend\n")

    assert config.seccion("firewall policy").entrada("1").valores("service") == ["HTTPS", "DNS"]


def test_comentarios_lineas_vacias_y_encabezado_de_version():
    config = leer(
        "#config-version=FGT60F-7.2.8-FW-build1639-240313:opmode=0:vdom=0:user=admin\n"
        "#conf_file_ver=42\n"
        "\n"
        "# un comentario cualquiera\n"
        "config system global\n"
        '    set hostname "fw"\n'
        "end\n"
    )

    assert config.encabezado.modelo == "FGT60F"
    assert config.encabezado.version == (7, 2, 8)
    assert config.encabezado.build == "1639"
    assert config.encabezado.linea == 1
    assert config.seccion("system global").ajuste("hostname").linea == 6
    assert config.avisos == []


def test_sin_encabezado_la_version_queda_vacia():
    assert leer("config system global\nend\n").encabezado is None


def test_crlf_y_bom(tmp_path):
    ruta = tmp_path / "backup.conf"
    ruta.write_bytes("﻿config system global\r\n    set admintimeout 5\r\nend\r\n".encode())

    config = leer_archivo(ruta)

    assert config.seccion("system global").valor("admintimeout") == "5"
    assert config.seccion("system global").ajuste("admintimeout").linea == 2


def test_valores_entre_comillas_de_varias_lineas(datos):
    config = leer_archivo(datos / "multilinea.conf")

    buffer = config.seccion("system replacemsg admin pre_admin-disclaimer-text").valor("buffer")
    assert "config firewall policy\nend" in buffer  # el "end" de adentro es texto, no cierra el bloque
    certificado = config.seccion("vpn certificate local").entrada("cert-lab")
    assert certificado.valor("certificate").endswith("-----END CERTIFICATE-----")
    assert certificado.valor("comments") == 'dice "hola" y sigue'
    assert config.seccion("system global").ajuste("hostname").linea == 19
    assert config.avisos == []


def test_envoltorios_de_vdom(datos):
    config = leer_archivo(datos / "multi_vdom.conf")

    assert config.vdoms() == ["root", "dmz"]
    assert config.seccion("system global").valor("hostname") == "fw-lab-vdom"
    politicas = config.secciones("firewall policy")
    assert [(vdom, list(b.entradas)) for vdom, b in politicas] == [("root", ["1"]), ("dmz", ["7"])]
    assert politicas[1][1].entrada("7").linea == 40
    [(vdom, interfaces)] = config.secciones("system interface")
    assert vdom == "global"
    assert interfaces.entrada("wan1").valor("role") == "wan"
    assert config.avisos == []


def test_secciones_desconocidas_se_leen_igual():
    config = leer("config sistema inventado nuevo\n    edit 1\n        set algo raro\n    next\nend\n")

    assert config.seccion("sistema inventado nuevo").entrada("1").valor("algo") == "raro"
    assert config.avisos == []


def test_bloques_repetidos_se_combinan():
    config = leer('config firewall address\n    edit "a"\n    next\nend\n'
                  'config firewall address\n    edit "b"\n    next\nend\n')

    assert list(config.seccion("firewall address").entradas) == ["a", "b"]


def test_end_sin_next_cierra_el_edit_y_el_config():
    config = leer("config firewall policy\n    edit 1\n        set action accept\nend\n"
                  "config system global\n    set admintimeout 5\nend\n")

    assert config.seccion("firewall policy").entrada("1").valor("action") == "accept"
    assert config.seccion("system global").valor("admintimeout") == "5"
    assert config.avisos == []


def test_sintaxis_rota_genera_avisos_en_vez_de_fallar():
    config = leer("end\nnext\nconfig firewall policy\n    edit 1\n        comando-raro x\n        set action accept\n")

    assert config.seccion("firewall policy").entrada("1").valor("action") == "accept"
    assert any("linea 1" in a and "end" in a for a in config.avisos)
    assert any("linea 2" in a and "next" in a for a in config.avisos)
    assert any("linea 5" in a for a in config.avisos)
    assert any("sin cerrar" in a for a in config.avisos)


def test_comilla_sin_cerrar_hasta_el_final_genera_aviso():
    config = leer('config system global\n    set hostname "fw\nend\n')

    assert any("comilla" in a for a in config.avisos)


def test_edit_sin_next_antes_del_siguiente_edit():
    config = leer("config firewall policy\n    edit 1\n        set action deny\n    edit 2\n        set action accept\n"
                  "    next\nend\n")

    politicas = config.seccion("firewall policy")
    assert [p.valor("action") for p in politicas.entradas.values()] == ["deny", "accept"]
    assert any("linea 4" in a for a in config.avisos)

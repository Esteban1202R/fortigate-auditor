import pytest

from ayudas import INTERFACES, revisar


def admin(nombre: str = "adm-redes", extra: str = "") -> str:
    lineas = ["config system admin", f'    edit "{nombre}"', '        set accprofile "super_admin"',
              "        set password ENC xxxx"]
    lineas += [f"        {x.strip()}" for x in extra.strip().splitlines() if x.strip()]
    return "\n".join(lineas + ["    next", "end", ""])


def interfaz(nombre: str, allowaccess: str, role: str | None = None) -> str:
    rol = f"        set role {role}\n" if role else ""
    return f'config system interface\n    edit "{nombre}"\n        set allowaccess {allowaccess}\n{rol}    next\nend\n'


# --- FG-006 administracion expuesta en la WAN ----------------------------------------------------------------


def test_fg006_https_y_ssh_en_la_wan_es_hallazgo():
    texto = interfaz("port1", "ping https ssh", role="wan")

    [evidencia] = revisar("FG-006", texto)

    assert evidencia.objeto == 'interfaz "port1"'
    assert evidencia.linea == 3
    assert "https" in evidencia.detalle and "ssh" in evidencia.detalle and "ping" not in evidencia.detalle


def test_fg006_reconoce_la_wan_por_el_nombre():
    assert len(revisar("FG-006", interfaz("wan2", "https"))) == 1


def test_fg006_solo_ping_en_la_wan_no_aplica():
    assert revisar("FG-006", interfaz("wan1", "ping", role="wan")) == []


def test_fg006_administracion_en_la_lan_no_aplica():
    assert revisar("FG-006", INTERFACES) == []


# --- FG-007 administracion sin cifrar -------------------------------------------------------------------------


@pytest.mark.parametrize("protocolo", ["http", "telnet"])
def test_fg007_http_o_telnet_en_cualquier_interfaz_es_hallazgo(protocolo):
    [evidencia] = revisar("FG-007", interfaz("internal", f"ping https {protocolo}", role="lan"))

    assert protocolo in evidencia.detalle


def test_fg007_solo_protocolos_cifrados_no_aplica():
    assert revisar("FG-007", interfaz("internal", "ping https ssh", role="lan")) == []


# --- FG-008 administradores sin trusted hosts -----------------------------------------------------------------


def test_fg008_administrador_sin_trusthost_es_hallazgo():
    [evidencia] = revisar("FG-008", admin("adm-redes"))

    assert evidencia.objeto == 'administrador "adm-redes"'
    assert evidencia.linea == 2


def test_fg008_trusthost_abierto_a_todo_internet_es_hallazgo():
    assert len(revisar("FG-008", admin(extra="set trusthost1 0.0.0.0 0.0.0.0"))) == 1


@pytest.mark.parametrize("ajuste", ["set trusthost1 192.168.10.0 255.255.255.0",
                                    "set trusthost3 192.168.99.10/32",
                                    "set ip6-trusthost1 2001:db8:10::/64"])
def test_fg008_trusthost_restringido_no_aplica(ajuste):
    assert revisar("FG-008", admin(extra=ajuste)) == []


# --- FG-009 cuenta admin por defecto --------------------------------------------------------------------------


def test_fg009_cuenta_admin_por_defecto_es_hallazgo():
    [evidencia] = revisar("FG-009", admin("admin"))

    assert evidencia.objeto == 'administrador "admin"'


def test_fg009_cuentas_con_nombre_propio_no_aplican():
    assert revisar("FG-009", admin("adm-redes")) == []


# --- FG-010 administradores sin doble factor ------------------------------------------------------------------


@pytest.mark.parametrize("extra", ["", "set two-factor disable"])
def test_fg010_sin_doble_factor_es_hallazgo(extra):
    assert len(revisar("FG-010", admin(extra=extra))) == 1


@pytest.mark.parametrize("extra", ["set two-factor fortitoken\nset fortitoken \"FTKMOB0000000000\"",
                                   "set two-factor email\nset email-to \"noc@example.com\"",
                                   "set remote-auth enable\nset remote-group \"radius-admins\""])
def test_fg010_con_doble_factor_o_autenticacion_remota_no_aplica(extra):
    assert revisar("FG-010", admin(extra=extra)) == []


# --- FG-011 criptografia debil en la administracion -----------------------------------------------------------


def test_fg011_tls_viejo_es_hallazgo():
    texto = "config system global\n    set admin-https-ssl-versions tlsv1-0 tlsv1-1 tlsv1-2\nend\n"

    [evidencia] = revisar("FG-011", texto)

    assert evidencia.linea == 2
    assert "tlsv1-0" in evidencia.detalle


def test_fg011_strong_crypto_deshabilitado_es_hallazgo():
    [evidencia] = revisar("FG-011", "config system global\n    set strong-crypto disable\nend\n")

    assert evidencia.detalle == "set strong-crypto disable"


def test_fg011_tls_moderno_no_aplica():
    texto = ("config system global\n    set admin-https-ssl-versions tlsv1-2 tlsv1-3\n"
             "    set strong-crypto enable\nend\n")
    assert revisar("FG-011", texto) == []


def test_fg011_valores_por_defecto_no_aplican():
    assert revisar("FG-011", "config system global\n    set hostname \"fw\"\nend\n") == []


# --- FG-012 politica de contrasenas ---------------------------------------------------------------------------


@pytest.mark.parametrize("texto", [
    "",  # sin bloque: FortiOS trae la politica deshabilitada
    "config system password-policy\n    set status disable\nend\n",
    "config system password-policy\n    set status enable\n    set minimum-length 8\nend\n",
    "config system password-policy\n    set status enable\nend\n",  # minimo por defecto: 8
])
def test_fg012_politica_ausente_deshabilitada_o_corta_es_hallazgo(texto):
    assert len(revisar("FG-012", texto)) == 1


def test_fg012_politica_con_doce_caracteres_no_aplica():
    texto = "config system password-policy\n    set status enable\n    set minimum-length 12\nend\n"
    assert revisar("FG-012", texto) == []


# --- FG-013 tiempo de inactividad -----------------------------------------------------------------------------


@pytest.mark.parametrize(("minutos", "hallazgos"), [(480, 1), (16, 1), (15, 0), (5, 0)])
def test_fg013_admintimeout_mayor_a_15_minutos(minutos, hallazgos):
    assert len(revisar("FG-013", f"config system global\n    set admintimeout {minutos}\nend\n")) == hallazgos


def test_fg013_sin_ajuste_usa_el_defecto_de_5_minutos():
    assert revisar("FG-013", "config system global\n    set hostname \"fw\"\nend\n") == []

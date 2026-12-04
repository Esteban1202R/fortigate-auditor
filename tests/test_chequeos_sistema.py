import pytest

from ayudas import revisar
from fgaudit.modelos import NoEvaluable

# --- FG-014 registro remoto -----------------------------------------------------------------------------------


@pytest.mark.parametrize("texto", [
    "",
    "config log syslogd setting\n    set status disable\nend\n",
    "config log syslogd setting\n    set status enable\nend\n",  # habilitado pero sin servidor
    "config log fortianalyzer setting\n    set status disable\n    set server \"192.0.2.50\"\nend\n",
])
def test_fg014_sin_registro_remoto_es_hallazgo(texto):
    [evidencia] = revisar("FG-014", texto)

    assert evidencia.linea is None or evidencia.linea >= 1


@pytest.mark.parametrize("texto", [
    'config log syslogd setting\n    set status enable\n    set server "192.168.50.10"\nend\n',
    'config log syslogd3 setting\n    set status enable\n    set server "192.168.50.10"\nend\n',
    'config log fortianalyzer setting\n    set status enable\n    set server "192.168.50.20"\nend\n',
    "config log fortianalyzer-cloud setting\n    set status enable\nend\n",
])
def test_fg014_syslog_o_fortianalyzer_habilitado_no_aplica(texto):
    assert revisar("FG-014", texto) == []


# --- FG-015 sincronizacion de hora ----------------------------------------------------------------------------


def test_fg015_ntpsync_deshabilitado_es_hallazgo():
    [evidencia] = revisar("FG-015", "config system ntp\n    set ntpsync disable\nend\n")

    assert evidencia.linea == 2


def test_fg015_ntp_personalizado_sin_servidores_es_hallazgo():
    assert len(revisar("FG-015", "config system ntp\n    set ntpsync enable\n    set type custom\nend\n")) == 1


@pytest.mark.parametrize("texto", [
    "config system ntp\n    set ntpsync enable\n    set type fortiguard\nend\n",
    'config system ntp\n    set ntpsync enable\n    set type custom\n    config ntpserver\n        edit 1\n'
    '            set server "192.168.50.5"\n        next\n    end\nend\n',
])
def test_fg015_ntp_sincronizado_no_aplica(texto):
    assert revisar("FG-015", texto) == []


def test_fg015_sin_bloque_ntp_no_se_puede_evaluar():
    with pytest.raises(NoEvaluable):
        revisar("FG-015", "config system global\nend\n")


# --- FG-016 SNMP con comunidad por defecto --------------------------------------------------------------------


@pytest.mark.parametrize("comunidad", ["public", "private", "Public"])
def test_fg016_comunidad_por_defecto_es_hallazgo(comunidad):
    texto = f'config system snmp community\n    edit 1\n        set name "{comunidad}"\n    next\nend\n'

    [evidencia] = revisar("FG-016", texto)

    assert evidencia.linea == 3


def test_fg016_comunidad_propia_o_deshabilitada_no_aplica():
    texto = ('config system snmp community\n    edit 1\n        set name "noc-lectura-7x"\n    next\n'
             '    edit 2\n        set name "public"\n        set status disable\n    next\nend\n')
    assert revisar("FG-016", texto) == []


# --- FG-017 version de FortiOS --------------------------------------------------------------------------------


def test_fg017_rama_sin_soporte_es_hallazgo():
    [evidencia] = revisar("FG-017", "#config-version=FGT60F-7.0.12-FW-build0523-230606:opmode=0:vdom=0\n")

    assert evidencia.linea == 1
    assert "7.0.12" in evidencia.detalle


def test_fg017_rama_vigente_no_aplica():
    assert revisar("FG-017", "#config-version=FGT60F-7.4.4-FW-build2662-240514:opmode=0:vdom=0\n") == []


def test_fg017_sin_encabezado_no_se_puede_evaluar():
    with pytest.raises(NoEvaluable):
        revisar("FG-017", "config system global\nend\n")

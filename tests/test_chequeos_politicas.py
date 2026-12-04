from ayudas import politica, politicas, revisar

# --- FG-001 politica any-any ---------------------------------------------------------------------------------


def test_fg001_any_any_accept_es_hallazgo_con_la_linea_del_edit():
    texto = politicas(politica(4, service='"ALL"'))

    [evidencia] = revisar("FG-001", texto)

    assert evidencia.seccion == "firewall policy"
    assert "política 4" in evidencia.objeto
    assert evidencia.linea == texto.splitlines().index("    edit 4") + 1


def test_fg001_destino_especifico_no_es_any_any():
    assert revisar("FG-001", politicas(politica(service='"ALL"', dstaddr='"srv-web"'))) == []


def test_fg001_servicio_especifico_no_es_any_any():
    assert revisar("FG-001", politicas(politica(service='"HTTPS" "DNS"'))) == []


def test_fg001_sin_action_es_deny_por_defecto():
    assert revisar("FG-001", politicas(politica(service='"ALL"', action=None))) == []


def test_fg001_politica_deshabilitada_no_deja_pasar_trafico():
    assert revisar("FG-001", politicas(politica(service='"ALL"', extra="set status disable"))) == []


# --- FG-002 de WAN hacia adentro con servicio ALL ---------------------------------------------------------------


def test_fg002_wan_a_lan_con_all_es_hallazgo():
    [evidencia] = revisar("FG-002", politicas(politica(2, srcintf='"wan1"', dstintf='"internal"',
                                                       dstaddr='"srv-interno"', service='"ALL"')))

    assert "política 2" in evidencia.objeto
    assert "wan1" in evidencia.detalle


def test_fg002_reconoce_wan_por_nombre_y_sdwan():
    texto = politicas(politica(1, srcintf='"wan2"', dstintf='"dmz"', service='"ALL"'),
                      politica(2, srcintf='"virtual-wan-link"', dstintf='"internal"', service='"ALL"'))

    assert len(revisar("FG-002", texto)) == 2


def test_fg002_trafico_de_salida_no_aplica():
    assert revisar("FG-002", politicas(politica(srcintf='"internal"', dstintf='"wan1"', service='"ALL"'))) == []


def test_fg002_wan_a_lan_con_servicio_puntual_no_aplica():
    assert revisar("FG-002", politicas(politica(srcintf='"wan1"', dstintf='"dmz"', service='"HTTPS"'))) == []


# --- FG-003 servicios inseguros ------------------------------------------------------------------------------


def test_fg003_telnet_y_ftp_son_hallazgo():
    [evidencia] = revisar("FG-003", politicas(politica(service='"TELNET" "FTP" "HTTPS"', dstintf='"dmz"')))

    assert "TELNET" in evidencia.detalle and "FTP" in evidencia.detalle
    assert "HTTPS" not in evidencia.detalle


def test_fg003_expande_grupos_de_servicios():
    texto = politicas(politica(service='"gestion-legado"')) + (
        "config firewall service group\n"
        '    edit "gestion-legado"\n'
        '        set member "SSH" "grupo-interno"\n'
        "    next\n"
        '    edit "grupo-interno"\n'
        '        set member "TFTP"\n'
        "    next\n"
        "end\n"
    )

    [evidencia] = revisar("FG-003", texto)

    assert "TFTP" in evidencia.detalle


def test_fg003_http_hacia_un_servidor_interno_es_hallazgo():
    [evidencia] = revisar("FG-003", politicas(politica(srcintf='"wan1"', dstintf='"dmz"', service='"HTTP"')))

    assert "HTTP" in evidencia.detalle


def test_fg003_http_de_navegacion_hacia_internet_no_aplica():
    texto = politicas(politica(srcintf='"internal"', dstintf='"wan1"', service='"HTTP" "HTTPS"'))
    assert revisar("FG-003", texto) == []


def test_fg003_servicios_cifrados_no_aplican():
    assert revisar("FG-003", politicas(politica(dstintf='"dmz"', service='"SSH" "HTTPS" "SNMPv3-propio"'))) == []


def test_fg003_politica_deny_con_telnet_no_aplica():
    assert revisar("FG-003", politicas(politica(service='"TELNET"', action="deny"))) == []


# --- FG-004 politicas sin registro ---------------------------------------------------------------------------


def test_fg004_accept_con_logtraffic_disable_es_hallazgo():
    texto = politicas(politica(3, extra="set logtraffic disable"))

    [evidencia] = revisar("FG-004", texto)

    assert evidencia.detalle == "set logtraffic disable"
    assert evidencia.linea == texto.splitlines().index("        set logtraffic disable") + 1


def test_fg004_registro_activo_o_por_defecto_no_aplica():
    assert revisar("FG-004", politicas(politica(1, extra="set logtraffic all"), politica(2))) == []


def test_fg004_deny_sin_registro_no_aplica():
    assert revisar("FG-004", politicas(politica(action="deny", extra="set logtraffic disable"))) == []


# --- FG-005 politicas deshabilitadas -------------------------------------------------------------------------


def test_fg005_politica_deshabilitada_es_hallazgo():
    [evidencia] = revisar("FG-005", politicas(politica(1), politica(9, extra="set status disable")))

    assert "política 9" in evidencia.objeto


def test_fg005_politicas_habilitadas_no_aplican():
    assert revisar("FG-005", politicas(politica(1, extra="set status enable"), politica(2))) == []

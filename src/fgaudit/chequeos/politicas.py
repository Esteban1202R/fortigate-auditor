"""FG-001 a FG-005: la base de reglas del firewall (config firewall policy).

Las politicas se leen de arriba hacia abajo y gana la primera que coincide. Lo que se busca aqui es
lo que un auditor marca primero: reglas que permiten todo, que abren la red interna a internet, que
dejan pasar protocolos sin cifrar o que no dejan rastro en los logs.
"""

from fgaudit.chequeos.base import (
    acepta,
    activa,
    chequeo,
    es_nombre_wan,
    evidencia_politica,
    expandir_servicios,
    nombres_wan,
    politicas,
)
from fgaudit.modelos import Evidencia
from fgaudit.parser import Configuracion, Entrada

# servicios predefinidos de FortiOS que viajan en texto claro
SERVICIOS_INSEGUROS = {"TELNET", "FTP", "FTP_GET", "FTP_PUT", "TFTP", "SNMP", "RLOGIN"}


def _todo(politica: Entrada, *claves: str) -> bool:
    return any(v.lower() == "all" for clave in claves for v in politica.valores(clave))


def _permite(politica: Entrada) -> bool:
    return activa(politica) and acepta(politica)


@chequeo(
    id="FG-001",
    titulo="Política que permite todo (origen all, destino all, servicio ALL)",
    severidad="critica",
    iso=("5.15", "8.20", "8.22"),
    cis='Policy and Objects: "Ensure that policies do not use ALL as Service"',
    explicacion=(
        "Una política accept con origen, destino y servicio `all` apaga el firewall entre esas interfaces: "
        "cualquier equipo habla con cualquier otro por cualquier puerto. Rompe el mínimo privilegio y la "
        "segmentación; si un equipo se infecta, el atacante se mueve lateralmente sin obstáculos. Suele quedar "
        "de una prueba o de una migración y nadie la retira."
    ),
    recomendacion=(
        "Reemplazarla por políticas con direcciones y servicios concretos según la matriz de tráfico aprobada. "
        "Antes de restringir, revisar el log de la política para saber qué tráfico real la usa."
    ),
    correccion="""
config firewall policy
    edit <id>
        set srcaddr "red-usuarios"
        set dstaddr "srv-aplicacion"
        set service "HTTPS" "DNS"
        set logtraffic all
    next
end
""",
)
def politica_any_any(config: Configuracion) -> list[Evidencia]:
    evidencias = []
    for vdom, p in politicas(config):
        if (_permite(p) and _todo(p, "srcaddr", "srcaddr6") and _todo(p, "dstaddr", "dstaddr6")
                and _todo(p, "service")):
            ruta = f"{' '.join(p.valores('srcintf'))} -> {' '.join(p.valores('dstintf'))}"
            evidencias.append(evidencia_politica(vdom, p, f"srcaddr all, dstaddr all, service ALL, accept ({ruta})"))
    return evidencias


@chequeo(
    id="FG-002",
    titulo="Política que permite cualquier servicio desde la WAN hacia la red interna",
    severidad="critica",
    iso=("5.15", "8.20", "8.21"),
    cis='Policy and Objects: "Ensure that policies do not use ALL as Service"',
    explicacion=(
        "Permitir todos los servicios desde internet hacia la LAN o la DMZ deja expuestos todos los puertos de los "
        "equipos internos (RDP, SMB, bases de datos) a los escaneos y la explotación automatizada que recibe "
        "cualquier IP pública a diario. Publicar un servidor legítimo solo necesita sus puertos."
    ),
    recomendacion=(
        "Publicar solo el servicio necesario (por ejemplo HTTPS hacia un VIP), con perfil IPS y, si se puede, "
        "con origen restringido. Lo demás lo bloquea la regla implícita deny."
    ),
    correccion="""
config firewall policy
    edit <id>
        set dstaddr "vip-web-https"
        set service "HTTPS"
        set utm-status enable
        set ips-sensor "default"
        set logtraffic all
    next
end
""",
)
def wan_hacia_adentro_con_all(config: Configuracion) -> list[Evidencia]:
    wan = nombres_wan(config)
    evidencias = []
    for vdom, p in politicas(config):
        if not (_permite(p) and _todo(p, "service")):
            continue
        origen_wan = [i for i in p.valores("srcintf") if es_nombre_wan(i, wan)]
        destino_interno = [i for i in p.valores("dstintf") if i == "any" or not es_nombre_wan(i, wan)]
        if origen_wan and destino_interno:
            detalle = f"desde {', '.join(origen_wan)} hacia {', '.join(destino_interno)} con service ALL"
            evidencias.append(evidencia_politica(vdom, p, detalle))
    return evidencias


@chequeo(
    id="FG-003",
    titulo="Servicios en texto claro permitidos (Telnet, FTP, TFTP, SNMP v1/v2c, HTTP hacia servidores)",
    severidad="alta",
    iso=("8.5", "8.21", "8.24"),
    cis="Sin recomendación directa; aplica el principio de servicios mínimos de Policy and Objects",
    explicacion=(
        "Telnet, FTP, TFTP, rlogin, SNMP v1/v2c y HTTP mandan usuarios, contraseñas y datos sin cifrar: cualquiera en "
        "el camino los captura con un sniffer. HTTP de navegación hacia internet no se marca (eso lo controla el "
        "filtrado web); sí se marca HTTP hacia servidores internos o publicados. Los grupos de servicios se expanden. "
        "El servicio predefinido SNMP no distingue versiones: si el tráfico es SNMPv3 (cifrado), basta documentarlo."
    ),
    recomendacion=(
        "Cambiar a SSH/SFTP, HTTPS y SNMPv3. Si un sistema legado obliga a mantener el protocolo, limitar origen y "
        "destino a hosts concretos y documentar la excepción con fecha de retiro."
    ),
    correccion="""
config firewall policy
    edit <id>
        set service "SSH" "HTTPS"
    next
end
""",
)
def servicios_inseguros(config: Configuracion) -> list[Evidencia]:
    wan = nombres_wan(config)
    evidencias = []
    for vdom, p in politicas(config):
        if not _permite(p):
            continue
        servicios = {s.upper() for s in expandir_servicios(config, vdom, p.valores("service"))}
        inseguros = servicios & SERVICIOS_INSEGUROS
        # http solo cuenta si el destino no es internet (navegar por http es otro problema, el del filtrado web)
        if "HTTP" in servicios and not any(es_nombre_wan(i, wan) for i in p.valores("dstintf")):
            inseguros.add("HTTP")
        if inseguros:
            ajuste = p.ajuste("service")
            evidencias.append(evidencia_politica(vdom, p, f"servicios en texto claro: {', '.join(sorted(inseguros))}",
                                                 ajuste.linea if ajuste else None))
    return evidencias


@chequeo(
    id="FG-004",
    titulo="Política accept sin registro de tráfico (logtraffic disable)",
    severidad="media",
    iso=("8.15", "8.16"),
    cis='Policy and Objects: "Ensure logging is enabled on all firewall policies"',
    explicacion=(
        "Sin log, el tráfico que permite la política no deja rastro: el SOC no puede investigar un incidente ni "
        "correlacionar en el SIEM, y en una auditoría no hay evidencia de qué pasó. Es de los hallazgos más comunes "
        "y de los más baratos de corregir."
    ),
    recomendacion=(
        "Registrar todas las sesiones (`logtraffic all`) o al menos los eventos de seguridad (`utm`), y enviarlos a "
        "un FortiAnalyzer o a un syslog central (ver FG-014)."
    ),
    correccion="""
config firewall policy
    edit <id>
        set logtraffic all
    next
end
""",
)
def politicas_sin_log(config: Configuracion) -> list[Evidencia]:
    evidencias = []
    for vdom, p in politicas(config):
        ajuste = p.ajuste("logtraffic")
        if _permite(p) and ajuste and ajuste.valores == ["disable"]:
            evidencias.append(evidencia_politica(vdom, p, ajuste.texto, ajuste.linea))
    return evidencias


@chequeo(
    id="FG-005",
    titulo="Políticas deshabilitadas que siguen en la configuración",
    severidad="baja",
    iso=("8.9",),
    cis='Policy and Objects: "Ensure that unused policies are reviewed regularly"',
    explicacion=(
        "Una política deshabilitada no deja pasar tráfico, pero ensucia la base de reglas, confunde a quien la "
        "revisa y se puede volver a habilitar por error en un cambio futuro. La gestión de la configuración pide "
        "retirar lo que no se usa con un cambio documentado."
    ),
    recomendacion=(
        "Confirmar con el dueño del servicio y borrarla después de respaldar la configuración, o documentar por qué "
        "se conserva."
    ),
    correccion="""
config firewall policy
    delete <id>
end
""",
)
def politicas_deshabilitadas(config: Configuracion) -> list[Evidencia]:
    evidencias = []
    for vdom, p in politicas(config):
        if not activa(p):
            ajuste = p.ajuste("status")
            evidencias.append(evidencia_politica(vdom, p, "set status disable", ajuste.linea if ajuste else None))
    return evidencias

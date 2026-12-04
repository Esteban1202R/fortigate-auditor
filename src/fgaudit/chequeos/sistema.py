"""FG-014 a FG-017: lo que hace al firewall auditable y mantenible (logs, hora, SNMP, version).

Un firewall bien configurado pero sin logs centralizados ni hora correcta es una caja negra para el
SOC: cuando pase algo no habra con que investigar.
"""

from fgaudit.chequeos.base import chequeo
from fgaudit.modelos import Evidencia, NoEvaluable
from fgaudit.parser import Configuracion

DESTINOS_DE_LOG = [f"log syslogd{n} setting" for n in ("", "2", "3", "4")] + \
                  [f"log fortianalyzer{n} setting" for n in ("", "2", "3")] + ["log fortianalyzer-cloud setting"]
COMUNIDADES_POR_DEFECTO = {"public", "private"}
# fortinet da soporte a cada rama unos 54 meses desde su salida; a diciembre de 2026 las ramas anteriores
# a 7.4 ya terminaron ese ciclo. hay que revisar este numero cada ano en el portal de soporte de fortinet
RAMA_MINIMA = (7, 4)


@chequeo(
    id="FG-014",
    titulo="Sin envío de logs a un syslog o FortiAnalyzer",
    severidad="alta",
    iso=("8.15", "8.16"),
    cis='Logs and Reports: "Centralized logging and reporting" (FortiAnalyzer o syslog)',
    explicacion=(
        "Si los logs solo quedan en el FortiGate se pierden cuando se llena el disco o la memoria, el SOC no los "
        "ve en el SIEM y un atacante con acceso administrativo los puede borrar. El registro centralizado es la "
        "base del monitoreo y de cualquier investigación. Se aceptan syslogd 1-4, FortiAnalyzer 1-3 y "
        "FortiAnalyzer Cloud con status enable y servidor."
    ),
    recomendacion=(
        "Enviar los logs a un FortiAnalyzer o al syslog del SIEM, en modo confiable (TCP) y cifrado cuando el "
        "destino lo soporte."
    ),
    correccion="""
config log syslogd setting
    set status enable
    set server "192.168.50.10"
    set mode reliable
    set enc-algorithm high
end
""",
)
def sin_registro_remoto(config: Configuracion) -> list[Evidencia]:
    problemas = []
    for ruta in DESTINOS_DE_LOG:
        for vdom, bloque in config.secciones(ruta):
            estado = bloque.ajuste("status")
            habilitado = estado is not None and estado.valores == ["enable"]
            tiene_servidor = ruta.endswith("cloud setting") or bool(bloque.valor("server"))
            if habilitado and tiene_servidor:
                return []  # con un destino que funcione alcanza
            detalle = "habilitado pero sin servidor" if habilitado else (estado.texto if estado else "status disable")
            problemas.append(Evidencia(ruta, ruta, estado.linea if estado else bloque.linea, detalle, vdom))
    return problemas or [Evidencia("log", "registro remoto", None,
                                   "no hay syslog ni FortiAnalyzer configurado: los logs solo quedan en el equipo")]


@chequeo(
    id="FG-015",
    titulo="La hora del equipo no se sincroniza por NTP",
    severidad="media",
    iso=("8.17", "8.15"),
    cis='System Settings: "Ensure correct system time is configured through NTP"',
    explicacion=(
        "Sin hora sincronizada, los logs del firewall no cuadran con los del SIEM, los servidores y el EDR: "
        "reconstruir la línea de tiempo de un incidente se vuelve adivinanza y la evidencia pierde valor. Además "
        "fallan los códigos de FortiToken (dependen de la hora) y la validación de certificados."
    ),
    recomendacion="Sincronizar con FortiGuard o con los servidores NTP internos de la organización.",
    correccion="""
config system ntp
    set ntpsync enable
    set type custom
    config ntpserver
        edit 1
            set server "192.168.50.5"
        next
    end
end
""",
)
def sin_ntp(config: Configuracion) -> list[Evidencia]:
    encontradas = config.secciones("system ntp")
    if not encontradas:
        # en un backup los valores por defecto no se escriben: no se puede afirmar ni negar
        raise NoEvaluable("no aparece 'config system ntp'; verifique con 'show full-configuration system ntp'")
    evidencias = []
    for vdom, ntp in encontradas:
        sync = ntp.ajuste("ntpsync")
        servidores = ntp.bloque("ntpserver")
        if sync and sync.valores == ["disable"]:
            evidencias.append(Evidencia("system ntp", "system ntp", sync.linea, sync.texto, vdom))
        elif ntp.valor("type") == "custom" and not (servidores and servidores.entradas):
            evidencias.append(Evidencia("system ntp", "system ntp", ntp.ajuste("type").linea,
                                        "type custom sin ningún servidor en config ntpserver", vdom))
    return evidencias


@chequeo(
    id="FG-016",
    titulo="SNMP v1/v2c con comunidad por defecto (public/private)",
    severidad="alta",
    iso=("5.17", "8.21"),
    cis='System Settings / SNMP: "Ensure only SNMPv3 is enabled"',
    explicacion=(
        '"public" y "private" son las comunidades que prueba cualquier escáner (nmap, onesixtyone). En SNMP v1/v2c '
        "la comunidad es la única contraseña y viaja en texto claro; con ella se leen interfaces, rutas y tablas "
        "ARP, lo que le ahorra al atacante el reconocimiento de la red."
    ),
    recomendacion="Borrar la comunidad y monitorear con SNMPv3 (auth-priv), limitado a la IP del sistema de monitoreo.",
    correccion="""
config system snmp community
    delete <id>
end
config system snmp user
    edit "monitoreo-noc"
        set notify-hosts 192.168.50.30
        set security-level auth-priv
        set auth-proto sha256
        set auth-pwd <clave>
        set priv-proto aes256
        set priv-pwd <clave>
    next
end
""",
)
def snmp_comunidad_por_defecto(config: Configuracion) -> list[Evidencia]:
    evidencias = []
    for vdom, bloque in config.secciones("system snmp community"):
        for comunidad in bloque.entradas.values():
            nombre = comunidad.ajuste("name")
            if (nombre and nombre.valores and nombre.valores[0].lower() in COMUNIDADES_POR_DEFECTO
                    and comunidad.valor("status", "enable") != "disable"):
                evidencias.append(Evidencia("system snmp community", f"comunidad {comunidad.nombre}", nombre.linea,
                                            nombre.texto, vdom))
    return evidencias


@chequeo(
    id="FG-017",
    titulo="Versión de FortiOS en una rama sin soporte",
    severidad="media",
    iso=("8.8", "8.9"),
    cis='System Settings: "Ensure the latest firmware is installed"',
    explicacion=(
        "Las ramas viejas de FortiOS dejan de recibir parches. Fortinet publica en su PSIRT vulnerabilidades "
        "críticas de FortiOS con frecuencia y varias se explotaron de forma masiva (por ejemplo CVE-2022-40684 y "
        "CVE-2024-21762, ambas en el catálogo CISA KEV). La versión se lee del encabezado `#config-version` del "
        f"backup. El umbral (rama {RAMA_MINIMA[0]}.{RAMA_MINIMA[1]}) se fijó para diciembre de 2026 según la "
        "política de ciclo de vida de Fortinet y se debe revisar cada año."
    ),
    recomendacion=(
        "Actualizar a la última versión parcheada de una rama con soporte siguiendo la ruta de actualización "
        "oficial (upgrade path) y revisar los avisos del PSIRT para la versión instalada. Aunque la rama esté "
        "vigente, la versión exacta puede tener vulnerabilidades: esta herramienta no las consulta."
    ),
    correccion="""
# 1. respaldar la configuración (GUI: menú del usuario > Configuration > Backup)
# 2. revisar la ruta de actualización en la herramienta "Upgrade Path" de docs.fortinet.com
# 3. cargar la imagen (GUI: System > Firmware & Registration) y verificar:
get system status
""",
)
def version_sin_soporte(config: Configuracion) -> list[Evidencia]:
    enc = config.encabezado
    if enc is None:
        raise NoEvaluable("el archivo no trae el encabezado '#config-version' (verifique con 'get system status')")
    if enc.version[:2] < RAMA_MINIMA:
        return [Evidencia("encabezado", enc.modelo, enc.linea,
                          f"FortiOS {enc.version_texto} build {enc.build}: rama {enc.version[0]}.{enc.version[1]} "
                          f"anterior a {RAMA_MINIMA[0]}.{RAMA_MINIMA[1]}")]
    return []

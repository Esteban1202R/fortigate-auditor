"""FG-006 a FG-013: como se administra el firewall (interfaces de gestion, cuentas, cifrado, sesiones).

Si un atacante toma el control del firewall, controla toda la red: puede abrir reglas, desactivar logs
y espiar el trafico. Por eso el acceso administrativo es lo segundo que se revisa despues de las politicas.
"""

from fgaudit.chequeos.base import chequeo, es_wan, interfaces
from fgaudit.modelos import Evidencia
from fgaudit.parser import Configuracion

PROTOCOLOS_ADMIN = {"http", "https", "ssh", "telnet", "snmp"}
PROTOCOLOS_SIN_CIFRAR = {"http", "telnet"}
VERSIONES_TLS_DEBILES = {"sslv3", "tlsv1-0", "tlsv1-1"}
LONGITUD_MINIMA = 12
LONGITUD_POR_DEFECTO = 8  # la que usa FortiOS si se habilita la politica sin indicar minimum-length
TIMEOUT_MAXIMO = 15
ABIERTO = {"0.0.0.0 0.0.0.0", "0.0.0.0/0", "::/0"}  # un trusthost asi equivale a no tener ninguno


def _administradores(config: Configuracion):
    for vdom, bloque in config.secciones("system admin"):
        for entrada in bloque.entradas.values():
            yield vdom, entrada


def _objeto_admin(nombre: str) -> str:
    return f'administrador "{nombre}"'


@chequeo(
    id="FG-006",
    titulo="Administración expuesta en la interfaz WAN",
    severidad="critica",
    iso=("5.15", "8.20", "8.21"),
    cis='Network Settings: "Disable all management related services on WAN port"',
    explicacion=(
        "Si la interfaz que da a internet acepta HTTPS, SSH, HTTP, Telnet o SNMP, el login del firewall queda al "
        "alcance de cualquiera: fuerza bruta, credenciales filtradas y vulnerabilidades de la interfaz de "
        "administración (por ejemplo CVE-2022-40684, un bypass de autenticación de FortiOS que está en el catálogo "
        "CISA KEV). La WAN se reconoce por `set role wan` o por el nombre (wan, wan1...)."
    ),
    recomendacion=(
        "Quitar los protocolos de administración de la WAN y administrar desde una interfaz o VLAN de gestión, o a "
        "través de la VPN. Si el acceso remoto es imprescindible, limitarlo con trusted hosts y una local-in policy."
    ),
    correccion="""
config system interface
    edit "<interfaz-wan>"
        set allowaccess ping
    next
end
""",
)
def administracion_en_wan(config: Configuracion) -> list[Evidencia]:
    evidencias = []
    for vdom, interfaz in interfaces(config):
        expuestos = [p for p in interfaz.valores("allowaccess") if p in PROTOCOLOS_ADMIN]
        if es_wan(interfaz) and expuestos:
            ajuste = interfaz.ajuste("allowaccess")
            evidencias.append(Evidencia("system interface", f'interfaz "{interfaz.nombre}"', ajuste.linea,
                                        f"administración abierta en la WAN: {', '.join(expuestos)}", vdom))
    return evidencias


@chequeo(
    id="FG-007",
    titulo="Administración por protocolos sin cifrar (HTTP o Telnet)",
    severidad="alta",
    iso=("8.5", "8.21", "8.24"),
    cis='Administrators and Admin Profiles: "Ensure only encrypted access channels are enabled"',
    explicacion=(
        "HTTP y Telnet mandan el usuario y la contraseña del administrador en texto claro: quien capture el tráfico "
        "en esa red se queda con la cuenta. Aunque FortiOS redirige HTTP a HTTPS por defecto (admin-https-redirect), "
        "el puerto queda abierto y la recomendación es no habilitarlo."
    ),
    recomendacion="Dejar solo HTTPS y SSH (y ping si se usa para monitoreo) en las interfaces de gestión.",
    correccion="""
config system interface
    edit "<interfaz>"
        set allowaccess ping https ssh
    next
end
""",
)
def administracion_sin_cifrar(config: Configuracion) -> list[Evidencia]:
    evidencias = []
    for vdom, interfaz in interfaces(config):
        planos = [p for p in interfaz.valores("allowaccess") if p in PROTOCOLOS_SIN_CIFRAR]
        if planos:
            ajuste = interfaz.ajuste("allowaccess")
            evidencias.append(Evidencia("system interface", f'interfaz "{interfaz.nombre}"', ajuste.linea,
                                        f"protocolos sin cifrar: {', '.join(planos)}", vdom))
    return evidencias


@chequeo(
    id="FG-008",
    titulo="Administradores sin restricción de origen (trusted hosts)",
    severidad="alta",
    iso=("5.15", "8.2", "8.5"),
    cis='Administrators and Admin Profiles: "Ensure all the login accounts having specific trusted hosts enabled"',
    explicacion=(
        "Sin trusthost, la cuenta puede iniciar sesión desde cualquier IP que alcance la interfaz de gestión. Con "
        "trusted hosts el FortiGate rechaza el login si el origen no es la red de administración, aunque la "
        "contraseña sea correcta: es una segunda barrera contra credenciales robadas. Un trusthost 0.0.0.0/0 "
        "equivale a no tener ninguno."
    ),
    recomendacion="Configurar trusthost1..10 (e ip6-trusthost) con la red de gestión en todas las cuentas.",
    correccion="""
config system admin
    edit "<usuario>"
        set trusthost1 192.168.99.0 255.255.255.0
    next
end
""",
)
def administradores_sin_trusthost(config: Configuracion) -> list[Evidencia]:
    evidencias = []
    for vdom, adm in _administradores(config):
        restringidos = [adm.valor(f"{prefijo}trusthost{n}") for prefijo in ("", "ip6-") for n in range(1, 11)]
        if not any(t and t not in ABIERTO for t in restringidos):
            evidencias.append(Evidencia("system admin", _objeto_admin(adm.nombre), adm.linea,
                                        "sin trusthost: acepta login desde cualquier IP", vdom))
    return evidencias


@chequeo(
    id="FG-009",
    titulo='La cuenta de fábrica "admin" sigue existiendo',
    severidad="media",
    iso=("5.16", "5.17", "8.2"),
    cis='Administrators and Admin Profiles: "Ensure default admin password is changed"',
    explicacion=(
        '"admin" es el primer usuario que prueba cualquier ataque de fuerza bruta o de diccionario. Además es una '
        'cuenta genérica: el log dice "admin" y no quién hizo el cambio, así que se pierde la trazabilidad. Cada '
        "administrador debe tener su cuenta nominal."
    ),
    recomendacion=(
        "Crear cuentas nominales con el perfil que corresponda, iniciar sesión con una de ellas para comprobar que "
        'funciona y después borrar "admin" (FortiOS no permite renombrar una cuenta).'
    ),
    correccion="""
config system admin
    edit "adm-jperez"
        set accprofile "super_admin"
        set password <contraseña-robusta>
        set trusthost1 192.168.99.0 255.255.255.0
        set two-factor fortitoken
        set fortitoken "<serial-del-token>"
    next
    delete "admin"
end
""",
)
def cuenta_admin_por_defecto(config: Configuracion) -> list[Evidencia]:
    return [Evidencia("system admin", _objeto_admin(adm.nombre), adm.linea, "existe la cuenta de fábrica", vdom)
            for vdom, adm in _administradores(config) if adm.nombre == "admin"]


@chequeo(
    id="FG-010",
    titulo="Administradores sin doble factor de autenticación",
    severidad="alta",
    iso=("8.5",),
    cis="Administrators and Admin Profiles (buena práctica complementaria; no es una recomendación propia)",
    explicacion=(
        "Con solo usuario y contraseña, una credencial filtrada (phishing, reutilización de claves, un infostealer) "
        "basta para tomar el control del firewall. El segundo factor (FortiToken, correo o SMS) corta ese camino. "
        "Las cuentas con autenticación remota (`remote-auth enable`, RADIUS o LDAP) no se marcan porque el MFA puede "
        "estar en el servidor remoto: hay que verificarlo allí."
    ),
    recomendacion="Asignar FortiToken (o como mínimo correo) a cada cuenta administrativa local.",
    correccion="""
config system admin
    edit "<usuario>"
        set two-factor fortitoken
        set fortitoken "<serial-del-token>"
    next
end
""",
)
def administradores_sin_2fa(config: Configuracion) -> list[Evidencia]:
    evidencias = []
    for vdom, adm in _administradores(config):
        if adm.valor("remote-auth") == "enable":
            continue
        ajuste = adm.ajuste("two-factor")
        if ajuste is None or ajuste.valores == ["disable"]:
            detalle = ajuste.texto if ajuste else "two-factor no configurado (por defecto: disable)"
            evidencias.append(Evidencia("system admin", _objeto_admin(adm.nombre),
                                        ajuste.linea if ajuste else adm.linea, detalle, vdom))
    return evidencias


@chequeo(
    id="FG-011",
    titulo="Criptografía débil en la administración (TLS 1.0/1.1 o strong-crypto deshabilitado)",
    severidad="alta",
    iso=("8.24",),
    cis='System Settings: "Enable Global Strong Encryption" y "Ensure management GUI listens on secure TLS version"',
    explicacion=(
        "TLS 1.0 y 1.1 están obsoletos (RFC 8996) y permiten ataques de degradación; `strong-crypto disable` "
        "vuelve a habilitar cifrados débiles para HTTPS y SSH de administración. Un atacante en el camino podría "
        "descifrar o manipular la sesión del administrador."
    ),
    recomendacion="Habilitar strong-crypto y dejar solo TLS 1.2 y 1.3 para la GUI de administración.",
    correccion="""
config system global
    set strong-crypto enable
    set admin-https-ssl-versions tlsv1-2 tlsv1-3
end
""",
)
def criptografia_debil(config: Configuracion) -> list[Evidencia]:
    evidencias = []
    for vdom, glob in config.secciones("system global"):
        versiones = glob.ajuste("admin-https-ssl-versions")
        if versiones and (debiles := [v for v in versiones.valores if v in VERSIONES_TLS_DEBILES]):
            evidencias.append(Evidencia("system global", "system global", versiones.linea,
                                        f"{versiones.texto} (débiles: {', '.join(debiles)})", vdom))
        cripto = glob.ajuste("strong-crypto")
        if cripto and cripto.valores == ["disable"]:
            evidencias.append(Evidencia("system global", "system global", cripto.linea, cripto.texto, vdom))
    return evidencias


@chequeo(
    id="FG-012",
    titulo="Política de contraseñas deshabilitada o con menos de 12 caracteres",
    severidad="media",
    iso=("5.17", "8.5"),
    cis='System Settings / Password Policy: "Ensure Password Policy is enabled"',
    explicacion=(
        "Sin política de contraseñas, FortiOS acepta claves cortas y sin complejidad para los administradores. "
        f"{LONGITUD_MINIMA} caracteres es un mínimo habitual en las guías actuales: una clave corta cae rápido por "
        "fuerza bruta. Si la política se habilita sin indicar el largo, FortiOS usa 8."
    ),
    recomendacion=f"Habilitar la política con mínimo {LONGITUD_MINIMA} caracteres y complejidad.",
    correccion="""
config system password-policy
    set status enable
    set apply-to admin-password ipsec-preshared-key
    set minimum-length 12
    set min-lower-case-letter 1
    set min-upper-case-letter 1
    set min-non-alphanumeric 1
    set min-number 1
end
""",
)
def politica_de_contrasenas(config: Configuracion) -> list[Evidencia]:
    seccion = "system password-policy"
    encontradas = config.secciones(seccion)
    if not encontradas:
        return [Evidencia(seccion, seccion, None, "no está configurada (FortiOS la trae deshabilitada)")]
    evidencias = []
    for vdom, bloque in encontradas:
        estado = bloque.ajuste("status")
        if estado is None or estado.valores != ["enable"]:
            evidencias.append(Evidencia(seccion, seccion, estado.linea if estado else bloque.linea,
                                        estado.texto if estado else "status no configurado (por defecto: disable)",
                                        vdom))
            continue
        largo = bloque.ajuste("minimum-length")
        minimo = int(largo.valores[0]) if largo and largo.valores[0].isdigit() else LONGITUD_POR_DEFECTO
        if minimo < LONGITUD_MINIMA:
            detalle = largo.texto if largo else f"minimum-length no configurado (por defecto: {LONGITUD_POR_DEFECTO})"
            evidencias.append(Evidencia(seccion, seccion, largo.linea if largo else bloque.linea, detalle, vdom))
    return evidencias


@chequeo(
    id="FG-013",
    titulo="Sesión de administración inactiva por más de 15 minutos",
    severidad="media",
    iso=("5.15", "8.5"),
    cis='Administrators and Admin Profiles: "Ensure idle timeout time is configured"',
    explicacion=(
        "Una sesión de administración abierta en un equipo desatendido la puede usar cualquiera que pase. FortiOS "
        "la cierra tras `admintimeout` minutos de inactividad (5 por defecto); valores de horas se ponen por "
        "comodidad y dejan esa puerta abierta."
    ),
    recomendacion=f"Dejar admintimeout en {TIMEOUT_MAXIMO} minutos o menos (5 es el valor por defecto).",
    correccion="""
config system global
    set admintimeout 5
end
""",
)
def tiempo_de_inactividad(config: Configuracion) -> list[Evidencia]:
    evidencias = []
    for vdom, glob in config.secciones("system global"):
        ajuste = glob.ajuste("admintimeout")
        if ajuste and ajuste.valores[0].isdigit() and int(ajuste.valores[0]) > TIMEOUT_MAXIMO:
            evidencias.append(Evidencia("system global", "system global", ajuste.linea,
                                        f"{ajuste.texto} (minutos)", vdom))
    return evidencias

"""Registro de chequeos y ayudas que comparten (interfaces WAN, politicas activas, grupos de servicios)."""

from collections.abc import Callable, Iterator

from fgaudit.modelos import Chequeo, Evidencia
from fgaudit.parser import Bloque, Configuracion, Entrada

REGISTRO: list[Chequeo] = []


def chequeo(*, id: str, titulo: str, severidad: str, iso: tuple[str, ...], cis: str, explicacion: str,
            recomendacion: str, correccion: str) -> Callable:
    """Decorador: convierte una funcion `revisar(config) -> evidencias` en un chequeo registrado.

    La funcion devuelve una lista vacia si la configuracion cumple, y una evidencia por cada lugar
    donde falla. Si no se puede decidir, lanza NoEvaluable.
    """

    def registrar(revisar: Callable[[Configuracion], list[Evidencia]]) -> Callable:
        REGISTRO.append(Chequeo(id=id, titulo=titulo, severidad=severidad, iso=iso, cis=cis,
                                explicacion=explicacion, recomendacion=recomendacion,
                                correccion=correccion.strip("\n"), revisar=revisar))
        return revisar

    return registrar


# --- politicas -----------------------------------------------------------------------------------------------

def politicas(config: Configuracion) -> Iterator[tuple[str | None, Entrada]]:
    """Todas las politicas de firewall, de todos los VDOMs."""
    for vdom, bloque in config.secciones("firewall policy"):
        for entrada in bloque.entradas.values():
            yield vdom, entrada


def activa(politica: Entrada) -> bool:
    return politica.valor("status", "enable") != "disable"


def acepta(politica: Entrada) -> bool:
    # en FortiOS la accion por defecto de una politica es deny: sin "set action accept" no deja pasar nada
    return politica.valor("action", "deny") == "accept"


def nombre_politica(politica: Entrada) -> str:
    nombre = politica.valor("name")
    return f'política {politica.nombre} "{nombre}"' if nombre else f"política {politica.nombre}"


def evidencia_politica(vdom: str | None, politica: Entrada, detalle: str, linea: int | None = None) -> Evidencia:
    return Evidencia("firewall policy", nombre_politica(politica), linea or politica.linea, detalle, vdom)


# --- interfaces ----------------------------------------------------------------------------------------------

def interfaces(config: Configuracion) -> Iterator[tuple[str | None, Entrada]]:
    for vdom, bloque in config.secciones("system interface"):
        for entrada in bloque.entradas.values():
            yield vdom, entrada


def es_wan(interfaz: Entrada) -> bool:
    """Una interfaz es WAN si tiene `set role wan` o si se llama wan, wan1, wan2... (nombre de fabrica)."""
    return interfaz.valor("role") == "wan" or interfaz.nombre.lower().startswith("wan")


def nombres_wan(config: Configuracion) -> set[str]:
    """Nombres que en una politica significan "viene de internet": interfaces WAN, SD-WAN y zonas que las agrupan.

    "any" tambien cuenta, porque una politica desde "any" incluye a la WAN.
    """
    wan = {e.nombre for _, e in interfaces(config) if es_wan(e)}
    wan |= {"any", "virtual-wan-link"}
    for _, sdwan in config.secciones("system sdwan"):
        if zonas := sdwan.bloque("zone"):
            wan |= set(zonas.entradas)
    for _, zonas in config.secciones("system zone"):
        for zona in zonas.entradas.values():
            if set(zona.valores("interface")) & wan:
                wan.add(zona.nombre)
    return wan


def es_nombre_wan(nombre: str, wan: set[str]) -> bool:
    # el prefijo cubre politicas que nombran una wan que no esta declarada en el archivo
    return nombre in wan or nombre.lower().startswith("wan")


# --- servicios -----------------------------------------------------------------------------------------------

def expandir_servicios(config: Configuracion, vdom: str | None, nombres: list[str]) -> set[str]:
    """Reemplaza los grupos de servicios por sus miembros (los grupos pueden contener otros grupos)."""
    grupos: dict[str, list[str]] = {}
    for v, bloque in config.secciones("firewall service group"):
        if v == vdom or v == "global":
            grupos.update({g.nombre: g.valores("member") for g in bloque.entradas.values()})

    resultado: set[str] = set()
    pendientes, vistos = list(nombres), set()
    while pendientes:
        nombre = pendientes.pop()
        if nombre in vistos:  # un grupo que se contiene a si mismo no debe colgar el programa
            continue
        vistos.add(nombre)
        if nombre in grupos:
            pendientes += grupos[nombre]
        else:
            resultado.add(nombre)
    return resultado


def primer_bloque(config: Configuracion, ruta: str) -> tuple[str | None, Bloque | None]:
    encontradas = config.secciones(ruta)
    return encontradas[0] if encontradas else (None, None)

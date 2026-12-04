"""Atajos para las pruebas: cada prueba escribe solo el pedazo de configuracion que le importa."""

from textwrap import dedent

from fgaudit.chequeos import por_id
from fgaudit.modelos import Evidencia
from fgaudit.parser import leer

INTERFACES = """
config system interface
    edit "wan1"
        set ip 203.0.113.2 255.255.255.252
        set allowaccess ping
        set role wan
    next
    edit "internal"
        set ip 192.168.10.1 255.255.255.0
        set allowaccess ping https ssh
        set role lan
    next
    edit "dmz"
        set ip 172.16.20.1 255.255.255.0
        set role dmz
    next
end
"""


def revisar(id_chequeo: str, texto: str) -> list[Evidencia]:
    return por_id(id_chequeo).revisar(leer(dedent(texto)))


def politica(numero: int = 1, *, srcintf: str = '"internal"', dstintf: str = '"wan1"', srcaddr: str = '"all"',
             dstaddr: str = '"all"', service: str = '"HTTPS"', action: str | None = "accept",
             extra: str = "") -> str:
    """Una politica de firewall con valores razonables; cada prueba cambia solo lo que quiere probar."""
    lineas = [f"    edit {numero}", f'        set name "politica {numero}"', f"        set srcintf {srcintf}",
              f"        set dstintf {dstintf}", f"        set srcaddr {srcaddr}", f"        set dstaddr {dstaddr}"]
    if action:
        lineas.append(f"        set action {action}")
    lineas += ["        set schedule \"always\"", f"        set service {service}"]
    lineas += [f"        {x.strip()}" for x in extra.strip().splitlines() if x.strip()]
    lineas.append("    next")
    return "\n".join(lineas)


def politicas(*cuerpos: str) -> str:
    return INTERFACES + "config firewall policy\n" + "\n".join(cuerpos) + "\nend\n"

"""Lector de la configuracion de FortiOS (lo que sale de `show full-configuration` o de un backup).

La sintaxis de FortiOS es un arbol de bloques:

    config firewall policy          <- abre un bloque (una "tabla" o un grupo de ajustes)
        edit 3                      <- abre una entrada de la tabla (la politica 3)
            set srcintf "port2"     <- un ajuste: clave y uno o varios valores
            set service "HTTP" "SSH"
            unset comments          <- vuelve el ajuste a su valor por defecto
            config ipv6             <- un bloque puede ir anidado dentro de una entrada
                ...
            end
        next                        <- cierra la entrada
    end                             <- cierra el bloque

En un equipo con VDOMs (dominios virtuales) todo eso va envuelto en `config global` (lo comun a
todo el equipo) y en `config vdom` / `edit <nombre>` (lo de cada VDOM). En ese caso FortiOS cierra el
`edit` del VDOM directamente con `end`, sin `next`.

Cada ajuste guarda su numero de linea: un hallazgo de auditoria sin evidencia ("linea 214 del backup")
no le sirve a nadie. Lo que no se entiende se anota como aviso, pero el lector nunca se cae: un backup
real siempre trae secciones que esta herramienta no conoce.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Ajuste:
    """Una linea `set <clave> <valores...>`."""

    clave: str
    valores: list[str]
    linea: int
    texto: str  # la linea original sin sangria, para mostrarla como evidencia


@dataclass
class _Contenedor:
    """Lo comun a un bloque `config` y a una entrada `edit`: ajustes y bloques anidados."""

    linea: int
    ajustes: dict[str, Ajuste] = field(default_factory=dict)
    anulados: dict[str, int] = field(default_factory=dict)  # clave -> linea del `unset`
    bloques: dict[str, "Bloque"] = field(default_factory=dict)

    def ajuste(self, clave: str) -> Ajuste | None:
        return self.ajustes.get(clave)

    def valores(self, clave: str) -> list[str]:
        ajuste = self.ajustes.get(clave)
        return list(ajuste.valores) if ajuste else []

    def valor(self, clave: str, defecto: str | None = None) -> str | None:
        """El valor como texto. Varios valores se unen con espacio (por ejemplo una IP y su mascara)."""
        ajuste = self.ajustes.get(clave)
        return " ".join(ajuste.valores) if ajuste else defecto

    def bloque(self, ruta: str) -> "Bloque | None":
        return self.bloques.get(ruta)


@dataclass
class Entrada(_Contenedor):
    """Un `edit <nombre>`: una fila de una tabla (una politica, una interfaz, un administrador)."""

    nombre: str = ""


@dataclass
class Bloque(_Contenedor):
    """Un `config <ruta>`. Puede tener ajustes directos (system global) o entradas (firewall policy)."""

    ruta: str = ""
    entradas: dict[str, Entrada] = field(default_factory=dict)

    def entrada(self, nombre: str) -> Entrada | None:
        return self.entradas.get(nombre)


@dataclass(frozen=True)
class Encabezado:
    """Primera linea de un backup: `#config-version=FGT60F-7.2.8-FW-build1639-240313:...`."""

    modelo: str
    version: tuple[int, int, int]
    build: str
    linea: int

    @property
    def version_texto(self) -> str:
        return ".".join(str(n) for n in self.version)


@dataclass
class Configuracion:
    raiz: Bloque
    encabezado: Encabezado | None
    avisos: list[str]
    total_lineas: int

    def _raices(self) -> list[tuple[str | None, _Contenedor]]:
        """Donde buscar una seccion: la raiz (equipo sin VDOMs), `config global` y cada VDOM."""
        raices: list[tuple[str | None, _Contenedor]] = [(None, self.raiz)]
        if glob := self.raiz.bloque("global"):
            raices.append(("global", glob))
        if vdom := self.raiz.bloque("vdom"):
            raices += [(nombre, entrada) for nombre, entrada in vdom.entradas.items()]
        return raices

    def secciones(self, ruta: str) -> list[tuple[str | None, Bloque]]:
        """Todas las apariciones de una seccion, con el VDOM al que pertenecen (None si no hay VDOMs)."""
        return [(vdom, b) for vdom, raiz in self._raices() if (b := raiz.bloque(ruta)) is not None]

    def seccion(self, ruta: str) -> Bloque | None:
        encontradas = self.secciones(ruta)
        return encontradas[0][1] if encontradas else None

    def vdoms(self) -> list[str]:
        vdom = self.raiz.bloque("vdom")
        return list(vdom.entradas) if vdom else []


_RE_ENCABEZADO = re.compile(r"^#config-version=(?P<modelo>.+?)-(?P<version>\d+\.\d+\.\d+)-FW-build(?P<build>\d+)")


def dividir(linea: str) -> list[str]:
    """Parte una linea en palabras respetando comillas: `set member "LAN corp" "VPN"` -> 4 palabras.

    Dentro de comillas, `\\"` es una comilla literal. Fuera de comillas, la barra escapa el siguiente
    caracter (FortiOS acepta `set name mi\\ nombre`).
    """
    palabras: list[str] = []
    actual: list[str] = []
    hay_palabra = False  # distingue "" (palabra vacia) de "no hay palabra"
    comilla: str | None = None
    i = 0
    while i < len(linea):
        c = linea[i]
        if c == "\\" and i + 1 < len(linea):
            actual.append(linea[i + 1])
            hay_palabra = True
            i += 2
            continue
        if comilla:
            if c == comilla:
                comilla = None
            else:
                actual.append(c)
        elif c in "\"'":
            comilla = c
            hay_palabra = True
        elif c.isspace():
            if hay_palabra:
                palabras.append("".join(actual))
                actual, hay_palabra = [], False
        else:
            actual.append(c)
            hay_palabra = True
        i += 1
    if hay_palabra:
        palabras.append("".join(actual))
    return palabras


def _comilla_abierta(texto: str) -> bool:
    """True si el texto deja una comilla sin cerrar (el valor sigue en la linea siguiente)."""
    comilla: str | None = None
    i = 0
    while i < len(texto):
        c = texto[i]
        if c == "\\":
            i += 2
            continue
        if comilla:
            if c == comilla:
                comilla = None
        elif c in "\"'":
            comilla = c
        i += 1
    return comilla is not None


def leer_archivo(ruta: str | Path) -> Configuracion:
    # utf-8-sig quita el BOM si el archivo paso por un editor de Windows; replace evita caerse por un acento raro
    return leer(Path(ruta).read_text(encoding="utf-8-sig", errors="replace"))


def leer(texto: str) -> Configuracion:
    lineas = texto.lstrip("﻿").splitlines()  # splitlines tambien entiende CRLF
    raiz = Bloque(linea=0, ruta="")
    pila: list[_Contenedor] = [raiz]
    avisos: list[str] = []
    encabezado: Encabezado | None = None

    i = 0
    while i < len(lineas):
        numero = i + 1
        texto_linea = lineas[i].strip()
        i += 1
        if not texto_linea:
            continue
        if texto_linea.startswith("#"):
            if encabezado is None and (m := _RE_ENCABEZADO.match(texto_linea)):
                mayor, menor, parche = (int(n) for n in m["version"].split("."))
                encabezado = Encabezado(m["modelo"], (mayor, menor, parche), m["build"], numero)
            continue

        # un valor entre comillas puede ocupar varias lineas (certificados, textos de avisos legales)
        while _comilla_abierta(texto_linea):
            if i >= len(lineas):
                avisos.append(f"linea {numero}: comilla sin cerrar hasta el final del archivo")
                break
            texto_linea += "\n" + lineas[i]
            i += 1

        palabras = dividir(texto_linea)
        comando, argumentos = palabras[0], palabras[1:]
        actual = pila[-1]

        if comando == "config" and argumentos:
            ruta = " ".join(argumentos)
            # si el bloque ya existe se reutiliza: asi se combinan los `config vdom` repetidos de un backup
            bloque = actual.bloques.get(ruta)
            if bloque is None:
                bloque = actual.bloques[ruta] = Bloque(linea=numero, ruta=ruta)
            pila.append(bloque)
        elif comando == "edit" and argumentos:
            if isinstance(actual, Entrada):
                # edit dentro de edit: falto el `next`; se cierra la entrada anterior
                avisos.append(f"linea {numero}: 'edit' sin 'next' antes; se cierra la entrada anterior")
                pila.pop()
                actual = pila[-1]
            nombre = argumentos[0]
            assert isinstance(actual, Bloque)
            entrada = actual.entradas.get(nombre)  # editar una entrada existente la reabre, igual que en FortiOS
            if entrada is None:
                entrada = actual.entradas[nombre] = Entrada(linea=numero, nombre=nombre)
            pila.append(entrada)
        elif comando in ("set", "append") and argumentos:
            clave, valores = argumentos[0], argumentos[1:]
            previo = actual.ajustes.get(clave)
            if comando == "append" and previo:
                valores = previo.valores + valores
            actual.ajustes[clave] = Ajuste(clave, valores, numero, texto_linea)
            actual.anulados.pop(clave, None)
        elif comando == "unset" and argumentos:
            actual.ajustes.pop(argumentos[0], None)
            actual.anulados[argumentos[0]] = numero
        elif comando == "next":
            if isinstance(actual, Entrada):
                pila.pop()
            else:
                avisos.append(f"linea {numero}: 'next' fuera de un 'edit'; se ignora")
        elif comando == "end":
            if isinstance(actual, Entrada):
                pila.pop()  # end sin next (normal al cerrar un VDOM): cierra la entrada y el bloque
            if len(pila) > 1:
                pila.pop()
            else:
                avisos.append(f"linea {numero}: 'end' sin un 'config' abierto; se ignora")
        else:
            avisos.append(f"linea {numero}: no se reconoce '{texto_linea[:60]}'; se ignora")

    if len(pila) > 1:
        abiertos = [c.ruta if isinstance(c, Bloque) else f"edit {getattr(c, 'nombre', '')}" for c in pila[1:]]
        avisos.append(f"el archivo termina con bloques sin cerrar: {' > '.join(abiertos)} (backup incompleto?)")

    return Configuracion(raiz=raiz, encabezado=encabezado, avisos=avisos, total_lineas=len(lineas))

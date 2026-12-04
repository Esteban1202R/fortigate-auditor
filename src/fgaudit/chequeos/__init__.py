"""Catalogo de chequeos. Cada modulo agrega los suyos al REGISTRO con el decorador @chequeo."""

from fgaudit.chequeos import administracion, politicas, sistema  # noqa: F401 (se importan para registrarlos)
from fgaudit.chequeos.base import REGISTRO
from fgaudit.modelos import Chequeo

TODOS: list[Chequeo] = sorted(REGISTRO, key=lambda c: c.id)


def por_id(id_chequeo: str) -> Chequeo:
    for c in TODOS:
        if c.id == id_chequeo:
            return c
    raise KeyError(f"no existe el chequeo {id_chequeo}")

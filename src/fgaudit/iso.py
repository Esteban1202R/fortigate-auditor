"""Controles del Anexo A de ISO/IEC 27001:2022 que usan los chequeos.

El Anexo A tiene 93 controles en 4 temas: organizacionales (5.x), de personas (6.x), fisicos (7.x) y
tecnologicos (8.x). Un auditor de ISO 27001 no revisa "el firewall": revisa si los controles que la
organizacion declaro en su Declaracion de Aplicabilidad (SoA) funcionan. Este mapeo traduce cada
hallazgo tecnico al control que lo pide, que es como se reporta en una auditoria.
"""

CONTROLES = {
    "5.15": "Control de acceso",
    "5.16": "Gestión de identidades",
    "5.17": "Información de autenticación",
    "8.2": "Derechos de acceso privilegiado",
    "8.5": "Autenticación segura",
    "8.8": "Gestión de vulnerabilidades técnicas",
    "8.9": "Gestión de la configuración",
    "8.15": "Registro de eventos",
    "8.16": "Actividades de seguimiento",
    "8.17": "Sincronización de relojes",
    "8.20": "Seguridad de las redes",
    "8.21": "Seguridad de los servicios de red",
    "8.22": "Segregación de redes",
    "8.24": "Uso de criptografía",
}


def orden(control: str) -> tuple[int, ...]:
    """'8.20' va despues de '8.9': se ordena por numero, no como texto."""
    return tuple(int(n) for n in control.split("."))

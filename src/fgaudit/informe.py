"""Salidas de la auditoria: JSON para otra herramienta, Markdown para el cliente y texto para la consola."""

import json
import unicodedata

from fgaudit import __version__, iso
from fgaudit.auditoria import Auditoria
from fgaudit.modelos import SEVERIDADES, Evidencia, Resultado

ETIQUETA = {"critica": "crítica", "alta": "alta", "media": "media", "baja": "baja"}


def a_json(auditoria: Auditoria) -> str:
    a = auditoria
    datos = {
        "herramienta": f"fgaudit {__version__}",
        "archivo": a.archivo,
        "fecha": a.fecha.isoformat(timespec="seconds"),
        "equipo": {"hostname": a.hostname, "modelo": a.modelo, "version": a.version, "vdoms": a.vdoms},
        "resumen": {
            "cumplimiento": a.cumplimiento,
            "chequeos": len(a.resultados),
            "evaluados": len(a.evaluados),
            "cumplen": sum(1 for r in a.resultados if r.estado == "cumple"),
            "fallan": len(a.fallas),
            "no_evaluables": len(a.resultados) - len(a.evaluados),
            "por_severidad": a.por_severidad(),
            "evidencias": sum(len(r.evidencias) for r in a.fallas),
        },
        "resultados": [r.a_dict() for r in a.resultados],
        "avisos": a.avisos,
    }
    return json.dumps(datos, ensure_ascii=False, indent=2) + "\n"


def _celda(texto: object) -> str:
    return str(texto).replace("|", "\\|").replace("\n", " ")


def _lineas(evidencias: list[Evidencia], maximo: int = 5) -> str:
    numeros = [str(e.linea) for e in evidencias if e.linea]
    if not numeros:
        return "no configurado"
    texto = ", ".join(numeros[:maximo]) + (" y más" if len(numeros) > maximo else "")
    return f"línea {texto}" if len(numeros) == 1 else f"líneas {texto}"


def _iso_con_nombre(controles: tuple[str, ...]) -> str:
    return ", ".join(f"{c} {iso.CONTROLES.get(c, '')}".strip() for c in controles)


def a_markdown(auditoria: Auditoria) -> str:
    a = auditoria
    fallas = a.fallas
    equipo = " · ".join(x for x in (a.hostname, a.modelo, f"FortiOS {a.version}" if a.version else None) if x)
    md = [
        "# Informe de auditoría de configuración FortiGate",
        "",
        "| | |",
        "|---|---|",
        f"| Archivo | `{a.archivo}` ({a.total_lineas} líneas) |",
        f"| Equipo | {equipo or 'sin datos'} |",
        f"| VDOMs | {', '.join(a.vdoms) if a.vdoms else 'no (un solo dominio)'} |",
        f"| Fecha | {a.fecha:%Y-%m-%d %H:%M} UTC |",
        f"| Herramienta | fgaudit {__version__}, {len(a.resultados)} chequeos |",
        "",
        "## Resumen ejecutivo",
        "",
    ]
    cumplen = sum(1 for r in a.resultados if r.estado == "cumple")
    md.append(f"**Cumplimiento: {a.cumplimiento} %** ({cumplen} de {len(a.evaluados)} chequeos evaluados cumplen).")
    md.append("")
    if not fallas:
        md.append(f"No se encontraron hallazgos en los {len(a.evaluados)} chequeos evaluados.")
    else:
        conteo = a.por_severidad()
        md += ["| Severidad | Chequeos con hallazgos |", "|---|---|"]
        md += [f"| {ETIQUETA[s]} | {conteo[s]} |" for s in SEVERIDADES]
        md.append("")
        criticos = [r for r in fallas if r.chequeo.severidad == "critica"]
        if criticos:
            md.append(f"**Atención inmediata ({len(criticos)} críticos):** dejan la red interna o la administración "
                      "del firewall expuestas y deberían corregirse antes de cualquier otro cambio.")
            md.append("")
            md += [f"- **{r.chequeo.id}** {r.chequeo.titulo} ({_lineas(r.evidencias)})" for r in criticos]
            md.append("")
        controles = sorted({c for r in fallas for c in r.chequeo.iso}, key=iso.orden)
        md.append(f"Los hallazgos afectan {len(controles)} controles del Anexo A de ISO/IEC 27001:2022: "
                  f"{', '.join(controles)}.")
    sin_evaluar = [r for r in a.resultados if r.estado == "no_evaluable"]
    if sin_evaluar:
        md += ["", f"{len(sin_evaluar)} chequeos no se pudieron evaluar con este archivo y deben verificarse a mano "
                   "(ver *No evaluables*)."]
    md += ["", "El porcentaje cuenta chequeos, no evidencias, y todos pesan igual: por eso se informa también la "
               "severidad de cada uno."]

    if fallas:
        md += ["", "## Hallazgos", "", "| ID | Severidad | Hallazgo | Evidencia | ISO 27001 |", "|---|---|---|---|---|"]
        md += [f"| {r.chequeo.id} | {ETIQUETA[r.chequeo.severidad]} | {_celda(r.chequeo.titulo)} | "
               f"{len(r.evidencias)} ({_lineas(r.evidencias)}) | {', '.join(r.chequeo.iso)} |" for r in fallas]
        md += ["", "## Detalle y corrección"]
        for r in fallas:
            md += _detalle(r)

    pasan = [r for r in a.resultados if r.estado == "cumple"]
    if pasan:
        md += ["", "## Chequeos que cumplen", ""]
        md += [f"- {r.chequeo.id} {r.chequeo.titulo}" for r in pasan]
    if sin_evaluar:
        md += ["", "## No evaluables", ""]
        md += [f"- {r.chequeo.id} {r.chequeo.titulo}: {r.nota}" for r in sin_evaluar]

    md += ["", "## Mapeo a ISO/IEC 27001:2022", "",
           "| Control | Nombre | Chequeos | Estado |", "|---|---|---|---|"]
    for control in sorted({c for r in a.resultados for c in r.chequeo.iso}, key=iso.orden):
        relacionados = [r for r in a.resultados if control in r.chequeo.iso]
        con_falla = [r.chequeo.id for r in relacionados if r.estado == "falla"]
        estado = f"con hallazgos ({', '.join(con_falla)})" if con_falla else "sin hallazgos"
        md.append(f"| {control} | {iso.CONTROLES.get(control, '')} | "
                  f"{', '.join(r.chequeo.id for r in relacionados)} | {estado} |")

    if a.avisos:
        md += ["", "## Avisos del lector", "", "Partes del archivo que no se entendieron (revisar a mano):", ""]
        md += [f"- {aviso}" for aviso in a.avisos]

    md += ["", "## Alcance", "",
           "Revisión estática del archivo de configuración: no se conecta al equipo ni prueba la red. No consulta "
           "vulnerabilidades de la versión exacta (ver los avisos del PSIRT de Fortinet), no evalúa perfiles de "
           "seguridad (IPS, antivirus, filtrado web) ni VPN, y no reemplaza la revisión de un analista. Las "
           "referencias al CIS FortiGate Benchmark son por nombre de sección y recomendación."]
    return "\n".join(md) + "\n"


def _detalle(r: Resultado) -> list[str]:
    c = r.chequeo
    md = ["", f"### {c.id} · {c.titulo}", "",
          f"**Severidad:** {ETIQUETA[c.severidad]} · **ISO/IEC 27001:2022:** {_iso_con_nombre(c.iso)} · "
          f"**CIS FortiGate Benchmark:** {c.cis}", "",
          f"**Por qué importa.** {c.explicacion}", "", "**Evidencia**", ""]
    con_vdom = any(e.vdom for e in r.evidencias)
    md += ["| Línea | Sección | Objeto | Detalle |" + (" VDOM |" if con_vdom else ""),
           "|---|---|---|---|" + ("---|" if con_vdom else "")]
    for e in r.evidencias:
        fila = f"| {e.linea or '-'} | {_celda(e.seccion)} | {_celda(e.objeto)} | {_celda(e.detalle)} |"
        md.append(fila + (f" {e.vdom or '-'} |" if con_vdom else ""))
    md += ["", f"**Recomendación.** {c.recomendacion}", "", "**Corrección (CLI de FortiOS):**", "", "```",
           c.correccion, "```"]
    return md


def a_consola(auditoria: Auditoria) -> str:
    a = auditoria
    equipo = ", ".join(x for x in (a.modelo, f"FortiOS {a.version}" if a.version else None) if x)
    cabecera = f"{a.archivo}: {a.hostname or 'hostname desconocido'}"
    lineas = [cabecera + (f" ({equipo})" if equipo else "") + f", {a.total_lineas} lineas"]
    cumplen = sum(1 for r in a.resultados if r.estado == "cumple")
    lineas.append(f"{len(a.resultados)} chequeos: {cumplen} cumplen, {len(a.fallas)} fallan, "
                  f"{len(a.resultados) - len(a.evaluados)} no evaluables -> cumplimiento {a.cumplimiento} %")
    lineas.append("por severidad: " + " | ".join(f"{s} {n}" for s, n in a.por_severidad().items()))
    for r in a.fallas:
        lineas.append(f"  [{r.chequeo.severidad:>7}] {r.chequeo.id} {r.chequeo.titulo} ({_lineas(r.evidencias, 3)})")
    for r in a.resultados:
        if r.estado == "no_evaluable":
            lineas.append(f"  (no evaluable) {r.chequeo.id} {r.chequeo.titulo}: {r.nota}")
    return sin_tildes("\n".join(lineas))


def sin_tildes(texto: str) -> str:
    """La consola va sin tildes: en Windows, con la salida redirigida, Python escribe en cp1252 y se ve basura."""
    return "".join(c for c in unicodedata.normalize("NFKD", texto) if not unicodedata.combining(c))

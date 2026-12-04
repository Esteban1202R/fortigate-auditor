# fortigate-auditor

Audita el archivo de configuración de un firewall **Fortinet FortiGate** (FortiOS 7.x) y entrega los hallazgos con **evidencia por número de línea**, el **comando de la CLI** que los corrige y su mapeo a **ISO/IEC 27001:2022 (Anexo A)** y al **CIS FortiGate Benchmark**.

![CI](https://github.com/Esteban1202R/fortigate-auditor/actions/workflows/ci.yml/badge.svg)

## Qué problema resuelve

Cuando un proveedor de servicios de seguridad recibe un cliente nuevo, o cuando una empresa se prepara para una auditoría ISO 27001, alguien tiene que revisar el firewall: ¿hay reglas que permiten todo?, ¿la administración está abierta a internet?, ¿los logs llegan al SIEM? Hacerlo a mano sobre un backup de miles de líneas es lento y depende de la memoria de quien revisa. Esta herramienta hace esa primera pasada en segundos, siempre con los mismos criterios, y deja un informe que se puede entregar: resumen ejecutivo para el gerente, detalle técnico con la corrección para quien administra el equipo y tabla de controles ISO para el auditor.

Entrada: el texto de `show full-configuration` o un backup de configuración (`.conf`) de FortiOS 7.x.
Salidas: `salida/informe.md`, `salida/hallazgos.json` y un resumen en consola.

## Qué revisa

| ID | Chequeo | Severidad | ISO/IEC 27001:2022 | CIS FortiGate Benchmark |
|---|---|---|---|---|
| FG-001 | Política que permite todo: origen `all`, destino `all`, servicio `ALL` | crítica | 5.15, 8.20, 8.22 | Policy and Objects: no usar ALL como servicio |
| FG-002 | Política que permite cualquier servicio desde la WAN hacia la red interna | crítica | 5.15, 8.20, 8.21 | Policy and Objects: no usar ALL como servicio |
| FG-003 | Servicios en texto claro (Telnet, FTP, TFTP, rlogin, SNMP, HTTP hacia servidores), con grupos de servicios expandidos | alta | 8.5, 8.21, 8.24 | (sin equivalente directo) |
| FG-004 | Política accept con `logtraffic disable` | media | 8.15, 8.16 | Policy and Objects: logging en todas las políticas |
| FG-005 | Políticas deshabilitadas que siguen en la configuración | baja | 8.9 | Policy and Objects: revisar políticas sin uso |
| FG-006 | Administración (HTTPS, SSH, HTTP, Telnet, SNMP) en la interfaz WAN | crítica | 5.15, 8.20, 8.21 | Network Settings: sin servicios de gestión en la WAN |
| FG-007 | Administración por HTTP o Telnet en cualquier interfaz | alta | 8.5, 8.21, 8.24 | Administrators: solo canales cifrados |
| FG-008 | Administradores sin trusted hosts (o con `0.0.0.0 0.0.0.0`) | alta | 5.15, 8.2, 8.5 | Administrators: trusted hosts en todas las cuentas |
| FG-009 | La cuenta de fábrica `admin` sigue existiendo | media | 5.16, 5.17, 8.2 | Administrators: contraseña de admin por defecto |
| FG-010 | Administradores locales sin doble factor | alta | 8.5 | (buena práctica complementaria) |
| FG-011 | TLS 1.0/1.1 en la GUI de administración o `strong-crypto disable` | alta | 8.24 | System Settings: strong encryption y TLS seguro en la GUI |
| FG-012 | Política de contraseñas deshabilitada o con menos de 12 caracteres | media | 5.17, 8.5 | Password Policy: política habilitada |
| FG-013 | `admintimeout` mayor a 15 minutos | media | 5.15, 8.5 | Administrators: idle timeout |
| FG-014 | Sin envío de logs a syslog ni a FortiAnalyzer | alta | 8.15, 8.16 | Logs and Reports: registro centralizado |
| FG-015 | Hora sin sincronizar por NTP | media | 8.17, 8.15 | System Settings: hora correcta por NTP |
| FG-016 | SNMP v1/v2c con comunidad `public` o `private` | alta | 5.17, 8.21 | SNMP: solo SNMPv3 |
| FG-017 | FortiOS en una rama anterior a 7.4 (leída del encabezado `#config-version`) | media | 8.8, 8.9 | System Settings: firmware al día |

Cada chequeo trae en el código la explicación técnica, la recomendación y los comandos de FortiOS para corregirlo, y todo eso sale en el informe. `python -m fgaudit listar` muestra la lista.

Controles del Anexo A usados: 5.15 control de acceso, 5.16 gestión de identidades, 5.17 información de autenticación, 8.2 derechos de acceso privilegiado, 8.5 autenticación segura, 8.8 gestión de vulnerabilidades técnicas, 8.9 gestión de la configuración, 8.15 registro de eventos, 8.16 actividades de seguimiento, 8.17 sincronización de relojes, 8.20 seguridad de las redes, 8.21 seguridad de los servicios de red, 8.22 segregación de redes y 8.24 uso de criptografía.

## Cómo funciona

```mermaid
flowchart LR
    A[backup .conf o<br/>show full-configuration] --> P[parser.py<br/>árbol config / edit / set<br/>con número de línea]
    P --> C[Configuracion<br/>raíz, config global, cada VDOM]
    C --> K[chequeos/<br/>FG-001 a FG-017]
    K --> R[auditoria.py<br/>cumple / falla / no evaluable<br/>y % de cumplimiento]
    R --> J[hallazgos.json]
    R --> M[informe.md]
    R --> T[consola + código de salida]
```

**El lector (`parser.py`)** convierte la sintaxis de FortiOS en un árbol. Entiende bloques `config` anidados dentro de `edit` (por ejemplo `config ipv6` dentro de una interfaz), valores entre comillas con espacios y comillas escapadas, varios valores por `set`, `unset` y `append`, valores que ocupan varias líneas (certificados, textos de avisos legales, aunque tengan la palabra `end` adentro), comentarios `#`, finales de línea CRLF, BOM, y los envoltorios `config global` / `config vdom` de un equipo con VDOMs, donde el `edit` del VDOM se cierra con `end` sin `next`. Si algo no se entiende (un `end` de más, un archivo cortado) lo anota como **aviso** y sigue: un backup real siempre trae secciones que la herramienta no conoce, y un "0 hallazgos" sobre un archivo mal leído no debe parecer un firewall limpio.

**Cada chequeo** es una función que recibe la configuración y devuelve una lista de evidencias (sección, objeto, línea, detalle y VDOM). Lista vacía = cumple. Si con el archivo no se puede decidir (por ejemplo, un backup sin el encabezado de versión), el chequeo se marca **no evaluable** para revisarlo a mano.

**Valores por defecto.** Un backup normal no escribe lo que está por defecto. Los chequeos aplican los valores por defecto de FortiOS cuando se conocen con seguridad: la acción de una política es `deny`, `admintimeout` es 5, la política de contraseñas viene deshabilitada (y con mínimo de 8 si se habilita sin indicarlo), `two-factor` viene en `disable` y syslog y FortiAnalyzer vienen apagados. Cuando el valor por defecto no es seguro de afirmar (NTP), el chequeo queda como no evaluable si el bloque no aparece.

**Cumplimiento** = chequeos que cumplen / chequeos evaluados × 100. Todos pesan igual, por eso el informe muestra también cuántos fallan en cada severidad.

## Instalación y uso

Requisitos: Python 3.12. No usa dependencias externas en tiempo de ejecución.

```bash
python -m venv .venv
.venv\Scripts\activate            # en Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"

# auditar una configuración (escribe salida/informe.md y salida/hallazgos.json)
python -m fgaudit auditar --config datos/fortigate_inseguro.conf --salida salida

# ver los chequeos disponibles
python -m fgaudit listar

# pruebas y estilo
python -m pytest
python -m ruff check .
```

Para auditar un equipo propio: en la CLI del FortiGate, `show full-configuration` (o el backup de *Configuration > Backup* sin cifrar) y guardar el texto en un archivo. **Ojo:** el backup trae hashes de contraseñas y llaves; trátelo como información confidencial y no lo suba a ningún repositorio.

### Códigos de salida

| Código | Significado |
|---|---|
| 0 | Sin hallazgos de la severidad indicada en `--falla-desde` (por defecto `critica`) o más grave |
| 1 | Hay al menos un hallazgo de esa severidad o más grave |
| 2 | Error: el archivo no existe o los argumentos son inválidos |

Así se puede usar como compuerta en un pipeline: si alguien sube a un repositorio de configuraciones un cambio que abre la administración a internet, el job falla. El [CI de este repo](.github/workflows/ci.yml) lo hace con la configuración endurecida. Para ser más estricto:

```bash
python -m fgaudit auditar --config firewall.conf --salida salida --falla-desde alta
```

## Ejemplo de salida

Ejecución real sobre las dos configuraciones de `datos/`. **Las dos son sintéticas**: se escribieron para este proyecto con la sintaxis de FortiOS 7.x, con IPs de documentación (RFC 5737) y privadas (RFC 1918), hostnames inventados y los secretos reemplazados por `ENC xxxx`. La herramienta se validó contra estos archivos y los de `tests/datos/`, **no contra un equipo FortiGate real**.

**Configuración insegura** (`datos/fortigate_inseguro.conf`, con errores a propósito):

```text
$ python -m fgaudit auditar --config datos/fortigate_inseguro.conf --salida salida
datos/fortigate_inseguro.conf: fw-sucursal-lab (FGT60F, FortiOS 7.0.12), 204 lineas
17 chequeos: 0 cumplen, 17 fallan, 0 no evaluables -> cumplimiento 0.0 %
por severidad: critica 3 | alta 7 | media 6 | baja 1
  [critica] FG-001 Politica que permite todo (origen all, destino all, servicio ALL) (linea 136)
  [critica] FG-002 Politica que permite cualquier servicio desde la WAN hacia la red interna (linea 149)
  [critica] FG-006 Administracion expuesta en la interfaz WAN (linea 37)
  [   alta] FG-003 Servicios en texto claro permitidos (Telnet, FTP, TFTP, SNMP v1/v2c, HTTP hacia servidores) (lineas 171, 183)
  [   alta] FG-007 Administracion por protocolos sin cifrar (HTTP o Telnet) (lineas 37, 45)
  [   alta] FG-008 Administradores sin restriccion de origen (trusted hosts) (lineas 66, 71)
  [   alta] FG-010 Administradores sin doble factor de autenticacion (lineas 66, 75)
  [   alta] FG-011 Criptografia debil en la administracion (TLS 1.0/1.1 o strong-crypto deshabilitado) (lineas 12, 17)
  [   alta] FG-014 Sin envio de logs a un syslog o FortiAnalyzer (lineas 105, 108)
  [   alta] FG-016 SNMP v1/v2c con comunidad por defecto (public/private) (linea 93)
  [  media] FG-004 Politica accept sin registro de trafico (logtraffic disable) (lineas 159, 184)
  [  media] FG-009 La cuenta de fabrica "admin" sigue existiendo (linea 66)
  [  media] FG-012 Politica de contrasenas deshabilitada o con menos de 12 caracteres (linea 63)
  [  media] FG-013 Sesion de administracion inactiva por mas de 15 minutos (linea 13)
  [  media] FG-015 La hora del equipo no se sincroniza por NTP (linea 84)
  [  media] FG-017 Version de FortiOS en una rama sin soporte (linea 1)
  [   baja] FG-005 Politicas deshabilitadas que siguen en la configuracion (linea 189)
informe en salida/informe.md y salida/hallazgos.json
resultado: 3 chequeos de severidad critica o mas grave -> codigo de salida 1
```

**Configuración endurecida** (`datos/fortigate_endurecido.conf`, la misma red con los hallazgos corregidos):

```text
$ python -m fgaudit auditar --config datos/fortigate_endurecido.conf --salida salida/endurecido
datos/fortigate_endurecido.conf: fw-central-lab (FGT60F, FortiOS 7.4.4), 209 lineas
17 chequeos: 17 cumplen, 0 fallan, 0 no evaluables -> cumplimiento 100.0 %
por severidad: critica 0 | alta 0 | media 0 | baja 0
informe en salida/endurecido/informe.md y salida/endurecido/hallazgos.json
resultado: sin hallazgos de severidad critica o mas grave -> codigo de salida 0
```

Fragmento de `salida/informe.md` de la primera ejecución (el resumen ejecutivo y uno de los 17 hallazgos del detalle):

````markdown
## Resumen ejecutivo

**Cumplimiento: 0.0 %** (0 de 17 chequeos evaluados cumplen).

| Severidad | Chequeos con hallazgos |
|---|---|
| crítica | 3 |
| alta | 7 |
| media | 6 |
| baja | 1 |

**Atención inmediata (3 críticos):** dejan la red interna o la administración del firewall expuestas y deberían corregirse antes de cualquier otro cambio.

- **FG-001** Política que permite todo (origen all, destino all, servicio ALL) (línea 136)
- **FG-002** Política que permite cualquier servicio desde la WAN hacia la red interna (línea 149)
- **FG-006** Administración expuesta en la interfaz WAN (línea 37)

Los hallazgos afectan 14 controles del Anexo A de ISO/IEC 27001:2022: 5.15, 5.16, 5.17, 8.2, 8.5, 8.8, 8.9, 8.15, 8.16, 8.17, 8.20, 8.21, 8.22, 8.24.

...

### FG-006 · Administración expuesta en la interfaz WAN

**Severidad:** crítica · **ISO/IEC 27001:2022:** 5.15 Control de acceso, 8.20 Seguridad de las redes, 8.21 Seguridad de los servicios de red · **CIS FortiGate Benchmark:** Network Settings: "Disable all management related services on WAN port"

**Por qué importa.** Si la interfaz que da a internet acepta HTTPS, SSH, HTTP, Telnet o SNMP, el login del firewall queda al alcance de cualquiera: fuerza bruta, credenciales filtradas y vulnerabilidades de la interfaz de administración (por ejemplo CVE-2022-40684, un bypass de autenticación de FortiOS que está en el catálogo CISA KEV). La WAN se reconoce por `set role wan` o por el nombre (wan, wan1...).

**Evidencia**

| Línea | Sección | Objeto | Detalle |
|---|---|---|---|
| 37 | system interface | interfaz "wan1" | administración abierta en la WAN: https, ssh, http |

**Recomendación.** Quitar los protocolos de administración de la WAN y administrar desde una interfaz o VLAN de gestión, o a través de la VPN. Si el acceso remoto es imprescindible, limitarlo con trusted hosts y una local-in policy.

**Corrección (CLI de FortiOS):**

```
config system interface
    edit "<interfaz-wan>"
        set allowaccess ping
    next
end
```
````

El informe completo sigue con la tabla de los 17 hallazgos, el detalle de cada uno y la tabla de mapeo a ISO 27001 (control, chequeos que lo cubren y si tiene hallazgos). En `hallazgos.json` cada evidencia queda así, lista para cargar en otra herramienta:

```json
{
  "seccion": "system snmp community",
  "objeto": "comunidad 1",
  "linea": 93,
  "detalle": "set name \"public\"",
  "vdom": null
}
```

## Estructura

```
src/fgaudit/
├─ parser.py             sintaxis de FortiOS -> árbol con números de línea, VDOMs y avisos
├─ modelos.py            Evidencia, Chequeo, Resultado, NoEvaluable
├─ chequeos/
│  ├─ base.py            decorador @chequeo, interfaces WAN, políticas activas, grupos de servicios
│  ├─ politicas.py       FG-001 a FG-005
│  ├─ administracion.py  FG-006 a FG-013
│  └─ sistema.py         FG-014 a FG-017 (logs, NTP, SNMP, versión)
├─ iso.py                nombres de los controles del Anexo A
├─ auditoria.py          corre los chequeos y calcula el cumplimiento
├─ informe.py            Markdown, JSON y consola
└─ cli.py                python -m fgaudit auditar | listar
datos/                   configuraciones sintéticas: insegura y endurecida
tests/                   116 pruebas: sintaxis difícil del lector y casos positivos y negativos por chequeo
```

## Limitaciones

- **Validado solo con configuraciones sintéticas** escritas con la sintaxis de FortiOS 7.x, no con el backup de un equipo real. Un backup real puede traer secciones o valores que no se previeron; el lector las tolera, pero algún chequeo podría necesitar ajustes.
- Es una revisión **estática** del archivo: no se conecta al equipo, no prueba la red y no ve el tráfico real (no sabe si una política se usa o no).
- No evalúa perfiles de seguridad (IPS, antivirus, filtrado web, inspección SSL), VPN IPsec/SSL, alta disponibilidad, local-in policies ni objetos IPv6 en detalle.
- FG-003 reconoce los servicios predefinidos por nombre; un servicio personalizado en el puerto 23 con otro nombre no se detecta. El servicio predefinido `SNMP` no distingue entre v2c y v3.
- La WAN se reconoce por `set role wan`, por el nombre (`wan*`), por SD-WAN y por las zonas que la contienen. Una WAN llamada `port1` sin `role wan` no se reconoce.
- FG-017 solo mira la rama (umbral 7.4, fijado a diciembre de 2026 según el ciclo de vida que publica Fortinet). No consulta vulnerabilidades de la versión exacta: para eso están los avisos del PSIRT de Fortinet.
- Las referencias al CIS FortiGate Benchmark son por **nombre de sección y recomendación**, no por número, porque la numeración cambia entre versiones del benchmark. El mapeo a ISO 27001 es una propuesta de analista: en una auditoría real se ajusta a la Declaración de Aplicabilidad de la organización.

## Referencias

- ISO/IEC 27001:2022, Anexo A (controles 5.15 a 8.24).
- CIS Fortigate Benchmark (Center for Internet Security), secciones Network Settings, System Settings, Policy and Objects y Logs and Reports.
- Fortinet, *FortiOS 7.x CLI Reference* y *Hardening your FortiGate*.
- CISA, Known Exploited Vulnerabilities Catalog (CVE-2022-40684, CVE-2024-21762).
- RFC 8996 (deprecación de TLS 1.0 y 1.1) y RFC 5737 (direcciones IPv4 para documentación).

## Autor

**Ian Esteban Ruiz Posso**: Ingeniería de Sistemas y Computación, Universidad de Cundinamarca. [GitHub](https://github.com/Esteban1202R) · [LinkedIn](https://www.linkedin.com/in/esteban-ruiz-825676205/)

## Licencia

MIT

# zero-token-guard

[English](README.md) | **Español**

**Seguridad para agentes de programación con IA que no gasta tokens cuando tu código está limpio.**

![Demo: Claude escribe una consulta SQL con un f-string, zero-token-guard reporta inyección SQL, Claude cambia a una consulta parametrizada y las siguientes ediciones no producen salida](docs/demo.svg)

> **Estado: primera versión (0.1.0).** Funciona y está probado en Windows, macOS y Linux,
> pero es joven: reporta cualquier cosa que parezca mal en los [issues](https://github.com/1Paul2/zero-token-guard/issues).
> Lo que cambió en cada versión está en el [changelog](CHANGELOG.md) (en inglés).

Los agentes de programación con IA, como Claude Code, escriben código rápido, pero también
introducen vulnerabilidades (inyección SQL, claves de API escritas en el código, `shell=True`,
verificación TLS desactivada...) y a veces inventan paquetes que no existen. Pedirle a la IA
que revise su propio código gasta tokens en cada revisión.

zero-token-guard se ejecuta **localmente**, justo después de que el agente edita un archivo o
ejecuta un comando que cambia archivos, y revisa solo esos archivos con detectores
deterministas. La revisión no usa IA, así que una edición limpia no cuesta nada.

## Instalación

zero-token-guard necesita Python 3.11 o más reciente y no tiene dependencias.

```bash
pip install zero-token-guard     # o: pipx install zero-token-guard
zero-token-guard install         # agrega el hook a este proyecto (ver --global más abajo)
zero-token-guard doctor          # revisa que todo esté en su lugar
```

## Cómo funciona

```
Claude edita un archivo, o ejecuta un comando que cambia archivos
      |
      v
Claude Code ejecuta el hook de zero-token-guard automáticamente
      |
      v
Los detectores incluidos revisan SOLO esos archivos, localmente
      |
      +-- limpio    -> sin salida -> Claude no se entera -> 0 tokens
      |
      +-- problema  -> un mensaje corto, p. ej.
                       app.py:42  SQL injection (CWE-89): use parameterized queries
                       -> Claude lo corrige -> el hook vuelve a revisar
```

Antes de que Claude termine, se revisan una vez más todos los archivos cambiados en la sesión,
así un problema ignorado se corrige o se te explica.

No es un servidor ni un programa en segundo plano: el hook se ejecuta un momento después de
cada edición o comando y termina.

## Benchmark

Seis tareas de programación realistas, dadas a Claude Code (Haiku) 3 veces en cada
configuración, 72 sesiones en total ([método y resultados completos](docs/benchmark.md), en
inglés):

| Configuración | Costo por tarea, comparado con no usar nada | Ejecuciones con una vulnerabilidad sin corregir |
|---|---|---|
| Sin protección | - | 3 de 18 |
| Solo el hook de zero-token-guard | +14% | **0 de 18** |
| Hook de zero-token-guard + reglas en `CLAUDE.md` (por defecto) | +41% | **0 de 18** |
| Revisión de seguridad con IA (prompt) | +72% | 0 de 18 |

Cuando el hook no encontró nada (15 de 18 ejecuciones), la sesión costó casi lo mismo que
sin protección. Los tokens se gastan solo para corregir un problema real. La mayor parte del costo
extra de la instalación por defecto viene de las reglas en `CLAUDE.md`, que hacen que Claude
escriba código más cuidadoso; `install --no-claude-md` instala solo el hook.

## Funciones

- **Tres detectores incluidos**, sin herramientas externas:
  - secretos y datos personales (claves de API, tokens, contraseñas, correos personales...),
    siempre enmascarados en la salida;
  - paquetes inventados en `requirements.txt`, `pyproject.toml`, `package.json`, `Pipfile`,
    `setup.py`, `setup.cfg`, scripts con metadatos en línea, `Cargo.toml`, `go.mod`, `Gemfile`,
    `composer.json`, las líneas `!pip install` de los notebooks y los paquetes que las listas de
    servidores MCP arrancan con `npx` y `uvx`, y versiones
    fijadas con vulnerabilidades conocidas (de la base de datos pública
    [OSV](https://osv.dev)), también las indirectas de los lockfiles, y scripts de
    instalación que descargan y ejecutan código. Los comandos como `pip install` y
    `npm install` se revisan **antes** de ejecutarse;
  - reglas de vulnerabilidades para Python (también en notebooks de Jupyter) y
    JavaScript/TypeScript (también dentro de archivos `.vue`, `.svelte`, `.astro` y `.html`, y
    en scripts sin extensión que empiezan con `#!/usr/bin/env python3` o `node`), relacionadas con CWE y el OWASP Top 10,
    y valores que las plantillas HTML (Jinja2, Django, EJS, Handlebars, Blade, ERB) insertan
    sin escapar. Los argumentos que un modelo de IA le pasa a las herramientas de un servidor
    MCP también cuentan como entrada;
  - reglas de vulnerabilidades para PHP, con Laravel, Symfony y WordPress: inyección SQL y de
    comandos, cross-site scripting, `unserialize` inseguro y archivos elegidos por el usuario;
  - reglas de vulnerabilidades para Go (net/http, gin, echo, fiber, GORM): inyección SQL y de
    comandos, HTML con entrada, rutas y direcciones del usuario, e `InsecureSkipVerify`;
  - reglas de vulnerabilidades para Java y Kotlin (Spring, servlets, JDBC, JPA) y C# (ASP.NET
    Core, Entity Framework, Dapper): inyección SQL y de comandos, deserialización insegura,
    lectores de XML que leen entidades externas y revisiones de certificados que aceptan
    cualquier servidor;
  - reglas de vulnerabilidades para Ruby y Rails: inyección SQL y de comandos, `html_safe` y
    `raw` con entrada, `Marshal.load`, `send` y `constantize` de la petición, `params.permit!`
    y la protección CSRF apagada;
  - reglas para workflows de GitHub Actions: inyección en scripts, código de un pull request
    ejecutado con secretos, acciones que pueden cambiar y secretos en logs y líneas de
    comandos;
  - reglas para Dockerfile, Compose y Kubernetes: scripts descargados, contenedores
    privilegiados, el socket de Docker, espacios de nombres del host y puertos de bases de
    datos abiertos;
  - reglas para migraciones de Supabase: tablas sin seguridad a nivel de fila, políticas
    abiertas a cualquiera y funciones que corren con los permisos de su dueño;
  - reglas para las reglas de seguridad de Firebase (Firestore, Storage, Realtime Database):
    datos abiertos a cualquiera, el "modo de prueba" de la consola y escrituras permitidas a
    cualquier usuario con sesión;
  - reglas para Terraform (AWS, Google Cloud, Azure): puertos de administración y de bases de
    datos abiertos a internet, buckets públicos, bases de datos con dirección pública y
    políticas que permiten todo;
  - reglas para scripts de shell y PowerShell: scripts descargados que se ejecutan, `eval` de
    los argumentos, `chmod 777` y comprobaciones de certificados desactivadas;
  - reglas para la configuración de agentes (`.claude/settings.json`, `.mcp.json`,
    `.vscode/tasks.json`): hooks que descargan código, una dirección de API que no es la
    oficial, servidores MCP sin preguntar o por `http://`, y permisos para cualquier comando;
  - texto que las personas no ven y un modelo de IA sí, en cualquier archivo (`CLAUDE.md`,
    skills, código), y caracteres que hacen que el código se vea distinto de lo que hace.
- **Cero tokens cuando el código está limpio**, y un solo mensaje corto cuando hay un problema
  real.
- **Revisión antes de cada commit** para el código que escribes o pegas tú, y un aviso cuando
  tus commits publicarían un correo personal.
- **Instalador de un comando** (`zero-token-guard install`) que agrega el hook sin dañar tu
  configuración de Claude Code, y un comando `doctor` para revisar la instalación.
- **Privado por diseño**: tu código nunca sale de tu máquina; solo se envían nombres de
  paquetes (y versiones fijadas) a los registros públicos de paquetes (PyPI, npm,
  crates.io, RubyGems, Packagist) y a OSV.
- Solo la biblioteca estándar de Python, en Windows, macOS y Linux.

## Privacidad

zero-token-guard está hecho para que nunca pueda filtrar lo que protege:

- **Tu código nunca sale de tu máquina.** Todas las revisiones se ejecutan localmente.
- **El único tráfico de red** es el nombre (y, para las vulnerabilidades conocidas, la
  versión) de los paquetes de tus archivos de dependencias, de tus listas de servidores MCP
  (`npx`, `uvx`) o de un comando que los instala,
  enviado a los registros públicos (PyPI, npm, crates.io, RubyGems y Packagist) para
  comprobar que existen, y a la base de datos pública [OSV](https://osv.dev) para buscar
  vulnerabilidades conocidas. Los módulos de Go solo se consultan en OSV. Un comando o un
  archivo que usa un registro privado (un índice privado en un `Pipfile`, un `source` privado
  en un `Gemfile`, `repositories` en un `composer.json`, una dependencia `git` o `path`) no se
  revisa, así que sus nombres no se envían. Ni contenido de
  archivos, ni rutas, ni telemetría. Un test asegura que ninguna otra parte del código puede usar la red.
- **Los secretos nunca se muestran completos.** El mensaje que recibe Claude contiene solo la
  ubicación y la regla (`config.py:3  ZTG-SEC-001 AWS access key (CWE-798)  ...`), nunca el
  valor. Cuando hay que mostrar un valor, va enmascarado: `AKIA****PLE`.
- **Los avisos** nombran la revisión que falló y el tipo de error, nunca el texto del error.
- **Los únicos archivos que escribe** son pequeñas cachés en tu carpeta de caché de usuario,
  fuera del repositorio: hashes de los hallazgos ya reportados en la sesión actual (para no
  repetirlos) y las rutas, dentro del proyecto, de los archivos cambiados en ella, las
  respuestas de los registros sobre nombres de paquetes (si existe, fecha de la primera
  versión), las respuestas de OSV para versiones fijadas (IDs de avisos) y, durante 5 minutos
  después de una consulta fallida, la hora hasta la que se omiten las revisiones de red. Un
  registro corto de las revisiones que fallaron tiene la fecha, la revisión y el tipo de error,
  para `doctor`. Nunca guardan código ni secretos.

## Instalar el hook

Elige si la protección cubre un proyecto o todos:

```bash
zero-token-guard install            # este proyecto: .claude/settings.json (igual que --project)
zero-token-guard install --global   # todos los proyectos: ~/.claude/settings.json
```

En Windows, `~` es tu carpeta de usuario (`C:\Users\<tú>`). Si definiste `CLAUDE_CONFIG_DIR`,
`--global` usa el `settings.json` de esa carpeta, como hace Claude Code. Instálalo en solo uno
de los dos lugares: si está en ambos, se ejecuta dos veces cada vez, y el comando te
avisa.

El comando agrega el hook y deja intacto todo lo demás del archivo de configuración:

- Si el archivo no existe, lo crea.
- Si ya tiene configuración u otros hooks, se conservan tal cual, y se guarda una copia del
  archivo anterior a su lado (`settings.json.<fecha>-<hora>.bak`).
- Si el hook ya está, no cambia nada, así que ejecutar el comando dos veces es seguro. Una
  entrada de una versión anterior se actualiza con las revisiones de los comandos de terminal.
- Un archivo que no es JSON válido nunca se toca. Corrígelo primero y vuelve a ejecutar el
  comando.

El hook se ejecuta como `zero-token-guard hook`. Si `zero-token-guard` no está en tu PATH (por
ejemplo, lo instalaste en un entorno virtual que no está activado), se usa la ruta completa
del programa y recibes una nota: Claude Code repite el comando antes de cada reporte, así que
la forma corta gasta menos tokens.

`install` también agrega un conjunto corto de reglas de seguridad (unas 20 líneas) a
`CLAUDE.md`: el del proyecto o, con `--global`, el de `~/.claude/`. Claude las lee al inicio de
cada sesión, así que muchos problemas nunca se escriben y nunca necesitan un reporte. Van entre
los marcadores `<!-- zero-token-guard:start -->` y `<!-- zero-token-guard:end -->`; el resto
del archivo no se toca, y ejecutar `install` de nuevo solo actualiza el texto entre los
marcadores. Usa `--no-claude-md` para omitir esto. Las reglas se basan en la
[Security-Focused Guide for AI Code Assistant Instructions](https://best.openssf.org/Security-Focused-Guide-for-AI-Code-Assistant-Instructions)
de OpenSSF (ver [NOTICE](NOTICE)).

Para quitarlo:

```bash
zero-token-guard uninstall            # este proyecto (igual que --project)
zero-token-guard uninstall --global   # la configuración de usuario
```

Solo se quitan el hook de zero-token-guard y el bloque entre los marcadores de `CLAUDE.md`;
toda otra configuración, hook y línea se queda. Un archivo que no tenía nada más se borra, así
que el proyecto queda como estaba antes de `install`. Si no hay nada instalado, no cambia nada.

### Otros agentes: Codex y Gemini CLI

El mismo comando `zero-token-guard hook` también funciona como hook de OpenAI Codex (después de
`apply_patch`) y de Gemini CLI (después de `write_file` y `replace`). Por ahora el instalador
solo configura Claude Code. Agrega el hook a mano, con la configuración que aparece en
[docs/other-agents.md](docs/other-agents.md) (en inglés), que también explica qué se verificó
de cada agente.

## Revisión antes de cada commit

El hook de Claude Code solo ve los archivos que Claude cambia. Para revisar también lo que
escribes o pegas tú, agrega la revisión pre-commit a un repositorio de git:

```bash
zero-token-guard install --git-hook     # ejecútalo en el repositorio
zero-token-guard uninstall --git-hook   # para quitarla
```

Antes de cada `git commit`, revisa exactamente lo que el commit va a guardar (`scan --staged`,
ver más abajo) y el correo del commit. Si encuentra un problema, el commit se detiene con la
lista; corrígelo, u omite la revisión una vez con `git commit --no-verify`.

- Un hook pre-commit que ya exista se conserva: se renombra a
  `pre-commit.before-zero-token-guard` y se ejecuta primero. `uninstall --git-hook` lo
  restaura.
- Si zero-token-guard no está instalado en la máquina, o la revisión no puede ejecutarse, el
  commit pasa con un aviso. La revisión nunca te deja fuera de tu propio repositorio.
- Funciona con Git for Windows, macOS y Linux, y respeta `core.hooksPath`.

Con el [framework pre-commit](https://pre-commit.com), agrega esto a
`.pre-commit-config.yaml` en su lugar:

```yaml
- repo: https://github.com/1Paul2/zero-token-guard
  rev: <una etiqueta de versión>
  hooks:
    - id: zero-token-guard
```

## Revisar la instalación

```bash
zero-token-guard doctor
```

Imprime una línea por revisión, con una corrección de una línea debajo de cada aviso (la
salida está en inglés):

```text
OK    version: zero-token-guard 0.1.0, Python 3.12.4
OK    Claude Code hook: installed (this project: .claude/settings.json)
--    pre-commit check: not installed (optional)
      fix: zero-token-guard install --git-hook
OK    config: no .zero-token-guard.toml found, defaults used
OK    detectors: all 16 on
OK    package registries: PyPI and npm answered
OK    vulnerability database: OSV answered
OK    commit email: noreply or allowed address
```

Revisa si el hook de Claude Code está instalado en este proyecto, globalmente o en ambos, y si
el programa que ejecuta todavía existe. También revisa la revisión pre-commit, el archivo de
configuración, los detectores activos, los registros de paquetes y OSV (preguntando por un
solo nombre y versión de paquete conocido, nada más) y el correo de los commits. El código de
salida es 1 cuando algo necesita atención. Qué significa cada aviso, y qué probar cuando el
hook no se ejecuta, está en [docs/faq.md](docs/faq.md#troubleshooting) (en inglés).

## Revisiones manuales

Los mismos detectores pueden ejecutarse fuera de Claude Code, cuando quieras o en CI:

```bash
zero-token-guard scan                        # la carpeta actual
zero-token-guard scan src app.py             # archivos y carpetas
zero-token-guard scan --staged               # lo que `git commit` guardaría
zero-token-guard scan --min-severity medium  # reporta también los hallazgos medios
zero-token-guard scan --agent-config         # solo la configuración e instrucciones de agentes:
                                             # úsalo antes de abrir un proyecto ajeno
zero-token-guard scan --format json          # para otras herramientas
zero-token-guard scan --format sarif --output results.sarif   # para el code scanning de GitHub
```

Una revisión manual lista todos los hallazgos con su severidad, nunca oculta un hallazgo que ya
reportó y no tiene límite de tiempo. El archivo de configuración (más abajo) sí se aplica.

`--format json` y `--format sarif` (SARIF 2.1.0) se arman con el mismo texto fijo que la lista
para personas: regla, CWE, categoría OWASP, arreglo y lugar. El código encontrado nunca se
escribe, así que un reporte nunca contiene un secreto. Los códigos de salida son los mismos en
todos los formatos. Para ver los hallazgos en la pestaña Security de un repositorio de GitHub:

```yaml
- run: zero-token-guard scan --format sarif --output results.sarif
  continue-on-error: true
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

| Código de salida | Significado |
|---|---|
| `0` | No se encontraron problemas. |
| `1` | Se encontraron problemas (la lista está en la salida estándar). Úsalo para que falle un trabajo de CI. Con `--staged`, también cuando la revisión del correo está en `block`. |
| `2` | La revisión no pudo ejecutarse: argumentos incorrectos, una ruta que no existe, o `--staged` fuera de un repositorio de git. |

### Revisión del correo de los commits

Cada commit guarda tu correo, y una vez que se sube a GitHub cualquiera puede leerlo. Con
`--staged`, la revisión también comprueba el correo que usará git (`git config user.email`, o
las variables `GIT_AUTHOR_EMAIL` / `GIT_COMMITTER_EMAIL`). Si el repositorio tiene un remoto de
GitHub y la dirección no es tu dirección privada `@users.noreply.github.com`, recibes un aviso
de 3 líneas con la solución. La dirección se muestra enmascarada.

Por defecto solo avisa y nunca detiene un commit. Usa `[commit-email]` en el archivo de
configuración para que bloquee el commit, desactivarla o permitir direcciones que deben ser
públicas.

## Configuración

Todo funciona sin archivo de configuración. Para cambiar un ajuste, crea
`.zero-token-guard.toml` en la raíz del proyecto (o en tu carpeta de usuario, para usarlo en
todos los proyectos). Se usa primero el del proyecto; todos los ajustes son opcionales.

```toml
min_severity = "high"    # severidad mínima reportada: low, medium, high o critical
max_findings = 5         # hallazgos listados en un mensaje; el resto se cuenta como "+N more"
max_file_size = 1000000  # bytes; los archivos más grandes se omiten
time_budget = 5          # segundos que el hook puede usar por edición (hasta 15)
repeat_limit = 2         # veces que se reporta el mismo hallazgo por sesión; 0 = siempre
review_at_end = true     # revisa los archivos cambiados una vez más antes de que Claude termine
ignore = ["generated/", "*.min.js", "docs/legacy/"]  # archivos y carpetas que nunca se revisan

[detectors]              # todos los detectores incluidos están activos por defecto
secrets = true
personal-data = true
packages = true          # usa la red: solo nombres de paquetes
vulnerabilities = true   # usa la red: solo nombres y versiones fijadas
sources = true           # de dónde vienen los paquetes (sin red)
python = true
javascript = true
php = true
go = true
java = true              # Java y Kotlin
csharp = true
ruby = true
templates = true         # plantillas HTML (Jinja2, Django, EJS, Handlebars...)
workflows = true         # workflows de GitHub Actions
containers = true        # archivos Dockerfile, Compose y Kubernetes
supabase = true          # migraciones de Supabase (seguridad por fila)
firebase = true          # reglas de seguridad de Firebase
terraform = true         # archivos de Terraform
shell = true             # scripts de shell y PowerShell
agent-config = true      # configuración de agentes (.claude, .mcp.json, tasks.json)
hidden-text = true       # caracteres invisibles, también en CLAUDE.md y skills

[personal-data]
allow = ["me@mycompany.com", "mycompany.com"]  # direcciones o dominios que deben ser públicos

[commit-email]
mode = "warn"            # warn, block u off
allow = ["me@mycompany.com"]
```

| Ajuste | Por defecto | Qué hace |
|---|---|---|
| `min_severity` | `"high"` | Los hallazgos por debajo de esta severidad no se reportan. Las reglas medias (números de teléfono, JSON Web Tokens) necesitan `"medium"`. |
| `max_findings` | `5` | Cuántos hallazgos lista un mensaje (de 1 a 100). Menos hallazgos, menos tokens. |
| `max_file_size` | `1000000` | Los archivos de más de esta cantidad de bytes se omiten. |
| `time_budget` | `5` | Segundos que el hook puede usar por edición. Las revisiones que siguen corriendo se omiten, nunca la edición. |
| `repeat_limit` | `2` | Después de reportar el mismo hallazgo esta cantidad de veces en una sesión, el hook no vuelve a mencionarlo. `0` lo reporta siempre. Las revisiones manuales y la revisión pre-commit siempre reportan todo. |
| `review_at_end` | `true` | Antes de que Claude (o un subagente) termine, los archivos cambiados en la sesión se revisan una vez más. Claude continúa solo una vez por el mismo hallazgo, para corregirlo o explicarlo. |
| `ignore` | `[]` | Patrones de archivos que nunca se revisan. Sin `/` coinciden con cualquier nombre de archivo o carpeta (`*.min.js`, `vendor`); con `/` coinciden con la ruta desde la raíz del proyecto (`generated/`, `src/legacy/*.py`). |
| `[detectors]` | todos `true` | Desactiva un detector incluido con `false`. |
| `[personal-data] allow` | `[]` | Direcciones de correo o dominios completos que deben ser públicos y no deben reportarse. |
| `[commit-email] mode` | `"warn"` | Qué hacer cuando tu correo de git publicaría una dirección personal: `warn` (avisar), `block` (bloquear el commit) u `off` (nada). |
| `[commit-email] allow` | `[]` | Direcciones de correo de commits que deben ser públicas. |

Un archivo de configuración dañado nunca detiene la herramienta: un archivo que no es TOML
válido se ignora, un ajuste con un valor incorrecto conserva su valor por defecto, y el
problema se muestra como un aviso corto (nunca en el mensaje que recibe Claude).

## Cobertura

Las reglas incluidas cubren la mayoría de las categorías del OWASP Top 10:2025 y las entradas
del CWE Top 25 (2025) que se pueden detectar leyendo código Python o JavaScript: inyección SQL
y de comandos, inyección de código, cross-site scripting, path traversal, SSRF, CSRF
desactivado, deserialización insegura, secretos y datos personales, paquetes inventados o con
vulnerabilidades conocidas, entre otras. Las demás (por ejemplo, errores de memoria de C y C++,
o fallas de autorización que dependen de la lógica de la aplicación) están marcadas como fuera
de alcance, con el motivo.

Las tablas completas, generadas automáticamente a partir de las reglas, están en la
[sección Coverage del README en inglés](README.md#coverage). Cada regla se explica en
[docs/rules.md](docs/rules.md) (en inglés).

"Cubierto" significa que al menos una regla busca esa debilidad, no que se detecten todas sus
formas. [docs/detection.md](docs/detection.md) (en inglés) muestra qué detecta la herramienta y
qué no, con pares de programas vulnerables y seguros.

## Más información

La documentación detallada está en inglés:

- [docs/faq.md](docs/faq.md): preguntas frecuentes (privacidad, falsos positivos, cómo omitir
  un hallazgo, Windows) y qué hacer cuando el hook no se ejecuta.
- [docs/rules.md](docs/rules.md): todas las reglas, con un ejemplo y cómo corregirlas.
- [docs/performance.md](docs/performance.md): cuánto tarda el hook después de una edición
  (unos 0,2 segundos para un archivo normal).
- [PROJECT_BRIEF.md](PROJECT_BRIEF.md): el diseño completo, los principios y el plan.
- [CONTRIBUTING.md](CONTRIBUTING.md): cómo preparar el proyecto y elegir una tarea.
- [Issues](https://github.com/1Paul2/zero-token-guard/issues): cada tarea es un issue sin
  asignar; comenta en uno antes de empezarlo.
- [Discussions](https://github.com/1Paul2/zero-token-guard/discussions): ideas y preguntas.

## Licencia

[MIT](LICENSE). Los proyectos que inspiraron el diseño se mencionan en [NOTICE](NOTICE).

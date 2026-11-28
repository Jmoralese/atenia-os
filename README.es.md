# AtenIA OS

[English](README.md) | Español

AtenIA OS es una capa de agentes prevista sobre Arch Linux. Tú dices qué quieres
que se haga, los agentes lo hacen con los permisos que concedes para cada
encargo, y tú supervisas y decides. Es software libre bajo la Apache License 2.0,
construido en abierto con su comunidad, como se construyen las distribuciones de
Linux.

## Estado

**Pre-alfa. No lo uses con datos reales ni en una máquina que te importe.**

Todavía no hay código, ni paquetes, ni ISO. Este repositorio contiene el plan, la
arquitectura de partida y las reglas con las que se construye el proyecto. El
avance se sigue en [plan/STATUS.md](plan/STATUS.md), y la lista completa de
tareas con sus criterios de aceptación está en
[plan/backlog.yaml](plan/backlog.yaml).

## Qué funciona hoy

Nada. Ninguna función de AtenIA OS existe ni se ha probado todavía.

Esta sección enumerará una función solo cuando una prueba de este repositorio la
demuestre. Hasta entonces, todo lo demás de este README describe intenciones, no
comportamiento.

## Qué pretende ser

El diseño está escrito en
[docs/architecture/OVERVIEW.md](docs/architecture/OVERVIEW.md) (en inglés). Los
registros de decisiones de arquitectura de `docs/adr/` lo confirmarán o lo
cambiarán; los primeros son la tarea T002. En resumen, el plan es este:

- La unidad de trabajo es el **encargo**, no la aplicación. Cada encargo recibe
  una concesión con un alcance (rutas, hosts, herramientas), un presupuesto
  (pasos, tokens, tiempo, dinero) y una caducidad.
- Cada acción se clasifica como reversible o irreversible. Las reversibles se
  pueden deshacer; las irreversibles esperan tu aprobación expresa.
- El contenido de fuera (páginas web, correo, documentos, salida de
  herramientas) se etiqueta como no fiable. Una acción irreversible que se
  deriva de contenido no fiable siempre te pregunta antes.
- Un modelo local pequeño se encarga del trabajo diario. El resto lo hace un
  modelo remoto que conectas tú mismo, o ninguno. Está previsto un modo solo
  local.
- Las piezas son servicios Linux corrientes: unidades de systemd, interfaces
  D-Bus, polkit, paquetes de pacman, rutas FHS y XDG.

El primer objetivo es la versión 0.1.0: una ISO instalable con la capa de
agentes funcionando de principio a fin en una máquina virtual. Ninguno de los
puntos anteriores está implementado todavía.

## Cómo se construye

Agentes de IA escriben la mayor parte del código y de la documentación de
AtenIA OS. Una persona, el fundador, marca el rumbo y toma las decisiones caras
de revertir. Lo decimos abiertamente porque debes saberlo antes de confiar en el
proyecto o de contribuir a él.

Los agentes trabajan con las mismas reglas que las personas que contribuyen:

- Tras los dos commits fundacionales, cada cambio es una tarea de
  [plan/backlog.yaml](plan/backlog.yaml), en su propia rama, integrada mediante
  una pull request.
- Una tarea solo está terminada cuando pasan sus criterios de aceptación y las
  puertas de [docs/process/ENGINEERING.md](docs/process/ENGINEERING.md):
  formato, lints sin avisos, pruebas, comprobación de licencias y avisos de
  seguridad, una revisión adversarial y una auditoría de seguridad donde el área
  lo exige.
- Los papeles que desempeñan los agentes están definidos en
  [.claude/agents/](.claude/agents/).
- Cada commit que escribe un agente lleva una línea `Co-Authored-By` que nombra
  el modelo de IA. Puedes comprobarlo con
  `git log --format='%h %(trailers:key=Co-Authored-By)'`.

Un relato completo del proceso de los agentes, `docs/process/AGENTS.md`, está
previsto en la tarea T040.

## Contribuir

Lee [CONTRIBUTING.md](CONTRIBUTING.md) (en inglés). Las contribuciones se aceptan
bajo el Developer Certificate of Origin (una línea `Signed-off-by` en cada
commit); no hay acuerdo de licencia de contribuidor (CLA). Todas las personas
que participan siguen el [Código de conducta](CODE_OF_CONDUCT.md). Cómo se toman
las decisiones se describe en [GOVERNANCE.md](GOVERNANCE.md), y los mantenedores
actuales figuran en [MAINTAINERS](MAINTAINERS).

## Seguridad

No informes de problemas de seguridad en issues públicas.
[SECURITY.md](SECURITY.md) explica cómo informar de ellos en privado.

## Licencia

AtenIA OS se distribuye bajo la [Apache License 2.0](LICENSE). Consulta también
[NOTICE](NOTICE).

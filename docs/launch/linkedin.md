# LinkedIn

Attach the demo (as a video or image) or a screenshot of the README.

## English

I just released zero-token-guard 0.1.0, an open-source security check for code written by AI
agents such as Claude Code.

AI agents write code fast, but they repeat the same mistakes: SQL injection, exposed API
keys, packages that do not exist. Asking the model to review its own code works, but it
spends tokens on every edit.

zero-token-guard runs locally after every edit and checks only the file that changed, with
53 fixed rules mapped to CWE and the OWASP Top 10. When the code is clean it stays silent
and costs nothing; when there is a problem, the agent gets one short line and fixes it.

I measured it in 72 real coding sessions: when the hook found nothing, the session cost
about the same as with no guard. With the hook, no vulnerability was left in 18 runs (3 of
18 without it), for 14% more cost; asking the model to review its own code cost 72% more.

Free, private (your code never leaves your machine) and built with the Python standard
library. Feedback welcome:
https://github.com/1Paul2/zero-token-guard

#security #AI #opensource #Python

## Español

Acabo de publicar zero-token-guard 0.1.0, una revisión de seguridad de código abierto para
el código que escriben agentes de IA como Claude Code.

Los agentes de IA escriben código rápido, pero repiten los mismos errores: inyección SQL,
claves de API expuestas, paquetes que no existen. Pedirle al modelo que revise su propio
código funciona, pero gasta tokens en cada edición.

zero-token-guard se ejecuta localmente después de cada edición y revisa solo el archivo que
cambió, con 53 reglas fijas relacionadas con CWE y el OWASP Top 10. Cuando el código está
limpio no dice nada y no cuesta nada; cuando hay un problema, el agente recibe una línea
corta y lo corrige.

Lo medí en 72 sesiones reales de programación: cuando el hook no encontró nada, la sesión
costó casi lo mismo que sin protección. Con el hook no quedó ninguna vulnerabilidad en 18
ejecuciones (3 de 18 sin él), con un 14% más de costo; pedirle al modelo que revisara su
propio código costó un 72% más.

Gratis, privado (tu código nunca sale de tu máquina) y hecho solo con la biblioteca estándar
de Python. Se agradece cualquier comentario:
https://github.com/1Paul2/zero-token-guard

#seguridad #IA #opensource #Python

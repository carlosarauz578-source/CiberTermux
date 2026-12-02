# TH-015 — Bóveda de documentos (TOCTOU)

## Resumen

- **Categoría:** PWN / explotación de condiciones de carrera
- **Servicio:** `chals.tropicalhunters.com:9010`
- **Vulnerabilidad:** Time-of-Check to Time-of-Use (TOCTOU)
- **Estado:** Resuelto; bandera confirmada
- **Binario original:** [`retos/TH-015/toctou`](../../TH-015/toctou)

El servicio permite leer documentos marcados como públicos. La validación y la apertura efectiva del archivo ocurren en momentos separados. Como varias conexiones pueden compartir una misma sesión, una segunda conexión puede sustituir el archivo después de la validación y antes de su apertura.

## Análisis

El servicio solicita un identificador de sesión y acepta los comandos:

- `write <nombre> <texto>`
- `link <nombre> <destino>`
- `read <nombre>`
- `quit`

La cadena observada durante la lectura confirma la ventana vulnerable:

`Check passed. Waiting before opening the path...`

La comprobación inicial exige un archivo regular y valida que su contenido sea público. Después espera y vuelve a abrir la ruta. La escritura concurrente permite reemplazar el archivo durante esa pausa.

Un enlace simbólico creado con `link acceso publico` no sirve como objetivo: `read acceso` devuelve `The initial path must be a regular file.` La carrera debe realizarse sobre el archivo regular `publico`.

## Procedimiento reproducible

1. Abrir dos conexiones TCP simultáneas a `chals.tropicalhunters.com:9010`.
2. En ambas, introducir exactamente el mismo identificador de sesión.
3. En la primera conexión, crear un archivo público: `write publico PUBLIC`.
4. En la primera conexión, iniciar `read publico`.
5. Esperar a que el servicio responda `Check passed. Waiting before opening the path...`.
6. Antes de que termine la pausa, usar la segunda conexión para ejecutar `write publico SECRET`.
7. Recoger la respuesta de la primera conexión: el servicio lee el contenido secreto y devuelve la bandera.

La prueba automatizada utilizó Python 3 y sockets TCP para mantener ambas conexiones activas y coordinar la escritura con la ventana de lectura. Se empleó un identificador de sesión nuevo para la prueba.

## Resultado

**Bandera confirmada:**

`TH{RLnl6YM4uxOq7SPjS7nTuebU}`

## Impacto

Un usuario capaz de operar varias conexiones dentro de la misma sesión puede alterar el objeto entre la autorización y el uso. Esto rompe la garantía de que el contenido finalmente leído es el mismo que fue validado.

## Mitigaciones

- Evitar validar una ruta y volver a abrirla posteriormente.
- Abrir el archivo una sola vez y realizar las comprobaciones sobre el mismo descriptor.
- Usar operaciones seguras basadas en descriptores (`openat` y opciones como `O_NOFOLLOW`, según el diseño).
- Restringir enlaces simbólicos y cambios de nombre dentro del directorio de sesión.
- Aplicar controles de concurrencia o mecanismos de bloqueo adecuados.
- Verificar permisos, tipo y contenido del objeto efectivamente abierto, no de una ruta que pueda cambiar.

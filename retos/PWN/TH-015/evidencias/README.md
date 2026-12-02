# TH-015 — Evidencias

## Evidencia técnica confirmada

- El servicio acepta dos conexiones simultáneas con el mismo identificador de sesión.
- `write publico PUBLIC` responde `ok`.
- `link acceso publico` responde `ok`.
- `read acceso` falla con `The initial path must be a regular file.`, por tratarse de un enlace simbólico.
- `read publico` alcanza el estado `Check passed. Waiting before opening the path...`.
- Mientras la primera conexión espera, la segunda ejecuta `write publico SECRET` y recibe `ok`.
- La primera conexión devuelve la bandera confirmada: `TH{RLnl6YM4uxOq7SPjS7nTuebU}`.

## Método de obtención

Prueba automatizada con Python 3.13.13 y sockets TCP, usando dos conexiones concurrentes y un identificador de sesión compartido. No se publican identificadores de sesión efímeros ni datos de autenticación.

## Artefacto

El binario original se conserva en `retos/TH-015/toctou`. El análisis y la reproducción se documentan en el expediente principal.

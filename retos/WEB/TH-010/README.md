# TH-010 — EduLab: Stored XSS y captura de sesión del profesor

## Resumen

- **Plataforma:** Tropical Hunters CTF — EduLab
- **Categoría:** WEB — Cross-Site Scripting (XSS) almacenado
- **Aplicación:** EduLab Meteorología
- **Puerto:** 9015
- **Técnicas:** análisis de API REST, persistencia de reseñas, Stored XSS, ejecución en sesión privilegiada y validación de evidencia de exfiltración
- **Estado:** Completado — bandera confirmada
- **Bandera:** `TH{stored_xss_c0ntexto_del_profesor}`
- **Objetivo del laboratorio:** `http://chals.tropicalhunters.com:9015`

## Objetivo

La aplicación EduLab permite a estudiantes publicar reseñas en el curso de Meteorología. El escenario indica que el profesor revisa las reseñas usando su propia sesión y que el contexto de revisión permite ejecutar JavaScript. El objetivo era demostrar que una reseña maliciosa almacenada podía ejecutarse cuando el profesor la consultara, capturar evidencia de su sesión mediante el endpoint de colección del laboratorio y recuperar la bandera.

## Análisis técnico

### 1. Identificación de la API de reseñas

Se inspeccionó el JavaScript de la aplicación Next.js y se identificó el endpoint:

- `GET /api/courses/meteorologia-101/comments`: consulta las reseñas.
- `POST /api/courses/meteorologia-101/comments`: publica una reseña con un objeto JSON que contiene el campo `body`.

La publicación respondió correctamente con `{"ok":true}`. Inicialmente, la reseña de prueba no se conservaba en las consultas posteriores porque las solicitudes no estaban manteniendo todas las cookies de sesión emitidas por el servidor. Al utilizar el mismo archivo cookie jar con las opciones de curl `-b` y `-c` en las solicitudes, la reseña de prueba apareció en el listado.

### 2. Confirmación de persistencia

Se publicó el marcador `TH010_SESSION_TEST`. La respuesta posterior de la API incluyó una entrada de autor `ana` con ese contenido, confirmando que el flujo de publicación y persistencia funcionaba.

### 3. Prueba de Stored XSS

Se publicó una reseña HTML con un manejador `onerror` que ejecutaba JavaScript al procesarse el contenido. El código realizaba una solicitud POST al endpoint `/api/collect`, enviando el valor de `document.cookie` como dato de prueba.

La API aceptó la reseña y la devolvió en el listado. Después de que el profesor revisara el contenido, el endpoint de colección registró un evento.

### 4. Verificación de ejecución y resultado

La respuesta de `GET /api/collect/list` dejó de estar vacía y mostró un registro con:

- Un evento de colección asociado al momento de revisión.
- Una cookie `edulab_token`.
- El JWT decodificado correspondía al usuario `profesor` y al nivel `profesor`.
- El payload del JWT contenía la bandera del reto.

La captura se verificó en el endpoint de colección del laboratorio. Por seguridad, este informe no reproduce el JWT ni el valor completo de la cookie capturada.

## Procedimiento reproducible

1. Acceder al laboratorio y autenticar la cuenta de estudiante proporcionada por el reto.
2. Mantener las cookies de sesión entre solicitudes HTTP usando un cookie jar.
3. Consultar `GET /api/courses/meteorologia-101/comments` para identificar el formato de las reseñas.
4. Publicar una reseña de prueba mediante `POST /api/courses/meteorologia-101/comments`, con `Content-Type: application/json` y el campo `body`.
5. Volver a consultar el listado y confirmar que la reseña quedó almacenada.
6. En el entorno autorizado del CTF, publicar una reseña HTML de prueba que ejecute JavaScript al renderizarse y envíe la evidencia al endpoint de colección del reto.
7. Esperar a que el profesor revise las reseñas.
8. Consultar `GET /api/collect/list` y comprobar que el evento contiene una cookie asociada al usuario profesor.
9. Decodificar localmente el payload JWT capturado, sin publicar el token completo, y verificar la bandera.

## Evidencia

La evidencia resumida y saneada se conserva en [evidencias/README.md](evidencias/README.md). No se incluyen cookies, JWT completos, contraseñas ni datos de sesión reutilizables.

## Resultado

Bandera confirmada:

```text
TH{stored_xss_c0ntexto_del_profesor}
```

La ejecución del JavaScript quedó demostrada por el registro no vacío del colector y por la identificación del token como perteneciente al usuario profesor.

## Impacto

Una vulnerabilidad de Stored XSS permite que contenido aportado por un usuario se ejecute en el navegador de otros usuarios que consultan ese contenido. Cuando la víctima es un usuario privilegiado, el impacto puede incluir exposición de información de sesión, acciones realizadas bajo su identidad y acceso no autorizado a funciones restringidas.

## Mitigaciones

- No insertar contenido de reseñas usando `dangerouslySetInnerHTML` sin una sanitización estricta.
- Tratar todo contenido aportado por usuarios como no confiable.
- Aplicar una biblioteca de sanitización HTML mantenida y una lista permitida mínima de etiquetas y atributos.
- Evitar manejadores de eventos HTML como `onerror`, `onclick` y equivalentes.
- Configurar una Content Security Policy (CSP) estricta, evitando JavaScript inline y habilitando nonces o hashes.
- Configurar cookies de sesión con `HttpOnly`, `Secure` y `SameSite` según el flujo de autenticación. `HttpOnly` impide que JavaScript lea la cookie, aunque no sustituye la prevención de XSS.
- Separar el contenido de usuario de las vistas administrativas y revisar las reseñas en un contexto aislado.
- Añadir pruebas automatizadas de XSS almacenado para todos los campos que se muestran a otros usuarios.
- Registrar y alertar sobre actividad anómala en los endpoints que reciben datos de colección.

## Habilidades practicadas

- Inspección de recursos JavaScript de una aplicación Next.js.
- Análisis de endpoints REST y persistencia de datos.
- Gestión de cookies HTTP en pruebas reproducibles.
- Identificación y validación de Stored XSS.
- Correlación de evidencia de ejecución y captura de sesión.
- Decodificación y análisis seguro de JWT.
- Documentación técnica, impacto y mitigaciones.

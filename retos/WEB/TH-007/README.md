# TH-007 — IDOR / BOLA: acceso a calificaciones de otro alumno

## Resumen

- **Plataforma:** Tropical Hunters CTF
- **Categoría:** WEB
- **Aplicación:** AeroCampus
- **Servicio:** http://chals.tropicalhunters.com:9015
- **Vulnerabilidad:** IDOR (Insecure Direct Object Reference) / BOLA (Broken Object Level Authorization)
- **Endpoint vulnerable:** GET /api/grades/{id}
- **Estado:** Completado
- **Bandera:** TH{idor_n0tas_privadas_de_manuel}

## Objetivo

Consultar la observación privada asociada al examen de Seguridad Operacional de otro estudiante, Manuel, desde una sesión autenticada como la estudiante Ana.

## Análisis

La aplicación permite consultar las calificaciones mediante un identificador numérico de alumno. El componente JavaScript del formulario construye la solicitud con el identificador introducido:

    fetch(`/api/grades/${encodeURIComponent(e)}`)

La API devuelve el perfil y las calificaciones del identificador solicitado. El servidor no aplica una comprobación de autorización que limite la consulta al alumno autenticado.

## Procedimiento reproducible

1. Iniciar sesión en el laboratorio con la cuenta de estudiante asignada por el reto.
2. Inspeccionar el código cliente de la página /grades e identificar la ruta /api/grades/{id}.
3. Consultar el identificador propio para observar la estructura de la respuesta:

    curl -sS -b cookies.txt 'http://chals.tropicalhunters.com:9015/api/grades/1001'

4. En el laboratorio, consultar el identificador de Manuel:

    curl -sS -b cookies.txt 'http://chals.tropicalhunters.com:9015/api/grades/1002'

5. Verificar que la respuesta identifica al estudiante como Manuel y contiene una calificación de Seguridad Operacional con una observación privada.

> Las credenciales, cookies y tokens de sesión se omiten deliberadamente de este expediente.

## Evidencia y resultado

La consulta del identificador propio devolvió el registro de Ana (1001). Al solicitar el identificador 1002, la API devolvió:

- **Estudiante:** Manuel
- **Curso:** Seguridad Operacional
- **Nota:** 10
- **Observación:** contenía la bandera del reto.

Bandera confirmada:

    TH{idor_n0tas_privadas_de_manuel}

## Causa raíz

El backend confía en el identificador de objeto proporcionado por el cliente y no verifica que el usuario autenticado tenga permiso para consultar las calificaciones del alumno solicitado. La autenticación es válida, pero falta autorización a nivel de objeto.

## Impacto

Un estudiante autenticado puede acceder a información académica de otros alumnos, incluidas notas y observaciones que deberían ser privadas.

## Mitigaciones

- Obtener la identidad del alumno desde la sesión autenticada, no desde un identificador arbitrario enviado por el cliente.
- Comprobar autorización a nivel de objeto en cada solicitud.
- Aplicar consultas limitadas al propietario del recurso y al rol autorizado.
- Denegar por defecto el acceso a registros de otros usuarios.
- Añadir pruebas automatizadas que verifiquen que un alumno no puede consultar registros ajenos.
- Registrar y monitorizar intentos de acceso cruzado entre cuentas.

## Habilidades practicadas

- Inspección de JavaScript de aplicaciones Next.js.
- Análisis de solicitudes HTTP y APIs REST.
- Manejo de cookies de sesión con cURL.
- Identificación y validación de IDOR/BOLA.
- Evaluación de controles de autorización a nivel de objeto.

# TH-009 — EduLab: bypass de autenticación JWT y escalada de privilegios

## Resumen

- **Plataforma:** Tropical Hunters CTF
- **Categoría:** WEB — autenticación y autorización
- **Dificultad:** Fácil
- **Puntuación:** 100 puntos
- **Técnicas:** análisis de JWT, manipulación de claims, validación de algoritmos y pruebas de firma HS256
- **Estado:** Completado
- **Bandera:** `TH{jwt_s1n_f1rma_alumno_es_admin}`
- **Objetivo:** `http://chals.tropicalhunters.com:9015`

## Objetivo

En EduLab, la sesión del estudiante `ana` se almacena en una cookie llamada `edulab_token`, con formato JSON Web Token (JWT). El panel `/admin` debe estar restringido a usuarios administradores.

El objetivo consiste en analizar cómo el servidor valida el JWT y comprobar si es posible modificar el nivel del usuario para acceder al panel administrativo.

## Análisis de la evidencia

### 1. Inicio de sesión y estructura del token

Se inició sesión con la cuenta de estudiante proporcionada por el reto y se obtuvo la cookie `edulab_token`.

El JWT tenía tres segmentos separados por puntos:

- **Header:** declaraba el algoritmo `HS256`.
- **Payload:** contenía el identificador y nombre de usuario, además del claim `user_level`.
- **Signature:** firma asociada al token.

El payload decodificado mostraba:

```json
{
  "sub": "1001",
  "username": "ana",
  "user_level": "estudiante"
}
```

La autorización dependía del valor de `user_level`, por lo que se investigó la validación de la firma y del algoritmo declarado en el encabezado.

### 2. Prueba de validación del algoritmo

Se construyeron variantes controladas del JWT cambiando el claim `user_level` a `administrador` y probando el encabezado con algoritmo `none`.

La respuesta del panel dejó de mostrar el mensaje de acceso restringido para la variante probada. Esto indicó que la validación del token podía aceptar una configuración sin firma.

### 3. Prueba de firma HS256

También se probó una firma HS256 con el secreto candidato débil `secret` y el claim administrativo. La respuesta permitió recuperar el HTML del panel con la lista de usuarios y sus niveles.

La comprobación final del panel confirmó el acceso administrativo y permitió recuperar la bandera.

> No se incluyen cookies, JWT completos ni credenciales de acceso en este expediente.

## Procedimiento reproducible

1. Iniciar sesión en EduLab con la cuenta de estudiante indicada por el reto.
2. Obtener la cookie `edulab_token` y separar los tres segmentos del JWT.
3. Decodificar el header y el payload para identificar el algoritmo y los claims.
4. Comprobar qué claim utiliza el reto para representar el nivel del usuario: `user_level`.
5. En el entorno autorizado del CTF, probar la aceptación de un token con `user_level=administrador` y el algoritmo `none`.
6. Verificar la respuesta de `/admin`: no basta con recibir HTTP 200; hay que comprobar que desaparezca el mensaje 403 y que se renderice el panel.
7. Confirmar el resultado buscando la bandera en el HTML devuelto.

## Resultado

El panel administrativo mostró el contenido de gestión de usuarios y el nivel de cada cuenta. La bandera recuperada fue:

```text
TH{jwt_s1n_f1rma_alumno_es_admin}
```

## Impacto

Una validación incorrecta del JWT puede permitir que un usuario autenticado como estudiante altere sus claims y obtenga privilegios administrativos. Esto compromete la separación de roles y la confidencialidad e integridad de las funciones de administración.

## Mitigaciones

- Rechazar explícitamente JWT con algoritmo `none`.
- Fijar en el servidor una lista permitida de algoritmos; no confiar en el algoritmo indicado por el token.
- Utilizar secretos criptográficamente aleatorios, robustos y almacenados fuera del código fuente.
- Verificar siempre la firma antes de confiar en cualquier claim.
- Validar issuer, audience, expiración y demás claims requeridos.
- Aplicar autorización del lado del servidor en cada ruta protegida.
- Mantener separadas la autenticación (identidad) y la autorización (permisos).
- Añadir pruebas automatizadas para tokens manipulados, firmas inválidas y cambios de rol.

## Habilidades practicadas

- Inspección y decodificación de JSON Web Tokens.
- Análisis de claims y control de acceso basado en roles.
- Evaluación de validación de algoritmos y firmas JWT.
- Pruebas de autenticación y autorización en aplicaciones web.
- Verificación de respuestas HTTP y contenido renderizado.
- Documentación de evidencia y mitigaciones de seguridad.

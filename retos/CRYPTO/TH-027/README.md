# TH-027 — RSA Guest Card

**Categoría:** CRYPTO / autenticación basada en JWT  
**Servicio:** `http://chals.tropicalhunters.com:9013`  
**Estado:** investigación en curso  
**Última actualización:** 2026-12-03

## Objetivo

Analizar el sistema de carnés del club y sus controles criptográficos para determinar si es posible obtener un carné con los privilegios de la propietaria. Durante la temporada activa no se publican flags ni procedimientos de explotación.

## Superficie observada

- Inicio de sesión de invitado: `POST /api/ingresar-invitado`.
- Inicio de sesión convencional: `POST /api/ingresar`.
- Consulta del perfil: `GET /api/perfil`.
- Cierre de sesión: `POST /api/salir`.
- Configuración OIDC: `/.well-known/openid-configuration`.
- Claves públicas: `/oauth/jwks`.

## Evidencia técnica recopilada

### Firma y publicación de clave

- Los carnés observados usan JWT con encabezado `alg=RS256`.
- El JWKS publica una única clave RSA de 2048 bits, con exponente 65537.
- El `kid` observado coincide con el thumbprint RFC 7638 de la clave pública publicada.
- La firma de un token de invitado fue verificada localmente con la clave pública obtenida del JWKS.
- Las pruebas realizadas no encontraron factores pequeños ni factores RSA cercanos dentro del alcance limitado de las comprobaciones ejecutadas. Esto no constituye una demostración general de seguridad de la clave.

### Validación y transporte del token

- `/api/perfil` devuelve un perfil de invitado ante un token válido.
- La petición sin credencial y la petición con firma alterada son rechazadas con HTTP 401.
- Se observó soporte de autenticación mediante cookie `soda_carne` y encabezado Bearer.
- Cuando ambos mecanismos están presentes, el Bearer tiene prioridad; un Bearer inválido provoca rechazo aunque exista una cookie válida.
- En cookies duplicadas se observó que prevalece la última ocurrencia.
- El cierre de sesión elimina la cookie del cliente, pero el JWT original continúa siendo aceptado cuando se presenta directamente como Bearer. No se observó revocación del token en el servidor.

### Pruebas negativas realizadas

- Variantes de JWT con `alg=none` y HS256.
- Variaciones de `kid` y material de clave pública local.
- Inclusión de un JWK controlado en el encabezado.
- Alteraciones de firma y claims.
- Intentos de modificar los datos enviados al endpoint de invitado mediante JSON, formulario, query string y objeto anidado.
- Revisión del JavaScript y HTML públicos para identificar rutas, campos ocultos o lógica adicional de autenticación.

Las pruebas de falsificación realizadas fueron rechazadas. Los datos suministrados al endpoint de invitado no alteraron los claims emitidos: el servicio continuó generando un carné de invitado.

## Conclusión provisional

La evidencia confirma validación de firma en el endpoint de perfil y una clave pública RSA coherente con los tokens emitidos. Las pruebas efectuadas hasta ahora no han demostrado una falsificación de firma ni una escalada de privilegios. El comportamiento de precedencia entre Bearer y cookie y la ausencia de revocación al cerrar sesión quedan documentados como observaciones, no como solución del reto.

## Pendiente

- Continuar el análisis del flujo de autenticación y autorización dentro del alcance del reto.
- Confirmar cualquier hipótesis adicional con una prueba reproducible antes de modificar el estado.
- No marcar el reto como completado hasta contar con confirmación verificable del resultado.

## Higiene de publicación

No se incluyen flags, contraseñas, cookies, tokens de sesión, claves privadas ni payloads de explotación. El expediente registra únicamente el progreso técnico y las observaciones verificadas.

# TH-010 — Registro de evidencias saneadas

Este expediente conserva los resultados verificables sin almacenar secretos reutilizables.

| Prueba | Resultado observado | Conclusión |
|---|---|---|
| Consulta de reseñas | HTTP 200; listado JSON del curso | Endpoint GET identificado |
| Publicación de reseña | Respuesta `{"ok":true}` | Endpoint POST acepta el contenido |
| Persistencia | El marcador `TH010_SESSION_TEST` apareció en el GET posterior con autor `ana` | Sesión y persistencia confirmadas |
| Publicación de HTML de prueba | Respuesta `{"ok":true}` | Reseña de prueba almacenada |
| Revisión por el profesor | El colector registró un evento | JavaScript ejecutado en el contexto del profesor |
| Identidad del token capturado | JWT identificado como usuario `profesor`, nivel `profesor` | Contexto privilegiado confirmado |
| Bandera | `TH{stored_xss_c0ntexto_del_profesor}` | Reto resuelto |

## Evidencia de colección

Respuesta saneada del endpoint `GET /api/collect/list`:

```json
{
  "collected": [
    {
      "at": 1796217585086,
      "data": "[REDACTED: edulab_token del profesor]"
    }
  ]
}
```

El valor completo del JWT fue omitido deliberadamente. La inspección local del payload confirmó que el token pertenecía al usuario profesor y contenía la bandera del reto.

## Artefactos y datos que no se publican

- Contraseña de la cuenta estudiante.
- Cookie de sesión del estudiante.
- Cookie `edulab_token` capturada del profesor.
- JWT completo, firma y cualquier token reutilizable.
- Archivos cookie jar o registros HTTP que contengan cabeceras `Cookie` / `Set-Cookie`.

## Criterio de confirmación

El reto se considera resuelto porque el colector registró un evento, el token capturado se identificó como perteneciente al profesor y el payload permitió recuperar la bandera exacta.

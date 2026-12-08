# Tropical Hunters CTF — Registro de las 24 piezas

Este documento centraliza los fragmentos del rompecabezas de 24 piezas encontrados durante los retos de Tropical Hunters CTF.

**Regla de registro:** una pieza solo se marca como confirmada cuando aparece explícitamente en evidencia de un reto. Los espacios sin evidencia permanecen como pendientes; no se completan por deducción.

## Estado general

- **Piezas confirmadas:** 8 de 24
- **Piezas pendientes:** 16 de 24
- **Firma identificada en las evidencias:** Los Traviesos

## Registro

| N.º | Pieza / fragmento | Reto de origen | Estado | Evidencia |
|---:|---|---|---|---|
| 01/24 | **Santa** | [TH-008](../WEB/TH-008/README.md) | Confirmada | Cadena de redirecciones y parámetro ref decodificado. |
| 02/24 | **regresó** | [TH-011](../FORENSICS/TH-011/README.md) | Confirmada | Comentario HTML oculto en el adjunto del correo. |
| 03/24 | **a** | [TH-024](../WEB/TH-024/README.md) | Confirmada | Campo pieza recuperado del segundo POST en la captura HAR. |
| 04/24 | **CASA** | [TH-028](../TH-28/README.md) | Confirmada | Texto explícito «Pieza 04/24: siui» descifrado con el cifrado afín. |
| 05/24 | **los** | [arbol.gif](../th2/arbol.gif) | Confirmada | 64 fotogramas decodificados como 8 bits por fotograma; el mensaje reconstruido identifica explícitamente «Pieza 05/24: los». |
| 06/24 | **regalos** | Reto de eventos Windows | Confirmada | Comentario explícito del script PowerShell: «Pieza 06/24: regalos»; firma «Los Traviesos ^^». |
| 07/24 | **llegaron** | [USB Establo](../FORENSICS/DIA-07-USB-ESTABLO/README.md) | Confirmada | Fragmento explícito recuperado del análisis forense del reto USB Establo. |
| 08/24 | **a** | Caja sospechosa — archivo ZIP anidado | Confirmada | premio.txt extraído tras abrir las capas comprimidas y descifrar la última caja con Cometa2412; declara «Pieza 08/24: a». |
| 09/24 | — | — | Pendiente | Sin evidencia confirmada. |
| 10/24 | — | — | Pendiente | Sin evidencia confirmada. |
| 11/24 | — | — | Pendiente | Sin evidencia confirmada. |
| 12/24 | — | — | Pendiente | Sin evidencia confirmada. |
| 13/24 | — | — | Pendiente | Sin evidencia confirmada. |
| 14/24 | — | — | Pendiente | Sin evidencia confirmada. |
| 15/24 | — | — | Pendiente | Sin evidencia confirmada. |
| 16/24 | — | — | Pendiente | Sin evidencia confirmada. |
| 17/24 | — | — | Pendiente | Sin evidencia confirmada. |
| 18/24 | — | — | Pendiente | Sin evidencia confirmada. |
| 19/24 | — | — | Pendiente | Sin evidencia confirmada. |
| 20/24 | — | — | Pendiente | Sin evidencia confirmada. |
| 21/24 | — | — | Pendiente | Sin evidencia confirmada. |
| 22/24 | — | — | Pendiente | Sin evidencia confirmada. |
| 23/24 | — | — | Pendiente | Sin evidencia confirmada. |
| 24/24 | — | — | Pendiente | Sin evidencia confirmada. |

## Notas de seguimiento

- **Pieza 01/24 — Santa:** recuperada en TH-008. La evidencia también contiene la firma Los Traviesos.
- **Pieza 02/24 — regresó:** recuperada en TH-011. La evidencia contiene la firma Los Traviesos ^^.
- **Pieza 03/24 — a:** recuperada en TH-024; el valor aparece explícitamente en el objeto reconstruido a partir del segundo POST de la captura HAR.
- **Pieza 04/24 — CASA:** recuperada en TH-028 mediante descifrado afín. Se conserva el texto original cifrado como evidencia.
- **Pieza 05/24 — los:** recuperada del GIF retos/th2/arbol.gif. El análisis compuso los 64 fotogramas y leyó ocho indicadores luminosos por fotograma como un byte; el mensaje resultante contiene la declaración explícita de la pieza. SHA-1 del artefacto: d08fb1db5268508887ea89cdcf9813adde046c31.
- **Pieza 06/24 — regalos:** recuperada del comentario del script PowerShell codificado identificado en los eventos de seguridad de Windows. La secuencia de eventos vincula la actividad con elfo.temporal, el acceso RDP desde TALLER-TEMP-01 y la eliminación de los archivos de la Lista.
- **Pieza 07/24 — llegaron:** recuperada del reto forense USB Establo. Se conserva como fragmento confirmado.
- **Pieza 08/24 — a:** recuperada del archivo premio.txt dentro de caja_sospechosa.zip. La evidencia técnica registra las capas anidadas, la lista de renos y la contraseña Cometa2412 que abrió la caja final. Bandera del reto: TH{los_renos_abren_todas_las_cajas_93}. La pieza se conserva exactamente como aparece en el documento: a.
- No se debe asumir que las piezas forman una oración hasta recuperar y validar la secuencia completa.
- Al resolver un nuevo reto, actualizar aquí el número correspondiente, enlazar su expediente y ajustar el conteo general.

## Expedientes relacionados

- [TH-008 — Smishing, acortadores y dominio lookalike](../WEB/TH-008/README.md)
- [TH-011 — Correo de Santa](../FORENSICS/TH-011/README.md)
- [TH-024 — Tienda falsa](../WEB/TH-024/README.md)
- [TH-028 — La receta de Mamá Claus](../TH-28/README.md)
- [Artefacto GIF — arbol.gif](../th2/arbol.gif)
- [USB Establo — evidencia forense](../FORENSICS/DIA-07-USB-ESTABLO/README.md)

## Política de publicación

El registro conserva los fragmentos confirmados y la evidencia técnica necesaria. No se publica la bandera completa ni una solución que la revele mientras la temporada esté activa.

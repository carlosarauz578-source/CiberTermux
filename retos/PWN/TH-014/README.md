# TH-014 — Cadenas: análisis estático de binario

## Resumen

Se investigó un ejecutable Linux llamado `cadenas`, encontrado en un servidor de una distribuidora de Heredia. El programa solicita una clave, pero una inspección convencional con `strings` no muestra la cadena buscada porque está almacenada en una representación de texto distinta de ASCII.

La bandera se recuperó mediante inspección estática de cadenas anchas codificadas como UTF-16LE. El binario no fue ejecutado.

## Datos del reto

- **ID:** TH-014
- **Categoría:** PWN / análisis estático y reversing
- **Artefacto:** [`cadenas`](../../TH-014/cadenas)
- **Formato:** ELF de 64 bits para Linux
- **Técnica:** extracción de cadenas UTF-16LE (wide strings)
- **Estado:** resuelto; bandera confirmada en el contenido del binario

## Descripción del reto

Durante una respuesta a incidentes en una distribuidora de Heredia, el equipo encontró un programa llamado `cadenas` en un servidor Linux. El administrador afirmó que era una herramienta interna de inventario, pero nadie recordaba haberla instalado.

Un analista junior examinó el binario con `strings` y solo encontró mensajes de relleno y una bandera falsa. La analista senior sospechó que la clave solicitada por el programa estaba guardada dentro del archivo, aunque no necesariamente como texto ASCII convencional.

**Misión:** encontrar la clave escondida dentro de las cadenas del binario. No es necesario ejecutar el programa; basta con inspeccionar su contenido y considerar que el texto puede estar almacenado en otra codificación.

## Análisis técnico

1. Se identificó el archivo como un ejecutable ELF de 64 bits para Linux.
2. La búsqueda de cadenas ASCII reveló mensajes como `Uso: %s <clave>`, `Correcto! Esa es la clave.` y señuelos explícitos:
   - `clave_admin=hunter2 (mentira)`
   - `FLAG{esto_no_es_lo_que_buscas}`
3. La inspección de cadenas anchas permitió detectar texto codificado en UTF-16LE.
4. Entre esas cadenas apareció la bandera auténtica: `TH{las_cadenas_anchas_se_esconden_16}`.

## Procedimiento reproducible

Para inspeccionar cadenas ASCII:

```bash
strings cadenas
```

Para buscar cadenas anchas UTF-16 little-endian:

```bash
strings -el cadenas
```

La opción `-e l` indica codificación de caracteres de 16 bits en little-endian. El análisis puede realizarse sin ejecutar el archivo.

## Resultado

**Bandera:**

```text
TH{las_cadenas_anchas_se_esconden_16}
```

La bandera fue confirmada directamente en una cadena UTF-16LE del binario.

## Impacto y recomendaciones

- No confiar exclusivamente en `strings` con su configuración predeterminada: puede omitir cadenas UTF-16 y otras representaciones.
- Analizar ejecutables desconocidos en un entorno aislado y priorizar la inspección estática antes de cualquier ejecución.
- Investigar el origen, la integridad y la autorización de instalación de binarios no reconocidos.
- No considerar una cadena encontrada como contraseña válida sin verificar su contexto; el binario contenía señuelos deliberados.

## Evidencia

Consulta [el registro de evidencias](evidencias/README.md) y el [binario original](../../TH-014/cadenas).

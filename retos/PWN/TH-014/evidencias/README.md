# TH-014 — Evidencias

## Artefacto analizado

- Archivo original: [`cadenas`](../../../TH-014/cadenas)
- Tipo: ELF de 64 bits para Linux.
- Análisis: estático; el ejecutable no fue lanzado.

## Hallazgos observados

### Cadenas ASCII

La extracción ASCII mostró mensajes de uso y señuelos:

```text
Uso: %s <clave>
Correcto! Esa es la clave.
clave_admin=hunter2 (mentira)
FLAG{esto_no_es_lo_que_buscas}
```

### Cadena UTF-16LE

La inspección de cadenas anchas identificó la bandera auténtica:

```text
TH{las_cadenas_anchas_se_esconden_16}
```

Comando reproducible:

```bash
strings -el cadenas
```

## Conclusión

La evidencia confirma que la bandera estaba almacenada como una cadena UTF-16LE y no aparecía en una búsqueda ASCII convencional. Los valores ASCII señalados arriba eran señuelos. No se ejecutó el binario.

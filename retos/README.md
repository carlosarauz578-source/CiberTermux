# Registro de retos CTF

Este directorio contiene los expedientes individuales de los retos de Tropical Hunters CTF. Cada reto completado dispone de su propia carpeta, binario original y documentación técnica.

## Retos completados

| Identificador | Reto / técnica | Puerto | Estado | Expediente |
|---|---|---:|---|---|
| TH-001 | Stack-based Buffer Overflow — Technique 1 | 9002 | Completado | [TH-001](TH-001/README.md) |
| TH-002 | Format String Read — Technique 3 | 9004 | Completado | [TH-002](TH-002/README.md) |
| TH-003 | Integer Overflow — Technique 6 | 9007 | Completado | [TH-003](TH-003/README.md) |
| TH-004 | Out-of-Bounds Write — Technique 4 | 9005 | Completado | [TH-004](TH-004/README.md) |
| TH-005 | Preopened File Descriptor — Technique 10 | 9011 | Completado | [TH-005](TH-005/README.md) |
| TH-006 | Shellcode Execution — Technique 7 | 9008 | Completado | [TH-006](TH-006/README.md) |

## Estructura de cada expediente

Cada carpeta individual contiene:
- El binario original utilizado en el reto.
- `README.md`: objetivo, análisis, procedimiento, evidencia, resultado y mitigación.

## Convención de organización

- Un directorio independiente por reto.
- Identificadores únicos y consecutivos: TH-001, TH-002, TH-003, TH-004, TH-005, TH-006, etc.
- Conservar el binario original correspondiente a cada reto; nunca reutilizar el de otro.
- Registrar un reto como completado únicamente después de confirmar su resultado.
- Añadir el siguiente reto al índice solo cuando exista evidencia verificable.

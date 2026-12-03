# PWN — Tropical Hunters CTF

Retos de explotación y análisis de binarios, corrupción de memoria, condiciones de carrera, control de ejecución y reversing.

## Retos completados

| ID | Técnica | Puerto | Expediente |
|---|---|---:|---|
| TH-001 | Stack-based Buffer Overflow — Technique 1 | 9002 | [TH-001](TH-001/README.md) |
| TH-002 | Format String Read — Technique 3 | 9004 | [TH-002](TH-002/README.md) |
| TH-003 | Integer Overflow — Technique 6 | 9007 | [TH-003](TH-003/README.md) |
| TH-004 | Out-of-Bounds Write — Technique 4 | 9005 | [TH-004](TH-004/README.md) |
| TH-005 | Preopened File Descriptor — Technique 10 | 9011 | [TH-005](TH-005/README.md) |
| TH-006 | Shellcode Execution — Technique 7 | 9008 | [TH-006](TH-006/README.md) |
| TH-014 | Análisis estático — extracción de cadenas UTF-16LE | — | [TH-014](TH-014/README.md) |
| TH-015 | TOCTOU — sustitución concurrente de archivo | 9010 | [TH-015](TH-015/README.md) |
| TH-016 | Reversing dinámico — análisis del flujo con GDB | — | [TH-016](TH-016/README.md) |
| TH-017 | Reversing de ELF64 y análisis de código dinámico | — | Verificado localmente |
| TH-018 | Reversing estático — depuración de subrutinas y registros | — | Verificado localmente |
| TH-021 | Ingeniería inversa — restricciones aritméticas, diferencias y XOR mediante SMT/Z3 | — | Verificado localmente |
| TH-022 | Reversing estático — decodificación de diez salas y reconstrucción de datos | — | Reconstrucción local; validación final pendiente |
| TH-025 | Use After Free — reutilización de bloque y sobrescritura de puntero a función | 9003 | Validado remotamente; expediente técnico pendiente |
| TH-026 | Double Free — doble liberación y aliasing de ranuras compartidas | 9009 | Validado remotamente; expediente técnico pendiente |

## Retos disponibles — pendientes de resolución

| ID | Enfoque | Artefacto original |
|---|---|---|
| TH-023 | Reversing y reconstrucción de fragmentos XOR | [robot](../TH-023/robot) |

Los binarios originales se conservan en sus rutas de origen. Durante la temporada activa, este índice registra únicamente el estado y el enfoque general: no incluye flags ni writeups.

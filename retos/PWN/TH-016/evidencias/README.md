# TH-016 — Evidencias

## Evidencia del binario

- Ruta del artefacto original: `retos/TH-016/keyforge`.
- Formato: ELF 64-bit LSB PIE, x86-64, dinámicamente enlazado y no stripped.
- Build ID observado: `bb3887e2667db53f0140ce3f406ddadb2ed97126`.
- Símbolos observados: `main` en `0x1607` y `decrypt` en `0x12af`.

## Evidencia del flujo

Desensamblado de `main`:

```asm
165c: mov edi,0x93a80
1661: call sleep@plt
1666: lea rax,[rbp-0x20]
...
167c: call 12af <decrypt>
```

`0x93a80` en decimal es 604800, equivalente a siete días.

## Evidencia de depuración

- QEMU x86-64 arrancó el binario con `-L /usr` y el servidor GDB en el puerto local 1236.
- GDB estableció el breakpoint `*(main+0x55)`, resuelto en tiempo de ejecución en la instrucción previa a `sleep`.
- Se cambió `$pc` a `main+0x5f`, que corresponde a la continuación en `0x1666`, después de la llamada a `sleep`.
- GDB informó: `[Inferior 1 (process 1995) exited normally]`.

## Resultado observado

La salida de QEMU contenía:

```text
Llave forjada: TH{s4lt4nd0_3l_r3l0j}
```

La misma cadena fue localizada por la comprobación de bandera en `/tmp/th016_output.log`. Se considera confirmada.

No se incluyen archivos de registro con información del entorno local ni datos personales.

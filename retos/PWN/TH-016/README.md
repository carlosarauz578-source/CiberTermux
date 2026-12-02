# TH-016 — Keyforge

**Categoría:** PWN / reversing  
**Estado:** Resuelto  
**Bandera:** `TH{s4lt4nd0_3l_r3l0j}`

## Objetivo

Analizar el ejecutable `keyforge`, que genera una llave y descifra una bandera, pero introduce una espera de siete días antes de realizar el descifrado. El objetivo es alcanzar la rutina de descifrado sin esperar ese intervalo.

## Análisis

El artefacto original se conserva en [retos/TH-016/keyforge](../../TH-016/keyforge).

El binario es un ELF de 64 bits para x86-64, PIE y dinámicamente enlazado. El entorno de prueba del dispositivo Android era ARM64, por lo que se utilizó Ubuntu 24.04 bajo `proot-distro`, QEMU user-mode x86-64 y GDB multiarch.

Símbolos y direcciones observados en el desensamblado:

| Elemento | Dirección / valor |
|---|---:|
| `main` | `0x1607` |
| `decrypt` | `0x12af` |
| Instrucción que prepara la espera | `0x165c` |
| Llamada a `sleep@plt` | `0x1661` |
| Continuación después de la llamada | `0x1666` |
| Duración pasada a `sleep` | `0x93a80` = 604800 segundos |

604800 segundos equivalen a siete días. El flujo de `main` llama a `sleep@plt` en `0x1661` y después prepara los argumentos y llama a `decrypt` en `0x167c`.

## Procedimiento reproducible

1. Obtener el binario original desde el repositorio y comprobar su arquitectura con `file`.
2. En un entorno ARM64, preparar QEMU x86-64, GDB multiarch y las bibliotecas dinámicas AMD64. En Ubuntu 24.04 ARM64 fue necesario habilitar la arquitectura `amd64` y configurar repositorios AMD64 separados de los repositorios ARM64.
3. Iniciar el programa bajo el servidor de depuración de QEMU, usando el prefijo de bibliotecas del sistema:

   ```bash
   qemu-x86_64 -L /usr -g 1236 /tmp/keyforge
   ```

4. Conectar GDB y detenerse antes de la llamada a `sleep`. El desplazamiento relativo al símbolo `main` evita depender de la dirección de carga aleatoria del ejecutable PIE:

   ```gdb
   set architecture i386:x86-64
   file /tmp/keyforge
   target remote :1236
   break *(main+0x55)
   continue
   ```

5. En el punto de interrupción, cambiar el contador de programa para continuar en la instrucción posterior a la llamada a `sleep`:

   ```gdb
   set $pc = main+0x5f
   continue
   ```

6. El programa continúa por el flujo original, ejecuta `decrypt` y termina normalmente mostrando la llave descifrada.

## Resultado

Bandera confirmada por la salida del programa depurado:

```text
TH{s4lt4nd0_3l_r3l0j}
```

GDB informó que el proceso inferior terminó normalmente. La bandera también fue encontrada en el registro de salida de QEMU.

## Conceptos aprendidos

- **Depuración dinámica:** observar y controlar la ejecución real de un programa.
- **RIP / contador de programa:** registro que indica la siguiente instrucción que ejecutará la CPU x86-64.
- **Breakpoint:** punto de interrupción que detiene temporalmente el proceso en una dirección o símbolo.
- **PIE:** ejecutable cuya dirección base puede variar por ASLR; los offsets relativos a símbolos permiten ubicar instrucciones.
- **QEMU user-mode:** ejecutar binarios de otra arquitectura mediante emulación de instrucciones y llamadas al sistema.

## Mitigación / diseño seguro

Las esperas usadas como control de acceso o protección de secretos no deben depender únicamente de una condición local modificable por quien ejecuta el binario. Los secretos no deben almacenarse de forma recuperable dentro del ejecutable ni protegerse con una barrera temporal que pueda omitirse manipulando el flujo de ejecución.

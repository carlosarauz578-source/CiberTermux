# TH-005 — Preopened File Descriptor

## Resumen

- **Plataforma:** Tropical Hunters CTF
- **Técnica:** Technique 10 — Preopened Descriptor
- **Servicio:** `chals.tropicalhunters.com:9011`
- **Binario original:** `preopened-descriptor`
- **Descriptor válido:** `7`
- **Estado:** Completado

## Objetivo

Leer el documento secreto utilizando un descriptor de archivo que el proceso ya abrió antes de solicitar la entrada. El reto prohíbe abrir archivos nuevos; la solución consiste en identificar el descriptor preabierto correcto.

## Análisis

El servicio solicita un número de descriptor y comprueba si este corresponde al documento. La enumeración de descriptores del 3 al 20 mostró que el descriptor **7** permite leer el contenido, mientras que los descriptores probados que no apuntaban al documento devolvían:

`That descriptor does not contain the document.`

Esto demuestra que el recurso ya estaba disponible en la tabla de descriptores del proceso. No fue necesario crear ni abrir otro archivo.

## Explotación

Comando reproducible desde Termux:

```bash
printf '7\n' | nc -w 2 chals.tropicalhunters.com 9011
```

También puede conectarse de forma interactiva:

```bash
nc chals.tropicalhunters.com 9011
```

Cuando solicite el descriptor, introducir:

```text
7
```

## Evidencia y resultado

La salida del servicio confirmó la lectura del documento mediante el descriptor 7 y devolvió la bandera:

```text
TH{5KZMjn51mOCC2bjnTxCVJpfq}
```

La enumeración fue realizada por el participante con conexiones independientes al servicio. El binario original se conserva en esta carpeta sin modificaciones.

## Causa raíz y aprendizaje

Los procesos mantienen una tabla de descriptores de archivo. Un descriptor heredado o abierto previamente puede dar acceso a un recurso aunque la aplicación no permita abrir archivos nuevos durante esa etapa. La validación de la entrada debe limitarse a los recursos autorizados, no asumir que un número de descriptor proporcionado por el usuario es seguro.

## Mitigaciones

- No aceptar números de descriptor arbitrarios desde entradas no confiables.
- Mantener abiertos únicamente los descriptores estrictamente necesarios.
- Cerrar descriptores sensibles antes de procesar entradas del usuario.
- Configurar correctamente la herencia de descriptores y el cierre en ejecución de procesos.
- Aplicar controles de acceso explícitos al recurso leído.

## Habilidades practicadas

- Enumeración de descriptores de archivo.
- Comprensión de la tabla de descriptores en procesos Linux.
- Interacción con servicios TCP mediante Netcat.
- Análisis de binarios y validación de entradas.

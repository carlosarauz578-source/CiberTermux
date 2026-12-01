# Tropical Hunters CTF — Technique 3: Format String Read

> **Estado:** COMPLETADO  
> **Categoría:** Binary Exploitation  
> **Servicio:** `chals.tropicalhunters.com:9004`  
> **Repositorio:** `CiberTermux`

## 1. Objetivo

Aprovechar una vulnerabilidad de format string para revelar dos claves hexadecimales que el proceso mantiene en memoria y enviarlas al servicio para obtener la bandera.

## 2. Análisis

El programa procesa un mensaje controlado por el usuario mediante una llamada vulnerable a `printf()`. Al introducir especificadores de formato como `%p`, el programa muestra valores de memoria en formato de puntero.

Payload utilizado:

```text
%p %p %p %p %p %p %p %p
```

En la salida, los dos primeros valores hexadecimales correspondieron a las claves solicitadas por el reto. Las claves son específicas de cada ejecución; por ello, no deben reutilizarse en una conexión posterior.

## 3. Procedimiento de explotación

1. Abrir una única conexión TCP al puerto 9004.
2. Enviar el payload de format string.
3. Recibir la salida y extraer las dos primeras cadenas hexadecimales con Python.
4. Enviar ambas claves, separadas por un espacio, dentro de **la misma conexión**.
5. Leer la respuesta del servidor y comprobar la presencia de la bandera.

La automatización se realizó con Python mediante:
- `socket` para mantener la conexión TCP.
- `select` para leer los datos disponibles sin cerrar la sesión.
- `re` para identificar los valores hexadecimales.
- `sendall()` para enviar las claves recuperadas.

## 4. Evidencia de ejecución

Valores observados en la ejecución que obtuvo la bandera:

```text
Clave 1: 13579a86
Clave 2: 373f3666
```

Respuesta recibida:

```text
TH{VlLhSX4IY89DXTZoBZAk3gml}
```

> Los valores de las claves son una evidencia de esa sesión concreta, no valores fijos del reto.

## 5. Resultado

**Reto completado.** Se confirmó la divulgación de información mediante format string y se automatizó la extracción y el envío de las claves en una sola sesión TCP.

## 6. Aprendizajes

- Identificar el uso inseguro de cadenas controladas por el usuario en `printf()`.
- Utilizar `%p` para observar valores expuestos en la pila.
- Automatizar interacciones de red con sockets de Python.
- Mantener el estado de una sesión TCP durante una explotación de varias etapas.

## 7. Mitigación

No utilizar entrada del usuario como cadena de formato.

**Vulnerable:**
```c
printf(user_input);
```

**Forma segura:**
```c
printf("%s", user_input);
```

También se recomienda compilar con advertencias estrictas y habilitar las protecciones disponibles del compilador.

## 8. Clasificación

- Técnica: Format String
- Impacto demostrado: Information Disclosure
- Resultado final: Lectura de claves y validación exitosa
- Entorno: Servicio CTF autorizado de Tropical Hunters

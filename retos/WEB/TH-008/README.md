# TH-008 — Smishing, acortadores y dominio lookalike

## Resumen

- **Plataforma:** Tropical Hunters CTF
- **Categoría:** WEB / OSINT — análisis de phishing
- **Técnicas:** smishing, análisis de registros CSV, reconstrucción de redirecciones, URL decoding y detección de typosquatting
- **Estado:** Completado
- **Bandera:** `TH{los_enlaces_cortos_tambien_mienten_30}`
- **Artefactos:** [sms_elfos.txt](sms_elfos.txt) · [chlat_export.csv](chlat_export.csv)

## Objetivo

Investigar un SMS que afirma que el aguinaldo del personal está retenido y solicita confirmar el pago mediante un enlace corto. La tarea consiste en identificar la cadena de redirecciones, verificar el destino final y extraer la información oculta en sus parámetros.

## Análisis de la evidencia

### 1. Mensaje sospechoso

En `sms_elfos.txt` aparece un mensaje de `TALLER-PAGOS`, recibido el 1 de diciembre de 2026 a las 19:52:

> TALLER: Tu aguinaldo está retenido, confirmá aquí: ch.lat/Ag24 antes de las 23:59 o se pierde.

El mensaje usa urgencia y amenaza con perder el aguinaldo para inducir a la víctima a abrir el enlace. Otro SMS de `TALLER-INFO` recuerda que Recursos Humanos nunca solicita confirmar pagos por SMS.

### 2. Reconstrucción de la cadena

En `chlat_export.csv` se localizan los registros relacionados con el código `Ag24`. La cadena maliciosa es:

```text
ch.lat/Ag24
  └── https://ch.lat/q7Rz
        └── https://ch.lat/Tw9k
              └── https://taIlerdesanta.lat/aguinaldo/confirmar?ref=...
```

El destino final usa `taIlerdesanta.lat`, que suplanta visualmente al dominio legítimo `tallerdesanta.lat`. La diferencia relevante es el carácter `I` mayúsculo en lugar de la letra `l` minúscula. Es un caso de typosquatting / homograph-like deception basado en caracteres visualmente parecidos.

El registro de `Tw9k` tiene fecha `2026-12-01T19:35:07-06:00`, anterior al SMS recibido a las 19:52. La secuencia temporal respalda que el enlace ya estaba preparado antes de distribuir el mensaje.

### 3. Decodificación del parámetro

El parámetro `ref` del destino final está codificado mediante percent-encoding. Al aplicar URL decoding se obtiene:

```text
rumbo=sur; kit=TH{los_enlaces_cortos_tambien_mienten_30}; Pieza 01/24: Santa; -- Los Traviesos
```

Datos extraídos:

- **rumbo:** sur
- **kit / bandera:** `TH{los_enlaces_cortos_tambien_mienten_30}`
- **Pieza:** 01/24 — Santa
- **Firma:** Los Traviesos

## Procedimiento reproducible

1. Leer el SMS y anotar el código corto recibido: `Ag24`.
2. Buscar `Ag24` en el CSV y seguir el destino de cada código corto hasta alcanzar una URL final.
3. Comparar el dominio final con el dominio legítimo mencionado en los mensajes y registros de la organización.
4. Revisar la marca temporal de los registros para establecer el orden de creación y distribución.
5. Decodificar el valor del parámetro `ref` con una herramienta de URL decoding o Python:

```python
from urllib.parse import urlparse, parse_qs

url = "https://taIlerdesanta.lat/aguinaldo/confirmar?ref=%72%75%6D%62%6F%3D%73%75%72%3B%20%6B%69%74%3D..."
print(parse_qs(urlparse(url).query).get("ref", [""])[0])
```

> El dominio sospechoso se documenta como evidencia. No es necesario ni recomendable abrirlo para resolver el reto.

## Resultado

Bandera confirmada:

```text
TH{los_enlaces_cortos_tambien_mienten_30}
```

También se recuperó la primera pieza de una secuencia de 24: **Santa**, atribuida a **Los Traviesos**.

## Indicadores y señales de alerta

- SMS inesperado que comunica una retención de dinero.
- Lenguaje de urgencia y plazo artificial.
- Uso de un acortador que oculta el destino real.
- Cadena de varias redirecciones.
- Dominio casi idéntico al legítimo, con sustitución de caracteres.
- Parámetro URL codificado que contiene datos adicionales.

## Mitigaciones

- No abrir enlaces de SMS inesperados relacionados con pagos o beneficios laborales.
- Confirmar solicitudes financieras directamente con Recursos Humanos por canales oficiales.
- Revisar el dominio completo, no solo el texto visible o el nombre del remitente.
- Implementar protección contra dominios lookalike y typosquatting.
- Analizar y bloquear cadenas de redirección maliciosas en pasarelas de correo y navegación.
- Capacitar al personal para reconocer urgencia, suplantación y enlaces acortados.

## Habilidades practicadas

- Análisis de smishing y phishing.
- Correlación de evidencia entre SMS y CSV.
- Reconstrucción de cadenas de redirección.
- Detección de typosquatting.
- Análisis temporal de eventos.
- Decodificación de parámetros URL.

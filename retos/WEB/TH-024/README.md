# TH-024 — Tienda falsa

**Categoría:** WEB / análisis de tráfico  
**Estado:** Análisis técnico confirmado  
**Evidencia:** [visita_tienda.har](../../../TH-024/visita_tienda.har)  
**Temporada:** No se publica la bandera ni una solución reproducible mientras la temporada esté activa.

## Objetivo

Analizar una captura HAR de una tienda falsa para determinar qué ocurre al enviar una compra de prueba, identificar transmisiones adicionales y recuperar la evidencia asociada al rompecabezas de 24 piezas.

## Metodología

1. Se descargó y examinó el archivo HAR, identificando las solicitudes HTTP realizadas durante la visita.
2. Se localizó el recurso JavaScript `/js/checkout.min.js`, responsable de preparar los datos del formulario.
3. Se identificaron dos solicitudes POST relevantes: una dirigida al endpoint de pedido de la tienda y otra a una ruta externa `/c`.
4. Se examinó la segunda solicitud. Su cuerpo estaba representado como texto hexadecimal y, tras decodificarlo y revertir la cadena, se recuperó un objeto JSON.
5. Se verificó que el objeto contenía campos relacionados con la información del formulario, además de metadatos del reto.

## Hallazgos técnicos

- El checkout recopila campos de información personal y de pago introducidos en el formulario.
- La solicitud de pedido no era la única transmisión generada durante el flujo.
- Se observó un segundo POST a la ruta `/c`, con tipo de contenido `text/plain;charset=UTF-8`.
- El cuerpo de esa segunda solicitud utilizaba una transformación reversible: representación hexadecimal del texto y cadena invertida.
- La evidencia permite concluir que el flujo enviaba información a un segundo destino, fuera del endpoint de pedido esperado.
- El HAR contiene además un mensaje y un fragmento del rompecabezas. Los valores sensibles para la competición se omiten de este expediente durante la temporada activa.

## Técnica de análisis

La transformación observada se puede estudiar de forma general con Python:

```python
raw_text = request_body
decoded = bytes.fromhex(raw_text).decode("utf-8")
original = decoded[::-1]
```

Este ejemplo describe la transformación aplicada al cuerpo de la solicitud; no incluye datos de pago ni el contenido reservado del reto.

## Conclusión

La captura demuestra que la tienda falsa no se limitaba a registrar el pedido: el flujo del checkout generaba una segunda transmisión con datos recopilados del formulario. La inspección del HAR y la reversión de la codificación permitieron recuperar la evidencia sin interactuar con infraestructura adicional.

## Estado de publicación

Este expediente conserva únicamente metodología y hallazgos técnicos generales. La bandera, el contenido completo reconstruido y cualquier write-up reproducible quedan fuera del repositorio público hasta que finalice la temporada y las reglas permitan publicarlos.

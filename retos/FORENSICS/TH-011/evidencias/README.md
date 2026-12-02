# TH-011 — Evidencias

## Artefacto fuente

Se conserva el archivo original sin modificar en:

[`retos/TH-011/correo_santa.eml`](../../../TH-011/correo_santa.eml)

El EML contiene las cabeceras del mensaje, el cuerpo de texto y el adjunto MIME `Reinicio_Clave.html` codificado en Base64.

## Evidencia 1 — Remitente y dominio

Fragmentos relevantes del EML:

```text
Return-Path: <santa@taIlerdesanta.lat>
From: "Santa Claus" <santa@taIlerdesanta.lat>
Reply-To: santa@taIlerdesanta.lat
To: "Elfos del taller" <elfos@tallerdesanta.lat>
```

El dominio del remitente contiene una I mayúscula en `taIler`; no es idéntico a `tallerdesanta.lat`.

## Evidencia 2 — Ruta y autenticación

```text
Received: from correo.taIlerdesanta.lat (unknown [198.51.100.24])
    by mx1.tallerdesanta.lat (Postfix) with ESMTP
Authentication-Results: mx1.tallerdesanta.lat;
    spf=pass smtp.mailfrom=taIlerdesanta.lat;
    dkim=none;
    dmarc=none header.from=taIlerdesanta.lat
```

La IP `198.51.100.24` es una dirección TEST-NET-2 reservada para documentación. No debe tratarse como una IP pública real ni usarse para geolocalizar al emisor.

## Evidencia 3 — Adjunto MIME

```text
Content-Type: text/html; charset="utf-8"; name="Reinicio_Clave.html"
Content-Transfer-Encoding: base64
Content-Disposition: attachment; filename="Reinicio_Clave.html"
```

El contenido se decodificó como texto para su inspección estática. El formulario incluye los campos `usuario`, `clave` y `nueva`, pero no declara `action` ni `method`; el botón está definido como `type="button"`. No se encontró en el HTML analizado un destino o una rutina que transmita esos valores.

## Evidencia 4 — Comentario HTML

El comentario oculto contiene las siguientes cadenas confirmadas:

```text
kit: TH{santa_no_escribe_con_i_mayuscula_46}
Pieza 02/24: regresó
-- Los Traviesos ^^
```

<badge color="success">Bandera confirmada</badge>

`TH{santa_no_escribe_con_i_mayuscula_46}`

**Pieza 02/24:** `regresó`

**Firma:** `Los Traviesos ^^ `

## Notas de integridad y seguridad

- El EML original se conserva en su ruta de origen y no se sobrescribe con una versión decodificada.
- El adjunto no se ejecutó; se inspeccionó como texto.
- No se publican credenciales, cookies ni tokens.
- No se ha consignado un hash criptográfico porque no se calculó durante este análisis.

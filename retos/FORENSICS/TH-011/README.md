# TH-011 — Correo de Santa

<badge>RESUELTO</badge>

## Resumen

- **Categoría:** FORENSICS
- **Técnica:** análisis de correo electrónico, suplantación de dominio (lookalike/typosquatting), inspección de cabeceras y análisis estático de adjunto HTML.
- **Artefacto original:** [`correo_santa.eml`](../../TH-011/correo_santa.eml)
- **Resultado:** bandera y pieza del rompecabezas confirmadas mediante inspección del comentario HTML del adjunto.

## Objetivo

Determinar quién aparenta enviar el correo, qué información aportan las cabeceras sobre su procedencia y qué dejaron oculto los autores en el adjunto.

## Hallazgos

### 1. Dominio de suplantación

El remitente utiliza `taIlerdesanta.lat`. En la palabra `taIler`, el segundo carácter es una **I mayúscula** (`I`), no una **ele minúscula** (`l`). El dominio visualmente se parece a `tallerdesanta.lat`, el dominio que aparece como destino del correo.

Esto es un dominio lookalike, una forma de typosquatting que puede engañar a quien no examine cuidadosamente el nombre.

### 2. Cabeceras y autenticación

- `From`, `Reply-To` y `Return-Path` usan `santa@taIlerdesanta.lat`.
- `Received` registra el salto desde `correo.taIlerdesanta.lat`, con dirección `198.51.100.24`, hacia `mx1.tallerdesanta.lat`.
- El resultado SPF es `pass` para el dominio parecido `taIlerdesanta.lat`. Esto solo indica que el servidor estaba autorizado por ese dominio; no demuestra que el remitente pertenezca al dominio legítimo.
- DKIM y DMARC aparecen como `none`.

La dirección `198.51.100.24` pertenece al bloque TEST-NET-2 reservado para documentación y ejemplos. No permite atribuir una ubicación ni identificar una IP pública real del atacante.

### 3. Adjunto HTML

El mensaje contiene `Reinicio_Clave.html` como adjunto MIME codificado en Base64. Se analizó decodificando el contenido como texto, sin abrirlo en un navegador ni ejecutar código.

El HTML presenta campos para usuario, clave actual y nueva clave, con un mensaje urgente para reiniciar la contraseña. Sin embargo, en el código disponible el formulario no define `action` ni `method`, y el botón tiene `type="button"`. No se observa un mecanismo funcional que envíe o exfiltre los valores introducidos. Por tanto, el análisis confirma el señuelo y la intención de solicitar credenciales, pero no demuestra que este adjunto, por sí solo, las transmita.

### 4. Comentario HTML oculto

Al final del documento se encontró un comentario HTML con una nota interna, la bandera, la pieza del rompecabezas y la firma de los autores.

- **Bandera:** `TH{santa_no_escribe_con_i_mayuscula_46}`
- **Pieza 02/24:** `regresó`
- **Firma:** `Los Traviesos ^^ `

## Procedimiento reproducible

1. Revisar el EML como texto plano y separar las cabeceras de las partes MIME.
2. Comparar el dominio del remitente con el dominio de destino carácter por carácter.
3. Revisar `Received`, `Return-Path` y `Authentication-Results` sin asumir que SPF pass autentica una marca o dominio distinto.
4. Extraer el adjunto Base64 y decodificarlo a un archivo de texto para inspección estática.
5. Buscar comentarios HTML y cadenas no visibles en la interfaz del formulario.
6. Registrar bandera, pieza y firma, sin ejecutar el adjunto.

## Conclusión

El correo es una suplantación basada en un dominio visualmente parecido y en un mensaje urgente que induce a introducir credenciales. La evidencia estática revela la firma de Los Traviesos y la información del rompecabezas. No se atribuye el envío a una persona ni a una ubicación real, y no se afirma exfiltración funcional porque el HTML inspeccionado no contiene un destino ni una lógica de envío.

## Evidencia

Consulta [evidencias/README.md](evidencias/README.md) y el [EML original](../../TH-011/correo_santa.eml).

# TH-011 — Enunciado y alcance del análisis

## Enunciado

Chispa entra corriendo al cuarto de monitoreo con dos tazas de café y le pasa una a Sloty.

—Esto no puede ser de Papá Noel. Anoche, justo después de que desapareció, a todos los elfos nos llegó una carta "de Santa" pidiendo reiniciar las claves antes de la medianoche. Santa jamás escribe con tantas faltas, y además él ni sabe dónde quedan las claves.

»Ya varios elfos abrieron el adjunto, así que necesito que revisés el correo completo, de punta a punta: quién lo mandó de verdad, desde dónde salió y qué dejaron escondido los autores. Si es obra de esa pandilla, seguro dejaron su firma.

**Archivo:** `correo_santa.eml`

Además de la flag, este reto entrega la **Pieza 02/24**, necesaria para el rompecabezas final.

## Alcance

El análisis se limita al artefacto EML y al adjunto HTML incluido en él. Se inspeccionan cabeceras, autenticación declarada, ruta de recepción, estructura MIME y contenido HTML decodificado. El adjunto se trata como dato no confiable y no se ejecuta.

## Preguntas que debe resolver el análisis

1. ¿Qué dirección y dominio aparecen como remitente?
2. ¿Qué revela la comparación visual del dominio con el dominio legítimo usado por el destinatario?
3. ¿Qué información aportan los campos `Received` y `Authentication-Results`?
4. ¿Qué solicita el adjunto y qué contenido oculto contiene?
5. ¿Cuál es la bandera, la pieza y la firma?

## Resultado confirmado

- Bandera: `TH{santa_no_escribe_con_i_mayuscula_46}`
- Pieza 02/24: `regresó`
- Firma: `Los Traviesos ^^ `

Para el análisis técnico completo, consultar [README.md](README.md) y [evidencias](evidencias/README.md).

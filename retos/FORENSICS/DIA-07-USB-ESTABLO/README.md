# Día 7 — USB del establo

## Resultado

- **Flag:** `TH{la_usb_recuerda_lo_borrado_67}`
- **Pieza 07/24:** `llegaron`
- **Firma:** Los Traviesos AA

## Evidencia

- Imagen original: `usb_establo.img`
- Tamaño: 16.777.216 bytes
- Sistema de archivos: FAT16, etiqueta `ESTABLO`
- SHA-256 de la imagen: `d7f83a7a16db544c2632704b22c1c9fb196d4483f29b8a26616994b35f418d39`
- Entrada eliminada `_OTA.PNG`: tamaño declarado 29.768 bytes; recuperada y validada como PNG 900×380.
- SHA-256 del PNG recuperado: `5a0203593743b9f8a7321036f2c4f422bbf982e715a1b5c5fb598b26ca575500`
- Entrada eliminada `_ISTA.TXT`: 108 bytes; nota que menciona revisar la puerta trasera del establo.
- Carpeta activa `FOTOS`: contiene `RODOLFO.PNG`.
- `INVENT.CSV`: inventario de heno, zanahorias, liquen, cepillos, cascabeles y grasa para patines.

## Texto extraído del PNG eliminado

> NOTA DE CARGA - no perder  
> Carga grande, roja, barbuda. Llevar al tropico.  
> Salida: noche del 1 de diciembre, por el establo de atras.  
> TH{la_usb_recuerda_lo_borrado_67}  
> Pieza 07/24: llegaron  
> -- Los Traviesos AA

El OCR se realizó con Tesseract sobre el PNG recuperado. La imagen tiene firma PNG válida y termina con el chunk IEND.

## Conclusión forense

La evidencia confirma una carga descrita como «grande, roja, barbuda», con destino indicado únicamente como «el trópico». La salida fue por la parte trasera del establo durante la noche del 1 de diciembre. El artefacto no identifica una ciudad, país ni coordenadas, por lo que no se debe precisar más el destino sin otra evidencia.

La referencia a «carga» no permite afirmar por sí sola que se trate de una persona concreta. Debe cruzarse con otros retos y evidencias de la temporada.

## Integridad y límites

La entrada FAT de `OTA.PNG` estaba borrada. El archivo se recuperó desde su clúster inicial y se validó como PNG íntegro. La carpeta `FOTOS` contiene la foto de Rodolfo, pero el texto de carga procede del PNG eliminado, no de esa foto.


# TH-028 — La receta de Mamá Claus

**Categoría:** CRYPTO  
**Estado:** Descifrado localmente; validación de la flag en plataforma pendiente.  
**Artefacto original:** [receta_cifrada.txt](receta_cifrada.txt)

## Análisis

El archivo describe una máquina de cifrado de dos ruedas: una multiplica las letras y la otra aplica un desplazamiento. La pista de la abuela indica cinco tazas de harina por cada ocho de azúcar, lo que proporciona los parámetros del cifrado afín:

- Multiplicador: \(a=5\)
- Desplazamiento: \(b=8\)
- Alfabeto: A–Z, módulo 26
- Los números, signos y espacios permanecen sin cambios.

La transformación de cifrado es:

\[
C=(5P+8)\bmod 26
\]

Como el inverso multiplicativo de 5 módulo 26 es 21, el descifrado es:

\[
P=21(C-8)\bmod 26
\]

## Evidencia recuperada

- El encabezado descifrado identifica la receta de galletas de jengibre de la abuela.
- La nota marginal descifrada dice: «¿Galletas? Prefiero tamales.»
- El archivo contiene explícitamente **Pieza 04/24: CASA**.
- La flag está presente cifrada en el archivo original. Se omite de este repositorio mientras la temporada permanezca activa.

## Estado

- [x] Identificar el cifrado afín.
- [x] Derivar los parámetros a partir de la pista.
- [x] Descifrar el contenido y recuperar la nota marginal.
- [x] Recuperar la Pieza 04/24.
- [ ] Validar la flag en la plataforma.

## Reproducibilidad

Para descifrar cada letra del alfabeto A–Z, se aplica el inverso modular 21 a la resta del desplazamiento 8. Los caracteres que no son letras se conservan literalmente. No se requiere fuerza bruta ni interacción con el servidor.

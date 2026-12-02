# TH-010 — Descripción del reto

## Plataforma

Tropical Hunters CTF — EduLab Meteorología.

## Escenario

La plataforma permite a estudiantes publicar reseñas en un curso. El profesor revisa las reseñas nuevas utilizando su propia sesión. El reto plantea que el contenido de las reseñas puede provocar ejecución de JavaScript en el navegador del profesor y proporciona un endpoint de colección para registrar la evidencia.

## Objetivo

Demostrar una vulnerabilidad de Cross-Site Scripting almacenado (Stored XSS), conseguir que el código se ejecute en el contexto de revisión del profesor y recuperar la bandera desde la evidencia capturada por el laboratorio.

## Superficie de aplicación identificada

- Curso: `/courses/meteorologia-101`
- API de reseñas: `/api/courses/meteorologia-101/comments`
- Endpoint de colección: `/api/collect`
- Consulta de eventos: `/api/collect/list`
- Vista de exfiltración del reto: `/exfil`

## Restricciones operativas observadas

La instancia del reto es compartida y se reinicia periódicamente (aproximadamente cada 30 minutos). Las pruebas deben ejecutarse y verificarse dentro de la ventana activa.

> Este archivo resume el escenario de trabajo; no pretende reproducir literalmente el enunciado original del proveedor.

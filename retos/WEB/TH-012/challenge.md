# TH-012 — Challenge Description

The EduLab campus Materials section allows users to download course files by name through `GET /api/materials/download?file=`. The public catalog is stored in one directory, but a sibling directory named `solucionario/` contains files that are never linked from the interface.

The requested filename is concatenated to the filesystem path without proper validation. Escape the public catalog directory and retrieve the filtered solution file.

**Environment:** EduLab shared lab instance. The instance resets every 30 minutes.

**Connection:** `http://chals.tropicalhunters.com:9015`

## Confirmed Result

- **Vulnerability:** Path Traversal (Directory Traversal)
- **File accessed:** `../solucionario/flag.txt`
- **Flag:** `TH{path_tr4versal_solucionario_filtrado}`

See [README.md](README.md) for the confirmed request, response evidence, analysis, and mitigations.

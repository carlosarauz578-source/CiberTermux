#!/usr/bin/env python3
# TH-AUTO: analizador local de TH-017 a TH-023 para Termux.
# No envía flags ni realiza conexiones a los servicios del CTF.
import argparse
import base64
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zlib
from pathlib import Path

BASE = "https://raw.githubusercontent.com/carlosarauz578-source/CiberTermux/main/retos"
TARGETS = {
    "TH-017": ("chip", "PWN: código dinámico / reversing"),
    "TH-018": ("tree", "PWN: subrutinas y registros"),
    "TH-019": ("vault.txt", "CRYPTO: AES-256-CBC / SHA-256"),
    "TH-020": ("output.txt", "CRYPTO: RSA"),
    "TH-021": ("cow", "PWN: restricciones / posible SMT"),
    "TH-022": ("rooms", "PWN: fragmentos codificados"),
    "TH-023": ("robot", "PWN: fragmentos XOR"),
}
FLAG_RE = re.compile(rb"TH\{[^}\r\n]{1,200}\}")

def run_cmd(args, timeout=12):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, check=False)
        return p.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired):
        return ""

def download(url, dest):
    req = urllib.request.Request(url, headers={"User-Agent": "TH-AUTO/1.0"})
    with urllib.request.urlopen(req, timeout=25) as response:
        data = response.read()
    dest.write_bytes(data)
    return data

def printable_strings(data, minimum=4):
    out, cur = [], bytearray()
    for b in data:
        if 32 <= b <= 126:
            cur.append(b)
        else:
            if len(cur) >= minimum:
                out.append(cur.decode("ascii", "replace"))
            cur.clear()
    if len(cur) >= minimum:
        out.append(cur.decode("ascii", "replace"))
    return out

def utf16_strings(data, endian):
    try:
        text = data.decode("utf-16-" + endian, "ignore")
    except Exception:
        return []
    return re.findall(r"[\x20-\x7e]{4,}", text)

def report_flag(data):
    matches = FLAG_RE.findall(data)
    for item in dict.fromkeys(matches):
        print("  [FLAG CANDIDATA]", item.decode("ascii", "replace"))
    return bool(matches)

def elf_report(path, data, deep=False):
    print("  ELF:", "sí" if data[:4] == b"\x7fELF" else "no")
    if data[:4] != b"\x7fELF":
        return
    cls = {1: "ELF32", 2: "ELF64"}.get(data[4], "ELF?")
    endian = {1: "little-endian", 2: "big-endian"}.get(data[5], "unknown")
    machine = int.from_bytes(data[18:20], "little" if data[5] == 1 else "big")
    print(f"  Formato: {cls}, {endian}, e_machine={machine}")

    # Inventario estático: no ejecuta el binario ni modifica sus permisos.
    if shutil.which("file"):
        print("  file:", run_cmd(["file", str(path)]).strip())
    if shutil.which("readelf"):
        sections = run_cmd(["readelf", "-SW", str(path)])
        print("  Secciones ELF:")
        sec_lines = [x for x in sections.splitlines()
                     if re.search(r"\.(text|rodata|data|bss|plt|got)", x)]
        print("\n".join(sec_lines[:18]) or "  [INFO] No se identificaron secciones habituales.")
        symbols = run_cmd(["readelf", "-Ws", str(path)])
        sym_lines = [x for x in symbols.splitlines()
                     if re.search(r"\b(main|check|stage|part_|room|enc\.|seq\.|flag|decrypt)", x)]
        if sym_lines:
            print("  Símbolos relevantes:")
            print("\n".join(sym_lines[:45]))

    if shutil.which("objdump"):
        imports = run_cmd(["objdump", "-T", str(path)])
        interesting = [x for x in imports.splitlines()
                       if re.search(r"\b(mmap|mprotect|munmap|memcpy|memcmp|ptrace|sleep|usleep|rand|srand|mmap)\b", x)]
        if interesting:
            print("  APIs relevantes importadas:")
            print("\n".join(interesting[:30]))
        if re.search(r"\b(mmap|mprotect)\b", imports):
            print("  [HEURÍSTICA] Posible generación/modificación de código en memoria; revisar permisos y flujo.")
        dis = run_cmd(["objdump", "-d", "-M", "intel", str(path)], 30)
        lines = dis.splitlines()
        micro = [i for i, line in enumerate(lines)
                 if re.search(r"<(run_microcode|init_chip|emit|draw_chip)>:", line)]
        if micro:
            print("  Flujo de código generado / microcódigo:")
            for h in micro[:6]:
                print("\n".join(lines[h:min(h + 180, len(lines))]))
        if re.search(r"\b(mmap|mprotect)\b", imports):
            print("  [NOTA] Revisar el búfer entregado a la rutina dinámica y la transición de permisos.")
        headers = [i for i, line in enumerate(lines)
                   if re.search(r"<(main|window|assemble_flag|check|stage[0-9]*|part_[a-zA-Z0-9_]*|room[0-9]*|decrypt|draw_robot|run_microcode|emit|init_chip|draw_chip|chip_[a-zA-Z0-9_]*)>:", line)]
        if headers:
            print("  Desensamblado de funciones relevantes:")
            for pos, h in enumerate(headers[:18]):
                # Ventana fija: evita que etiquetas intermedias reduzcan el contexto útil.
                block = lines[h:min(h + 260, len(lines))]
                print("\n".join(block))
        else:
            print("  Desensamblado (inicio):")
            print("\n".join(lines[:45]))
        xor_lines = [x for x in lines if re.search(r"\bxor\b", x, re.I)]
        if xor_lines:
            print("  Instrucciones XOR detectadas:")
            print("\n".join(xor_lines[:35]))
        # Dump de solo lectura de .rodata: ayuda a localizar tablas y fragmentos.
        rodata = run_cmd(["objdump", "-s", "-j", ".rodata", str(path)], 20)
        if rodata and "can't" not in rodata.lower() and "no such" not in rodata.lower():
            print("  Vista de .rodata (primeras 45 líneas):")
            print("\n".join(rodata.splitlines()[:45]))

    if not any(shutil.which(x) for x in ("objdump", "readelf", "nm")):
        print("  [INFO] Instala binutils para ampliar el análisis: pkg install binutils")

def try_xor(data):
    # Prueba XOR de un byte sobre secuencias imprimibles y busca el formato de flag.
    found = []
    for key in range(1, 256):
        decoded = bytes(b ^ key for b in data)
        m = FLAG_RE.search(decoded)
        if m:
            found.append((key, m.group(0)))
    return found

def decode_hints(data):
    strings = printable_strings(data, 5)
    candidates = []
    for s in strings:
        compact = s.strip()
        if len(compact) >= 8:
            try:
                raw = base64.b64decode(compact, validate=True)
                if raw and (FLAG_RE.search(raw) or all(9 <= b <= 126 for b in raw)):
                    candidates.append(("base64", raw))
            except Exception:
                pass
            if re.fullmatch(r"(?:[0-9a-fA-F]{2}){4,}", compact):
                try:
                    raw = bytes.fromhex(compact)
                    candidates.append(("hex", raw))
                except ValueError:
                    pass
            rot = compact.translate(str.maketrans(
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"))
            if "TH{" in rot or "flag" in rot.lower():
                candidates.append(("ROT13", rot.encode()))
    for key, flag in try_xor(data):
        candidates.append((f"XOR-byte-{key:02x}", flag))
    return candidates, strings

def aes_attempt(data):
    """Inspecciona la estructura declarada de AES; no descifra ni muestra secretos."""
    text = data.decode("utf-8", "replace")
    hints = [line.strip("# ").strip() for line in text.splitlines() if line.lstrip().startswith("#")]
    for hint in hints:
        print("  Pista del archivo:", hint[:220])
    fields = {}
    for line in text.splitlines():
        match = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$", line)
        if match:
            fields[match.group(1).lower()] = match.group(2)
    mode = fields.get("mode", "")
    kdf = fields.get("kdf", "")
    iv_value = fields.get("iv", "")
    cipher_value = fields.get("ciphertext", "")
    print("  Campos estructurados:", ", ".join(sorted(fields)) or "ninguno")
    print("  Modo declarado:", mode or "no identificado")
    print("  KDF declarada:", "SHA-256" if "sha256" in kdf.lower() else (kdf or "no identificada"))
    if not iv_value or not cipher_value:
        print("  [PENDIENTE] No se encontraron por separado los campos IV y ciphertext.")
        return False
    def decode_blob(value):
        value = value.strip().strip("\"'")
        try:
            return base64.b64decode(value, validate=True)
        except Exception:
            try:
                return bytes.fromhex(value)
            except Exception:
                return b""
    iv = decode_blob(iv_value)
    cipher = decode_blob(cipher_value)
    print(f"  IV: {len(iv)} bytes; ciphertext: {len(cipher)} bytes")
    if len(iv) != 16:
        print("  [AVISO] El IV no tiene la longitud habitual de AES-CBC (16 bytes).")
    if not cipher or len(cipher) % 16:
        print("  [AVISO] El ciphertext no tiene una longitud compatible con bloques AES.")
    if "sha256" in kdf.lower() and "password" in kdf.lower():
        print("  [ANÁLISIS] La clave se deriva de una contraseña mediante SHA-256.")
    print("  [SEGURO] Se documentó la estructura; no se intentó descifrar ni extraer una flag.")
    return False

def rsa_attempt(data):
    """Extrae parámetros RSA por etiqueta y valida su presencia; no factoriza ni descifra."""
    text = data.decode("utf-8", "replace")
    params = {}
    for line in text.splitlines():
        match = re.match(r"^\s*([A-Za-z][A-Za-z0-9_]*)\s*=\s*(0[xX][0-9a-fA-F]+|[0-9]+)\s*$", line)
        if match:
            label, raw = match.groups()
            try:
                params[label.lower()] = int(raw, 0)
            except ValueError:
                pass
    print("  Parámetros RSA etiquetados:", ", ".join(sorted(params)) or "ninguno")
    for name in ("n", "e", "c", "p", "q", "d"):
        if name in params:
            value = params[name]
            if name == "e":
                print(f"  Exponente RSA e: {value} ({value.bit_length()} bits)")
            else:
                print(f"  {name}: {value.bit_length()} bits")
    missing = [name for name in ("n", "e", "c") if name not in params]
    if missing:
        print("  [PENDIENTE] Parámetros públicos no identificados:", ", ".join(missing))
    else:
        print("  [OK] Se identificaron n, e y c por sus etiquetas.")
        if params["n"] <= 0 or params["e"] <= 0 or params["c"] < 0:
            print("  [AVISO] Uno o más parámetros tienen valores fuera del rango esperado.")
        elif params["c"] >= params["n"]:
            print("  [AVISO] c es mayor o igual que n; revisar el formato del reto.")
    if "e" in params and params["e"] <= 5:
        print("  [ANÁLISIS] Exponente público pequeño; revisar si el reto permite un caso de mensaje pequeño.")
    if "c" in params:
        print("  Tamaño de c:", params["c"].bit_length(), "bits")
    print("  [SEGURO] Se identificaron parámetros y pistas; no se factorizó ni descifró.")
    return False

def main():
    ap = argparse.ArgumentParser(description="Analiza automáticamente TH-017 a TH-023.")
    ap.add_argument("--only", help="Ejecutar solo un reto, por ejemplo TH-021.")
    args = ap.parse_args()
    selected = {k:v for k,v in TARGETS.items() if not args.only or k == args.only.upper()}
    if not selected:
        ap.error("Reto no reconocido.")
    print("TH-AUTO VERSION: 2026.12.03-r9")
    print("TH-AUTO | análisis estático local | sin conexiones a servicios del CTF")
    print("Modo seguro: no ejecuta binarios ELF, no altera archivos y no envía flags.")
    print("Los resultados son candidatos; solo una flag con formato correcto se marca como recuperada.\n")
    solved = 0
    with tempfile.TemporaryDirectory(prefix="thauto_") as tmp:
        for challenge, (filename, desc) in selected.items():
            print("=" * 68)
            print(challenge, "-", desc)
            dest = Path(tmp) / filename
            url = f"{BASE}/{challenge}/{filename}"
            try:
                data = download(url, dest)
            except Exception as exc:
                print("  [ERROR] Descarga:", exc)
                continue
            print(f"  Descargado: {len(data)} bytes")
            print("  SHA256:", hashlib.sha256(data).hexdigest())
            if report_flag(data):
                solved += 1
                continue
            if challenge in ("TH-017", "TH-018", "TH-021", "TH-022", "TH-023"):
                elf_report(dest, data, deep=True)
                decoded, strings = decode_hints(data)
                print("  Cadenas relevantes:")
                for s in strings[:35]:
                    print("   ", s[:180])
                for method, value in decoded:
                    print(f"  [CANDIDATO {method}]", repr(value[:180]))
                    if report_flag(value):
                        solved += 1
                        break
                if challenge in ("TH-022", "TH-023") and not decoded:
                    print("  [PENDIENTE] Hace falta reconstruir la lógica de codificación desde el desensamblado.")
                if challenge in ("TH-017", "TH-018", "TH-021"):
                    print("  [PENDIENTE] Requiere interpretar el flujo/condiciones; no se inventa una solución.")
            elif challenge == "TH-019":
                if aes_attempt(data):
                    solved += 1
            elif challenge == "TH-020":
                if rsa_attempt(data):
                    solved += 1
    print("\n" + "=" * 68)
    print(f"Resumen: {solved}/{len(selected)} flags recuperadas automáticamente.")
    print("Los demás quedan como análisis pendiente; no se enviaron flags a la plataforma.")

def print_final_summary(report):
    """Resumen compacto: reconoce encabezados aunque el informe tenga sangría."""
    lines = report.splitlines()
    selected = []
    mode = None
    counts = {"asm": 0, "symbols": 0, "apis": 0, "strings": 0, "rodata": 0}
    asm_pattern = re.compile(r"^\s*[0-9a-fA-F]+:\s+")
    label_pattern = re.compile(r"^\s*[0-9a-fA-F]+\s+<.*>:$")
    section_map = {
        "Símbolos relevantes:": ("symbols", "  Símbolos relevantes:"),
        "APIs relevantes importadas:": ("apis", "  APIs importadas:"),
        "Cadenas relevantes:": ("strings", "  Cadenas útiles:"),
        "Vista de .rodata": ("rodata", "  Datos .rodata:"),
        "Desensamblado de funciones relevantes:": ("asm", "  Instrucciones relevantes:"),
        "Desensamblado (inicio):": ("asm", "  Instrucciones relevantes:"),
        "Flujo de código generado / microcódigo:": ("asm", "  Microcódigo:")
    }
    key_pattern = re.compile(
        r"(\[FLAG CANDIDATE\]|\[CANDIDATO|\[PENDIENTE\]|\[ERROR\]|"
        r"\[HEURÍSTICA\]|\[ANÁLISIS\]|\[AVISO\]|\[OK\]|\[SEGURO\]|"
        r"TH-AUTO VERSION:|Descargado:|SHA256:|ELF:|Formato:|file:|"
        r"Modo declarado:|KDF declarada:|Campos estructurados:|IV:|"
        r"Parámetros RSA|^[ ]{0,2}[nec]:|Exponente RSA e|Tamaño de c|"
        r"Pista del archivo|Resumen:)"
    )

    for line in lines:
        stripped = line.strip()

        if re.match(r"^TH-\d{3}\s+-", stripped):
            mode = None
            counts = {k: 0 for k in counts}
            selected.append("\n" + "=" * 58 + "\n" + stripped)
            continue

        matched_section = next((v for k, v in section_map.items() if stripped.startswith(k)), None)
        if matched_section:
            mode, heading = matched_section
            selected.append(heading)
            continue

        if mode == "asm":
            if label_pattern.match(line):
                # Reinicia el límite por función, no por todo el bloque.
                selected.append(stripped[:220])
                counts["asm"] = 0
                continue
            if asm_pattern.search(line):
                if counts["asm"] < 100:
                    selected.append(line[:220])
                    counts["asm"] += 1
                continue
            if not stripped:
                continue
            # Cualquier nuevo encabezado de sección cierra el bloque.
            if any(stripped.startswith(k) for k in section_map):
                mode = None
            elif stripped.startswith("[") or key_pattern.search(stripped):
                mode = None
            else:
                continue

        if mode == "symbols" and stripped:
            if counts["symbols"] < 16:
                selected.append(line[:220])
                counts["symbols"] += 1
            continue
        if mode == "apis" and stripped:
            if counts["apis"] < 12:
                selected.append(line[:220])
                counts["apis"] += 1
            continue
        if mode == "strings" and line.startswith("   "):
            if counts["strings"] < 18:
                selected.append(line[:220])
                counts["strings"] += 1
            continue
        if mode == "rodata" and re.match(r"^\s*[0-9a-fA-F]+\s", line):
            if counts["rodata"] < 10:
                selected.append(line[:220])
                counts["rodata"] += 1
            continue

        if key_pattern.search(stripped):
            selected.append(stripped[:240])
            if mode not in ("asm",):
                mode = None

    print("\n" * 20)
    print("=" * 68)
    print("TH-AUTO VERSION: 2026.12.03-r9")
    print("TH-AUTO | RESUMEN FINAL PARA REVISIÓN")
    print("Copia desde aquí toda la salida y compártela para continuar el análisis.")
    print("=" * 68)
    print("\n".join(selected))
    print("=" * 68)
    print("Fin del resumen. No se ejecutaron binarios ni se enviaron flags.")


if __name__ == "__main__":
    from contextlib import redirect_stdout
    from io import StringIO

    report_buffer = StringIO()
    with redirect_stdout(report_buffer):
        main()
    print_final_summary(report_buffer.getvalue())

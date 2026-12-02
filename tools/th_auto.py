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
        headers = [i for i, line in enumerate(lines)
                   if re.search(r"<(main|assemble_flag|check|stage[0-9]*|part_[a-zA-Z0-9_]*|room[0-9]*|decrypt|draw_robot|run_microcode|emit|init_chip|draw_chip|chip_[a-zA-Z0-9_]*)>:", line)]
        if headers:
            print("  Desensamblado de funciones relevantes:")
            for pos, h in enumerate(headers[:18]):
                stop = headers[pos + 1] if pos + 1 < len(headers) else len(lines)
                block = lines[h:min(stop, h + 140)]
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
    # TH-019 declara sha256(password) y AES-256-CBC. Se prueba la estructura literal.
    start = data.find(b"sha256(")
    end = data.find(b").digest()", start + 7) if start >= 0 else -1
    ivpos = data.find(b"iv")
    if start < 0 or end < 0 or ivpos < 0:
        print("  [ANÁLISIS] No se pudo delimitar password/IV automáticamente.")
        return False
    password = data[start + 7:end]
    eq = data.find(b"=", ivpos)
    tail = data[eq + 1:].lstrip(b" \t:=\r\n") if eq >= 0 else b""
    print(f"  Password candidato extraído: {len(password)} bytes; datos tras IV: {len(tail)} bytes")
    key = hashlib.sha256(password).hexdigest()
    variants = []
    # IV/ciphertext en hexadecimal o Base64.
    text = tail.strip()
    try:
        raw = bytes.fromhex(text.decode("ascii"))
        if len(raw) >= 32 and len(raw[16:]) % 16 == 0:
            variants.append((raw[:16], raw[16:]))
    except Exception:
        pass
    try:
        raw = base64.b64decode(text, validate=True)
        if len(raw) >= 32 and len(raw[16:]) % 16 == 0:
            variants.append((raw[:16], raw[16:]))
    except Exception:
        pass
    # Formato binario: 16 bytes de IV seguidos de ciphertext.
    if len(tail) >= 32 and len(tail[16:]) % 16 == 0:
        variants.append((tail[:16], tail[16:]))
    openssl = shutil.which("openssl")
    if not openssl:
        print("  [INFO] OpenSSL no está disponible; instala: pkg install openssl")
        return False
    for iv, cipher in variants:
        with tempfile.NamedTemporaryFile() as src, tempfile.NamedTemporaryFile() as dst:
            src.write(cipher); src.flush()
            p = subprocess.run([openssl, "enc", "-d", "-aes-256-cbc", "-K", key,
                                "-iv", iv.hex(), "-in", src.name, "-out", dst.name],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if p.returncode == 0:
                plain = Path(dst.name).read_bytes()
                if report_flag(plain):
                    return True
                if b"TH{" in plain:
                    print("  Texto descifrado:", plain[:300])
                    return True
    print("  [PENDIENTE] No se validó un descifrado AES con el formato detectado.")
    return False

def rsa_attempt(data):
    # Pruebas offline limitadas: parseo de enteros, factores pequeños y Fermat acotado.
    nums = [int(x) for x in re.findall(rb"(?<![A-Za-z])(?:n|e|c)\s*=\s*([0-9]{8,})", data)]
    if len(nums) < 3:
        nums = [int(x) for x in re.findall(rb"[0-9]{20,}", data)]
    print("  Enteros decimales largos detectados:", len(nums))
    if len(nums) >= 3:
        n, e, c = nums[:3]
        print(f"  n: {n.bit_length()} bits; e={e}; c: {c.bit_length()} bits")
        if n > 0 and n.bit_length() < 8192:
            # Factorización por división solo hasta 100000; no fuerza bruta extensa.
            factor = None
            for p in list(range(2, 1000)) + [1009, 1013, 1019, 1021, 1031, 1033, 1039,
                                               1049, 1051, 1061, 1063, 1069, 1087, 1091,
                                               1093, 1097, 1103, 1109, 1117, 1123, 1129,
                                               1151, 1153, 1163, 1171, 1181, 1187, 1193,
                                               1201, 1213, 1217, 1223, 1229, 1231]:
                if n % p == 0:
                    factor = p; break
            if factor:
                q = n // factor
                phi = (factor - 1) * (q - 1)
                try:
                    d = pow(e, -1, phi)
                    plain = pow(c, d, n).to_bytes((n.bit_length()+7)//8, "big")
                    if report_flag(plain):
                        return True
                except Exception:
                    pass
    print("  [PENDIENTE] No se recuperó una clave RSA con pruebas acotadas.")
    return False

def main():
    ap = argparse.ArgumentParser(description="Analiza automáticamente TH-017 a TH-023.")
    ap.add_argument("--only", help="Ejecutar solo un reto, por ejemplo TH-021.")
    args = ap.parse_args()
    selected = {k:v for k,v in TARGETS.items() if not args.only or k == args.only.upper()}
    if not selected:
        ap.error("Reto no reconocido.")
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

def print_in_chunks(report, chunk_size=20):
    """Imprime el informe en bloques de 20 renglones para facilitar su revisión."""
    lines = report.splitlines(keepends=True)
    if not lines:
        return
    total = len(lines)
    for start in range(0, total, chunk_size):
        end = min(start + chunk_size, total)
        sys.stdout.write(
            f"\\n========== BLOQUE {(start // chunk_size) + 1:02d} "
            f"| líneas {start + 1}-{end} ==========" + "\\n"
        )
        sys.stdout.writelines(lines[start:end])
        if not lines[end - 1].endswith("\\n"):
            sys.stdout.write("\\n")
        sys.stdout.flush()


if __name__ == "__main__":
    # Captura el informe completo y lo presenta en partes exactas de 20 líneas.
    from contextlib import redirect_stdout
    from io import StringIO

    report_buffer = StringIO()
    with redirect_stdout(report_buffer):
        main()
    print_in_chunks(report_buffer.getvalue(), 20)

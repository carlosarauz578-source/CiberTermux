# TH-014 — Hidden in the Strings

## Challenge description

During an incident response at a distribution company in Heredia, the team found a Linux program named `cadenas`. The administrator described it as an internal inventory tool, but nobody remembered installing it.

A junior analyst ran `strings` against the binary and found only filler messages and an obviously fake flag. The program asks for a key, so the senior analyst suspects that the key is stored somewhere in the file—but perhaps not in the representation that `strings` searches by default.

**Mission:** find the key hidden among the binary's strings. You do not need to execute the program. Inspect its contents, but do not assume all text is stored in the same encoding.

## Technical details

- **Category:** PWN — static binary analysis / basic reverse engineering
- **Artifact:** `cadenas` (ELF 64-bit, Linux)
- **Technique:** UTF-16LE wide-string extraction
- **Execution:** not required; static analysis only

## Solution

A default ASCII-oriented strings scan reveals decoys, including:

- `clave_admin=hunter2 (mentira)`
- `FLAG{esto_no_es_lo_que_buscas}`

The key clue is that the relevant text is stored as UTF-16 little-endian (wide characters). Extracting those strings reveals the actual flag.

Run:

```bash
strings -el cadenas
```

The `-e l` option tells `strings` to search for 16-bit little-endian character sequences.

## Flag

```text
TH{las_cadenas_anchas_se_esconden_16}
```

## Security takeaway

A default ASCII strings scan is not a complete static-analysis technique. Inspect alternate character encodings and wide strings when investigating unfamiliar binaries. Do not execute an unknown artifact merely to discover what text it contains.

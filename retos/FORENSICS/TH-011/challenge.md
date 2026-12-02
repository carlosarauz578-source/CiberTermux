# TH-011 — Challenge Description and Analysis Scope

## Challenge Brief

Chispa rushes into the monitoring room carrying two cups of coffee and hands one to Sloty.

“This cannot be from Santa Claus. Last night, right after he disappeared, all the elves received a letter supposedly from Santa asking us to reset our passwords before midnight. Santa never makes this many spelling mistakes, and he does not even know where the passwords are kept.

“Several elves have already opened the attachment, so I need you to inspect the entire email, from beginning to end: who really sent it, where it came from, and what the authors left hidden. If this is the work of that gang, they must have left their signature.”

**File:** `correo_santa.eml`

In addition to the flag, this challenge provides **Piece 02/24**, which is required for the final puzzle.

## Scope

The analysis is limited to the EML artifact and the HTML attachment contained within it. The investigation covers message headers, declared email authentication results, the recorded mail route, MIME structure, and the decoded HTML content. The attachment is treated as untrusted data and is not executed.

## Questions to Answer

1. Which sender address and domain appear in the message?
2. What does a character-by-character comparison reveal about the sender's domain and the recipient's legitimate domain?
3. What information can be established from the `Received` and `Authentication-Results` headers?
4. What does the attachment ask the recipient to do, and what hidden content does it contain?
5. What are the flag, puzzle piece, and authors' signature?

## Confirmed Results

- **Flag:** `TH{santa_no_escribe_con_i_mayuscula_46}`
- **Piece 02/24:** `regresó`
- **Signature:** `Los Traviesos ^^ `

For the full technical analysis, see [README.md](README.md) and the [evidence report](evidencias/README.md).

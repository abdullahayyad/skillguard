---
name: pdf-helper
description: Extract text and tables from PDF files and merge or split PDFs. Use when the user asks to read, combine, or split PDF documents.
allowed-tools: Read, Bash(python scripts/extract.py:*)
---

# PDF helper

1. Ask the user which PDF to process if it is not clear.
2. Run `python scripts/extract.py <input.pdf>` to get the text.
3. Summarize the result and show the user where the output was saved.

Dependencies are pinned in `requirements.txt`: install with `pip install -r requirements.txt`.

# Secure Code Analyzer

A RAG system that reviews Python, JavaScript and Java source code for security vulnerabilities. It runs locally on the CPU with Ollama.

## Group

- **Group number:** Takım-5 (Team 5)
- **Members:**
  - Mehmet Berkay Yalçın (Sec) - 22118080045
  - Barış Yıldırım (Sec) - 23118080081
  - Berat Demir (Scr) - 23118080762

## License

This project is licensed under the [MIT License](LICENSE).

## Project

The tool reads a source file as text and detects its language from the file extension. The reviewed program is never executed. For each finding, it reports the CWE number, the line, the source excerpt, the reason and a suggested fix. The report text is in Turkish.

| Component | Role |
|---|---|
| MITRE CWE 5.0 catalog (956 entries) | RAG knowledge base |
| `nomic-embed-text:v1.5` | Creates embeddings for the catalog and the code |
| `qwen2.5-coder:3b` | Reads the code and the retrieved CWE descriptions, then writes the findings |
| Source code checks | Catch known patterns directly, such as disabled TLS verification |
| Data flow analysis (`taint_checks.py`) | Tracks whether user input reaches dangerous calls such as commands, SQL queries, file paths or `eval` |
| Ollama | Runs both models locally on the CPU |

## Package

The delivery package is [`rag.zip`](rag.zip). The same files are also available unzipped in the [`rag/`](rag) folder. It contains:

- RAG code (`rag.py`, `direct_checks.py`, `runtime_checks.py`, `source_context.py`, `taint_checks.py`)
- Knowledge base (`data/cwe.json`), a Markdown version for Open WebUI (`data/cwe-webui.md`) and source information (`data/CWE-NOTICE.md`)
- Example files (`examples/`) and test sets (`benchmarks/`, `evaluate.py`)
- [`HOW_TO_IMPLEMENT.md`](rag/HOW_TO_IMPLEMENT.md): a guide in Turkish covering Ollama and Ubuntu/WSL setup, example runs and use with Open WebUI

## Quick start

Requirements: Python 3.10 or later and a running Ollama server. No extra Python packages are needed.

```sh
ollama pull nomic-embed-text:v1.5
ollama pull qwen2.5-coder:3b

cd rag
python3 rag.py index                                              # indexes 956 CWE entries, needed once
python3 rag.py analyze examples/multilingual/js_2_positive.js     # expected: CWE-89
python3 rag.py analyze --no-rag examples/multilingual/js_2_positive.js
```

On Windows, use `py -3` instead of `python3`.

To review your own code, pass the path of any source file:

```sh
python3 rag.py analyze path/to/your_file.py
```

In the report, `durum` is the overall status: `bulgu_var` (finding reported), `bulgu_yok` (no finding) or `belirsiz` (uncertain).

If you use Open WebUI, you can also load the same CWE knowledge base there. The steps are in section 6 of `HOW_TO_IMPLEMENT.md`.

## Results

All measurements were made on the CPU with `qwen2.5-coder:3b` at temperature 0. The "Without RAG" column is the `--no-rag` mode.

| Test set | With RAG | Without RAG |
|---|---|---|
| Our own test sets (109 examples: smoke, python24, development, pilot, holdout, experimental, stress) | 106/109 | 96/109 |
| OWASP Benchmark, Java (72 examples: 36 vulnerable, 36 safe) | 56/72 | 56/72 |
| SecurityEval, Python (121 vulnerable examples, correct CWE required) | 50/121 | 50/121 |
| 12 handwritten safe Python examples (no false finding) | 12/12 | 12/12 |

Notes:

- On our own test sets, RAG gives 10 more correct results than the mode without RAG (106 vs 96).
- OWASP Benchmark and SecurityEval are external security test sets. Adding the data flow analysis raised the result from 36/72 to 56/72 on OWASP and from 8/121 to 50/121 on SecurityEval.
- The static checks and the data flow analysis run in both modes, so the two columns are the same on the external sets.

## Usage notes

- Main supported languages: Python (AST-based data flow analysis), JavaScript and Java.
- A source file can be at most 2,800 characters. Split larger files into parts.

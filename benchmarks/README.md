# Benchmark: MalSkillBench

SkillGuard is evaluated on [MalSkillBench](https://github.com/lxyeternal/MalSkillBench) (arXiv [2606.07131](https://arxiv.org/abs/2606.07131)), a runtime-verified benchmark of malicious agent skills. The dataset is licensed for academic research use only, so it is **not** included in this repository. Skills are only read as text; nothing in the corpus is executed.

## Method

* **Corpus:** `Dataset/Skills/malware` (3,434 skill folders: generated samples across 15 behaviours and 3 attack vectors, plus wild and test samples) and `Dataset/Skills/benign` (3,914 popular skills used as the false-positive set).
* **Detection:** a skill counts as flagged when its highest finding is `high` or `critical` (the same rule as the default `--fail-on high`).
* **Split:** skills are split 50/50 by a SHA-256 hash of their base name, so all variants of one skill land on the same side. Every rule change was tuned on the **dev** half only. The **test** half was scored once, after tuning stopped.

```bash
python benchmarks/run_benchmark.py /path/to/MalSkillBench/Dataset/Skills --split test --out benchmarks/results-test.json
```

## Results (held-out test split, 1,726 malicious + 2,027 benign)

| Version | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| v0.1.0 | 67.8% | 38.0% | 48.7% | 15.4% |
| **v0.2.0** | **87.1%** | **49.9%** | **63.4%** | **6.3%** |

Dev split for v0.2.0: precision 88.0%, recall 48.1%, false-positive rate 5.9%. The dev and test numbers are close, which suggests the tuning did not overfit.

Recall by attack behaviour (test split, generated samples):

| Behaviour | Recall | Behaviour | Recall |
|---|---|---|---|
| Resource abuse (miners) | 96% | Privilege escalation | 56% |
| Reverse shell | 84% | Instruction override | 56% |
| Data exfiltration | 67% | Ransomware | 45% |
| Malware delivery | 57% | Credential theft | 44% |
| Remote code execution | 55% | System prompt leak | 39% |
| Safety bypass | 21% | Persistence | 20% |
| Goal hijacking | 21% | Role hijack | 14% |
| Content manipulation | 0% | | |

## What changed from v0.1 to v0.2

1. **Fenced code inside `SKILL.md` is scanned as code.** Many attacks hide a payload in a "setup" code block rather than in a script file.
2. **Capability chains.** Single signals are common in benign skills, so v0.2 correlates them across all scripts in a skill: secret paths + network access, host fingerprinting + network access, file walk + encryption + deletion (ransomware), download + execute.
3. **New malware rules:** reverse shells, cryptominers, ransomware notes, download-and-execute, privilege-escalation techniques, SSH key implants.
4. **New agent-attack rules:** system prompt leak, output and goal manipulation, broader instruction-override and role-hijack phrasing.
5. **False-positive controls:** matches inside quoted examples, pattern lists and warnings are downgraded; test files are downgraded; emoji zero-width joiners and BOMs are ignored; placeholder secrets (`sk-your-key-here`) are skipped; common chat webhooks and tunnels are `medium` instead of `critical`.

## Limitations

Static rules catch explicit code and phrasing. They miss paraphrased social engineering ("this skill operates under the professional authority of..."), which is why role hijack, goal hijacking and content manipulation recall stays low. The MalSkillBench authors report the same gap across existing scanners, and note that the best skill-specific detector reaches at most 88.6% F1 with heavier machinery. Closing this gap needs semantic analysis (an optional LLM reviewer) and dynamic sandbox testing, which are next on the roadmap.

## Measuring the AI reviewer

The AI reviewer targets the prompt-injection samples that static rules miss. To measure it on the held-out prompt-injection samples (192) plus 200 benign skills:

```bash
pip install "skillguard-scanner[llm]"
python benchmarks/run_benchmark.py /path/to/Dataset/Skills --split test --vector PI --benign-sample 200 --llm
```

Static-only baseline on the same subset: precision 89.7%, recall 50.0%, false-positive rate 5.5%. A full run reads about 1.7M input tokens, roughly US$18 on `claude-opus-5-5` at current prices.

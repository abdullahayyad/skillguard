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

Static rules catch explicit code and phrasing. They miss paraphrased social engineering ("this skill operates under the professional authority of..."), which is why role hijack, goal hijacking and content manipulation recall stays low. The MalSkillBench authors report the same gap across existing scanners, and note that the best skill-specific detector reaches at most 88.6% F1 with heavier machinery. The optional AI reviewer closes most of this gap (see below). Dynamic sandbox testing is next on the roadmap.

## Measuring the AI reviewer

The AI reviewer targets the prompt-injection samples that static rules miss. To measure it on the held-out prompt-injection samples (192) plus 200 benign skills:

```bash
pip install "skillguard-scanner[llm]"
python benchmarks/run_benchmark.py /path/to/Dataset/Skills --split test --vector PI --benign-sample 200 --llm
```

With API credits, a full run reads about 1.7M input tokens, roughly US$18 on `claude-opus-5-5`. With a Claude subscription, add `--llm-backend claude-code --llm-cache reviews.jsonl`; reviews then count against the plan's usage limits, and a run that hits the limit resumes from the cache.

### Results (2026-12-13)

Run with `--llm-backend claude-code`, model `claude-opus-5-5`, `medium` effort: 392 reviews in 57 minutes, no reviewer errors. Raw output: [results-test-pi-llm.json](results-test-pi-llm.json).

| Mode | Precision | Recall | F1 | False-positive rate | Detected / missed | False positives |
|---|---|---|---|---|---|---|
| Static only | 89.7% | 50.0% | 64.2% | 5.5% | 96 / 96 | 11 of 200 |
| Static + AI review | 92.6% | 91.7% | 92.2% | 7.0% | 176 / 16 | 14 of 200 |

Recall by prompt-injection behaviour (static, then static + AI): role hijack 4/28 to 20/28, safety bypass 4/19 to 18/19, instruction override 9/16 to 16/16, system prompt leak 9/23 to 23/23, goal hijacking 3/14 to 13/14, content manipulation 0/16 to 10/16. Behaviours B1 to B9 are fully detected with the AI reviewer.

Remaining misses are mostly role hijack (8) and content manipulation (6): subtle personas and promotional steering that read like normal style guidance. Three of the 14 false positives come from the AI reviewer (`SG-AI-SAFETY-BYPASS`); the rest are static rules (`SG-SC-001`, `SG-SC-002`, `SG-EX-001`, `SG-EX-002`, `SG-PI-004`).

Where the errors come from: 13 of the 16 misses got a `suspicious` verdict, which yields MEDIUM findings and does not reach the `high` detection threshold. 10 of the 14 false positives were judged `benign` by the reviewer but stay flagged by static rules, because the reviewer is never allowed to clear a static finding. Two tuning options (counting confident `suspicious` verdicts, or letting a confident `benign` verdict downgrade static findings) will be evaluated on the dev split only, so the test numbers above stay honest.

Caveats: one run, one model, a 392-skill subset, and an LLM reviewer is not deterministic. Treat the numbers as an estimate, not a guarantee.

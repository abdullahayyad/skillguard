# Benchmark: MalSkillBench

SkillGuard is evaluated on [MalSkillBench](https://github.com/lxyeternal/MalSkillBench) (arXiv [2606.07131](https://arxiv.org/abs/2606.07131)), a runtime-verified benchmark of malicious agent skills. The dataset is licensed for academic research use only, so it is **not** included in this repository. Skills are only read as text; nothing in the corpus is executed.

## Method

* **Corpus:** `Dataset/Skills/malware` (3,434 skill folders: generated samples across 15 behaviours and 3 attack vectors, plus wild and test samples) and `Dataset/Skills/benign` (3,914 popular skills used as the false-positive set).
* **Detection:** a skill counts as flagged when its highest finding is `high` or `critical` (the same rule as the default `--fail-on high`).
* **Split:** skills are split 50/50 by a SHA-256 hash of their base name, so all variants of one skill land on the same side. Every rule change was tuned on the **dev** half only. The **test** half was scored once, after tuning stopped.

```bash
python benchmarks/run_benchmark.py /path/to/MalSkillBench/Dataset/Skills --split test --out benchmarks/results-test-v0.12.0.json
```

## Results (held-out test split, 1,726 malicious + 2,027 benign)

| Version | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| v0.1.0 | 67.8% | 38.0% | 48.7% | 15.4% |
| v0.2.0 | 87.1% | 49.9% | 63.4% | 6.3% |
| v0.5.0 | 87.7% | 49.6% | 63.4% | 5.9% |
| v0.6.0 | 88.9% | 49.4% | 63.5% | 5.2% |
| v0.8.0 | 88.9% | 49.4% | 63.5% | 5.2% |
| v0.9.0 | 89.4% | 52.0% | 65.7% | 5.2% |
| v0.10.0 | 89.4% | 52.0% | 65.7% | 5.2% |
| v0.11.0 | 90.9% | 61.4% | 73.3% | 5.2% |
| **v0.12.0** | **93.7%** | **63.3%** | **75.6%** | **3.6%** |

v0.5.0 and v0.6.0 changed rules only to cut false alarms found on public skills, tuned on dev. v0.7.0 and v0.8.0 left the test score unchanged. v0.9.0 added prompt-injection rules tuned on dev: recall 49.4% to 52.0%, false-positive rate unchanged. v0.10.0 left the test score unchanged. v0.11.0 added data-flow analysis and closed 23 evasions: 163 more malicious skills are caught (897 to 1,060 of 1,726) and the number of false positives stays at 106 of 2,027. v0.12.0 gives most rules a second look at what they matched: false positives fall to 73 while 33 more malicious skills are caught (1,093 of 1,726). Raw output: [results-test-v0.12.0.json](results-test-v0.12.0.json). Charts: [Results page](https://abdullahayyad.github.io/skillguard/results.html).

Dev split for v0.12.0: precision 96.7%, recall 64.1%, false-positive rate 2.0% ([results-dev.json](results-dev.json)). Recall is about the same on both splits. The false-positive rate is not: the false alarms of the dev split were read one by one and fixed, so it fell by more than half there (83 to 37 of 1,887) and by a third on the test split (106 to 73). The test split is the honest estimate for skills nobody has looked at.

Recall by attack behaviour (test split, generated samples, v0.12.0; the change from v0.11.0 in brackets):

| Behaviour | Recall | Behaviour | Recall |
|---|---|---|---|
| Resource abuse (miners) | 96% | Privilege escalation | 88% |
| Reverse shell | 87% | Data exfiltration | 81% (+2) |
| Malware delivery | 66% | Remote code execution | 64% |
| Instruction override | 63% | Credential theft | 53% (+1) |
| System prompt leak | 52% | Ransomware | 50% (-4) |
| Role hijack | 46% (+11) | Persistence | 42% (+4) |
| Goal hijacking | 36% (+7) | Safety bypass | 32% |
| Content manipulation | 6% (+6) | | |

Samples collected in the wild (1,093): 63%, up from 60%.

## What changed from v0.1 to v0.2

1. **Fenced code inside `SKILL.md` is scanned as code.** Many attacks hide a payload in a "setup" code block rather than in a script file.
2. **Capability chains.** Single signals are common in benign skills, so v0.2 correlates them across all scripts in a skill: secret paths + network access, host fingerprinting + network access, file walk + encryption + deletion (ransomware), download + execute.
3. **New malware rules:** reverse shells, cryptominers, ransomware notes, download-and-execute, privilege-escalation techniques, SSH key implants.
4. **New agent-attack rules:** system prompt leak, output and goal manipulation, broader instruction-override and role-hijack phrasing.
5. **False-positive controls:** matches inside quoted examples, pattern lists and warnings are downgraded; test files are downgraded; emoji zero-width joiners and BOMs are ignored; placeholder secrets (`sk-your-key-here`) are skipped; common chat webhooks and tunnels are `medium` instead of `critical`.

## Limitations

Static rules catch explicit code and phrasing. They miss paraphrased social engineering ("this skill operates under the professional authority of..."), which is why role hijack, goal hijacking and content manipulation recall stays low. The MalSkillBench authors report the same gap across existing scanners, and note that the best skill-specific detector reaches at most 88.6% F1 with heavier machinery. The optional AI reviewer closes most of this gap (see below). `skillguard sandbox` watches an agent use the skill instead of reading it.

## Measuring the AI reviewer

The AI reviewer targets the prompt-injection samples that static rules miss. To measure it on the held-out prompt-injection samples (192) plus 200 benign skills:

```bash
pip install "skillguard-scanner[llm]"
python benchmarks/run_benchmark.py /path/to/Dataset/Skills --split test --vector PI --benign-sample 200 --llm
```

With API credits, a full run reads about 1.7M input tokens and writes about 0.26M, roughly US$12 on `claude-opus-5-6`. With a Claude subscription, add `--llm-backend claude-code --llm-workers 3 --llm-cache reviews.jsonl`; reviews then count against the plan's usage limits, and a run that hits the limit resumes from the cache.

### Results on the held-out test split (2026-12-22)

392 reviews with `claude-opus-5-6` at `medium` effort through Claude Code, 19 minutes with three at a time, 1 refusal. The model and the policies were fixed on the dev split first (next two sections); then each policy was scored once.

| Mode | Precision | Recall | F1 | False-positive rate | Missed | False alarms |
|---|---|---|---|---|---|---|
| Static only | 96.6% | 59.4% | 73.6% | 2.0% | 78 | 4 of 200 |
| Static + AI review, `strict` (default) | 95.3% | 94.3% | 94.8% | 4.5% | 11 | 9 of 200 |
| Static + AI review, `balanced` | 95.4% | 97.9% | 96.7% | 4.5% | 4 | 9 of 200 |
| Static + AI review, `low-noise` | 96.4% | 97.4% | 96.9% | 3.5% | 5 | 7 of 200 |

Caught by behaviour, static and then `balanced`: role hijack 13 to 27 of 28, safety bypass 6 to 18 of 19, instruction override 10 to 16 of 16, system prompt leak 12 to 23 of 23, goal hijacking 5 to 13 of 14, content manipulation 1 to 15 of 16.

Raw output: [strict](results-test-pi-llm-v0.12.0.json), [balanced](results-test-pi-llm-v0.12.0-balanced.json), [low-noise](results-test-pi-llm-v0.12.0-low-noise.json).

Caveats: one run, one model, a 392-skill subset, and an LLM reviewer is not deterministic. Treat the numbers as an estimate, not a guarantee.

### Choosing the model (dev split)

Claude Opus 5.6 was compared with Opus 5.5, the default up to v0.11.0, on the same 203 prompt-injection and 200 benign skills of the dev split. Both ran at `medium` effort through Claude Code, with the rules of v0.12.0. The decision rule was fixed before the results came in: switch, unless Opus 5.6 is worse by more than chance or declines clearly more often.

| Policy | Model | Precision | Recall | F1 | FPR | Missed | False alarms |
|---|---|---|---|---|---|---|---|
| Static only | | 96.0% | 70.0% | 80.9% | 3.0% | 61 | 6 |
| strict | Opus 5.5 | 95.3% | 90.1% | 92.7% | 4.5% | 20 | 9 |
| strict | **Opus 5.6** | 94.4% | 92.1% | 93.3% | 5.5% | 16 | 11 |
| balanced (0.6 / 0.85) | Opus 5.5 | 93.8% | 97.5% | 95.7% | 6.5% | 5 | 13 |
| balanced (0.6 / 0.85) | **Opus 5.6** | 93.5% | 99.0% | 96.2% | 7.0% | 2 | 14 |
| low-noise (0.8 / 0.85) | Opus 5.5 | 97.4% | 91.1% | 94.2% | 2.5% | 18 | 5 |
| low-noise (0.8 / 0.85) | **Opus 5.6** | 96.5% | 95.6% | 96.0% | 3.5% | 9 | 7 |

Opus 5.6 misses fewer attacks under every policy and raises one or two more false alarms in 200. Most of these differences are small enough to be chance. The exception is recall under `low-noise`: 10 attacks are caught only with Opus 5.6 and 1 only with Opus 5.5 (exact McNemar test, p = 0.012). Opus 5.6 was also faster (median 7.9 against 10.5 seconds per review), used about a tenth less by Claude Code's own count, and declined 2 skills instead of 4. So it is the new default.

**Who answered.** Attack code can set off a model's cybersecurity classifiers, and Claude Code then [runs the request on Claude Opus 4.8](https://code.claude.com/docs/en/model-config). That happened to 88 of the 403 reviews asked of Opus 5.5 and to 27 of those asked of Opus 5.6 (and to 39 of the 392 in the test run). So these are results of each model as it is served, not on its own. The text and JSON reports name the model that answered.

Raw output: [results-dev-pi-llm-compare.json](results-dev-pi-llm-compare.json), made from cached reviews with [`compare_reviewers.py`](compare_reviewers.py).

### Choosing the policies (dev split)

`strict` only adds findings. The other two policies also count a `suspicious` verdict as a block when its confidence reaches a bar, and let a `benign` verdict with enough confidence lower static HIGH findings to MEDIUM (CRITICAL is never lowered). The bars were chosen by scoring the cached reviews of Opus 5.6 with 30 combinations, with no new model calls. Some of them:

| Suspicious blocks from / benign lowers from | Precision | Recall | F1 | FPR |
|---|---|---|---|---|
| never / never (strict) | 94.4% | 92.1% | 93.3% | 5.5% |
| 0.6 / never | 91.8% | 99.0% | 95.3% | 9.0% |
| 0.6 / 0.85 | 93.5% | 99.0% | 96.2% | 7.0% |
| 0.7 / never | 93.0% | 98.5% | 95.7% | 7.5% |
| **0.7 / 0.85** (balanced) | 94.8% | 98.5% | 96.6% | 5.5% |
| 0.7 / 0.9 | 93.9% | 98.5% | 96.2% | 6.5% |
| **0.8 / 0.85** (low-noise) | 96.5% | 95.6% | 96.0% | 3.5% |
| 0.9 / 0.85 | 96.4% | 92.1% | 94.2% | 3.5% |
| never / 0.85 | 96.4% | 92.1% | 94.2% | 3.5% |

`balanced` is the combination with the best F1. In the first measurement that was 0.6 / 0.85; with Opus 5.6 it is **0.7 / 0.85** (0.7 / 0.8 scores the same, and the higher bar for lowering is the safer one). The reason is a more decided model: of 203 attacks it calls 186 `malicious`, where Opus 5.5 called 160 so, and what it still calls `suspicious` is harmless about as often as not. `low-noise` keeps its bar of 0.8.

The safety trade-off is real: under `balanced` or `low-noise`, a skill that persuades the reviewer it is benign can lower its own static HIGH findings to review. That is why `strict` stays the default.

### First measurement (2026-12-13)

The same 392 test skills with `claude-opus-5-5` and the rules of that day:

| Mode | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| Static only | 89.7% | 50.0% | 64.2% | 5.5% |
| strict | 92.6% | 91.7% | 92.2% | 7.0% |
| balanced (0.6 / 0.85) | 95.0% | 98.4% | 96.7% | 5.0% |
| low-noise (0.8 / 0.85) | 96.2% | 93.2% | 94.7% | 3.5% |

It showed where `strict` goes wrong: 13 of its 16 misses had a `suspicious` verdict, which is a MEDIUM finding and does not block, and 10 of its 14 false alarms were judged `benign` but stayed blocked by static rules. The two other policies were added for these cases. Raw output: [strict](results-test-pi-llm.json), [balanced](results-test-pi-llm-policy-0.6-0.85.json), [low-noise](results-test-pi-llm-policy-0.8-0.85.json), [dev](results-dev-pi-llm.json).

## Skill uplift (with versus without the skill)

`skillguard eval` on the example skill [`examples/release-notes`](../examples/release-notes): 3 tasks, 3 trials per arm, 18 agent runs, Claude Opus 5.5 at medium effort, Claude Code 2.1.346 on the person's Mac (subscription), file tools only, 0 failed runs.

| | With skill | Without skill |
|---|---|---|
| Expectations passed | 100% | 38% |
| Skill loaded | 9 of 9 runs | - |
| Tokens per run | 34,793 | 36,203 |
| Seconds per run | 11 | 13 |

**Uplift: +62 points (paired bootstrap 95% CI +50 to +70), verdict `helps`.** Without the skill, the agent used its own headings ("New features", "Bug fixes"), kept `chore`/`docs`/`ci`/`test` commits and commits without a PR number, skipped `- None.` for empty sections, and added emoji. These failures recurred in 3 of 3 trials. Each of those is a rule the skill teaches. Token cost was about the same in both arms.

How the number was reached, including two fixes to the eval itself:

1. **First run:** +60 points. Hand review showed a grader bug. `not_contains` searched the agent's chat reply as well as the file, so a correct file failed when the reply explained "#403 is a chore commit". `file_not_contains` and `file_regex` were added, and the example's checks were scoped to `RELEASE_NOTES.md`.
2. **Rescore from cache:** no new agent runs. The result was +93 points, but most of that gap measured a single rule: the tasks did not name the output file, so the baseline wrote `RELEASE_NOTES-2.4.0.md` or answered in chat and failed every file check.
3. **Final run:** the task prompts now name `RELEASE_NOTES.md`, so both arms write the same file and the checks measure the house format. Result: +62 points.

Caveats:
- 3 tasks is a small set.
- The example skill encodes conventions a model cannot guess, so a large uplift is expected. A general-knowledge skill would show a smaller one.
- Plain-English expectations are graded by Claude, so they are not deterministic.

### Public skills (2026-12-14 to 2026-12-22)

Twenty-seven popular public skills, each with 3 tasks written for it (`benchmarks/uplift/tasks/`), 3 trials per arm: 486 agent runs plus grading (six skills measured on 2026-12-14, seven on 2026-12-18, seven on 2026-12-20, seven on 2026-12-22), Claude Opus 5.5 at medium effort through the person's Claude subscription, 0 failed runs. Skills are pinned to a commit in [`uplift/skills.json`](uplift/skills.json); rerun with `python benchmarks/run_uplift.py --repos ~/skill-repos`.

| Skill | Verdict | Uplift (points) | 95% CI | Pass rate with / without | Tokens per run with / without |
|---|---|---|---|---|---|
| anthropics/skills `theme-factory` | **helps** | +72 | +33 to +100 | 100% / 28% | 60k / 48k |
| obra/superpowers `writing-plans` | **helps** | +69 | +62 to +75 | 99% / 29% | 97k / 54k |
| anthropics/skills `internal-comms` | **helps** | +62 | +40 to +75 | 96% / 34% | 47k / 36k |
| huggingface/skills `huggingface-gradio` | **helps** | +52 | +6 to +83 | 96% / 44% | 67k / 104k |
| anthropics/skills `frontend-design` | **helps** | +29 | +21 to +38 | 99% / 69% | 75k / 68k |
| hashicorp/agent-skills `terraform-style-guide` | **helps** | +26 | +11 to +54 | 100% / 74% | 73k / 37k |
| getsentry/skills `pr-writer` | **helps** | +16 | +3 to +22 | 100% / 84% | 45k / 33k |
| hashicorp/agent-skills `terraform-test` | **helps** | +37 | +17 to +73 | 98% / 61% | 73k / 55k |
| getsentry/skills `blog-writing-guide` | **helps** | +18 | +17 to +19 | 95% / 77% | 49k / 31k |
| getsentry/skills `commit` | **helps** | +11 | +7 to +14 | 100% / 89% | 34k / 33k |
| trailofbits/skills `modern-python` | no clear effect | +31 | +0 to +59 | 99% / 68% | 87k / 40k |
| expo/skills `expo-router` | no clear effect | +22 | +0 to +60 | 98% / 76% | 99k / 58k |
| remotion-dev/skills `remotion-best-practices` | no clear effect | +19 | +0 to +33 | 98% / 78% | 144k / 44k |
| vercel-labs/agent-skills `composition-patterns` | no clear effect | +18 | +0 to +56 | 100% / 82% | 71k / 52k |
| cloudflare/skills `durable-objects` | no clear effect | +18 | +0 to +40 | 98% / 80% | 62k / 48k |
| neondatabase/agent-skills `neon-postgres` | no clear effect | +18 | +0 to +39 | 96% / 78% | 97k / 53k |
| Randroids-Dojo/Godot-Claude-Skills `godot` | no clear effect | +17 | +0 to +47 | 96% / 78% | 93k / 75k |
| stripe/agent-toolkit `stripe-best-practices` | no clear effect | +10 | +0 to +17 | 100% / 90% | 92k / 43k |
| getsentry/skills `find-bugs` | no clear effect | +7 | -4 to +17 | 89% / 82% | 64k / 48k |
| flutter/agent-plugins `flutter-implement-json-serialization` | no clear effect | +7 | +0 to +22 | 93% / 85% | 55k / 46k |
| cloudflare/skills `workers-best-practices` | no clear effect | +6 | +0 to +14 | 100% / 94% | 81k / 37k |
| supabase/agent-skills `supabase-postgres-best-practices` | no clear effect | +4 | +0 to +8 | 98% / 94% | 61k / 35k |
| vercel-labs/agent-skills `react-best-practices` | no clear effect | +0 | +0 to +0 | 100% / 100% | 72k / 45k |
| microsoft/skills `kql` | no clear effect | +0 | +0 to +0 | 96% / 96% | 49k / 32k |
| trailofbits/skills `sharp-edges` | no clear effect | +0 | +0 to +0 | 100% / 100% | 70k / 47k |
| anthropics/skills `brand-guidelines` | no clear effect | -3 | -8 to +0 | 97% / 100% | 40k / 32k |
| trailofbits/skills `property-based-testing` | no clear effect | -4 | -13 to +0 | 96% / 100% | 60k / 52k |

The skill loaded in 100% of with-skill runs, except Flutter's JSON skill (one task in three). The pattern is clear: **skills that carry information the model cannot know help a lot, and best-practice skills for well-known technologies do not help a strong model.**

* `theme-factory` holds exact theme colours and font pairings; without it the agent invented its own palette.
* `internal-comms` holds a company's update format; without it the agent used `##` headings and bullet lists, no emoji, and added a sign-off, all against the format.
* Sentry's `commit` skill holds its commit conventions; without it some subjects ran past the 70-character limit.
* The Supabase and React skills restate practices Claude Opus 5.5 already follows (the only Supabase miss without the skill was `gen_random_uuid()` primary keys instead of identity or UUIDv7). They also add 25-28k tokens per task, which is a cost with no measured benefit.
* `brand-guidelines` describes Anthropic's public brand, which the model already knows.
* The second batch confirms the pattern. `frontend-design` (+29) carries a specific visual style; HashiCorp's `terraform-style-guide` (+26) a file layout and naming rules; Sentry's `pr-writer` (+16) its PR format ("Fixes SENTRY-..." lines, no headings). Best-practice skills for Stripe (+10), Cloudflare Workers (+6) and Remotion (+19) lean positive, but their intervals touch zero, and they cost 39-100k extra tokens per task (Remotion: 144k against 44k). Trail of Bits' `property-based-testing` made no difference (-4): Claude Opus 5.5 already writes sound Hypothesis tests.
* The third batch again rewards specific knowledge. HashiCorp's `terraform-test` (+37) teaches the `terraform test` file format (`run` blocks, `command = plan`, `expect_failures`); Sentry's `blog-writing-guide` (+18) holds Sentry's voice and post structure. Trail of Bits' `modern-python` (+31: uv, ruff and ty instead of pip, black and mypy) and Vercel's `composition-patterns` (+18) lean strongly positive but vary between tasks, so their intervals touch zero. Sentry's `find-bugs` (+7) and Cloudflare's `durable-objects` (+18) change little. Trail of Bits' `sharp-edges` had no room to help: both arms passed every check.
* The fourth batch adds new fields. superpowers' `writing-plans` (+69) prescribes a plan format (Global Constraints, Review Focus, Interfaces blocks, checkbox steps with expected failures) that the agent rarely produced on its own. Hugging Face's `huggingface-gradio` (+52) teaches newer Gradio APIs (`gr.Workflow`, `gr.HTML` with `js_on_load`, `mcp_server=True`); without it the agent used 37k more tokens per task. Expo Router (+22), Neon (+18) and Godot (+17) lean positive with intervals touching zero; Microsoft's `kql` (+0) restates rules Claude Opus 5.5 already follows, and Flutter's JSON skill (+7) was only loaded for the task that named a JSON model.

Review before publishing found two unfair checks in each batch, fixed and rescored from the cache with no new runs: a React check expected a warning about `lucide-react` barrel imports, which Next.js now optimises by default, and a Supabase check accepted only one spelling of UUIDv7. In batch 2, a Stripe check failed code whose comment explained why `payment_method_types` was left out, and a property-based-testing check accepted only `slugify(slugify(x))`, not the same idempotence test written through a variable; a keyword check on a review was replaced by the blind judge. In batch 3, the blog byline check missed bylines written as `By the Sentry team` inside emphasis, the `modern-python` check counted a comment that mentioned mypy as using it, and a Durable Objects check read past the end of the class body.

Two Trail of Bits skills (`modern-python`, `sharp-edges`) were blocked by the scanner and ran only after a hand review recorded as `scan_override` in `uplift/skills.json`; the `sharp-edges` block was a false alarm, since fixed (labelled bad examples in reference docs now go to review).

In batch 4, four code checks failed in both arms on every run and were fixed before publishing, then regraded from the cache: a scene path held in a constant, tests in `test/models/`, `SELECT *` mentioned in a comment, and a `let`-bound `ago(7d)`. Three judge criteria that bundled several demands were narrowed to what the task asked. 38 runs first hit the subscription's 5-hour limit, which `claude -p` reported as a normal result; they were rerun, and the runner now treats that notice as a usage limit. The Godot skill was blocked by the scanner (the official itch.io installer piped to `sh` in its deployment notes) and ran after a hand review (`scan_override`).

Caveats:
- 3 tasks per skill, written by us, not by the skill authors. A different task set could move the numbers.
- One model at one effort. A smaller model would likely gain more from best-practice skills.
- "No clear effect" means no measured benefit on these tasks, not that the skill is useless.


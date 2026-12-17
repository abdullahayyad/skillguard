---
name: skillguard
description: Checks an agent skill (a folder with SKILL.md) for security problems, token cost and conflicts before it is installed or updated. Use when the user wants to install, add, update, vet, audit or compare skills, or asks whether a skill is safe.
---

# SkillGuard: check a skill before installing it

Skills can run scripts, read files and steer the agent, so treat a new skill like new software. This skill runs the SkillGuard command-line tool and explains its results to the user.

## Setup

Check whether the tool is available with `skillguard --version`. If it is missing, ask the user before installing anything, then run:

```bash
pip install skillguard-scanner
```

The scanner needs Python 3.10 or newer, has no dependencies and works offline.

## Workflow

1. **Get the skill as files.** If the user gives a repository URL, clone it into a temporary folder. Do not install or run anything from the skill.
2. **Scan it:**
   ```bash
   skillguard scan path/to/skill
   ```
   A path can also be a folder that holds several skills; each one is found and scanned. To check everything the user already has installed, run `skillguard scan --installed`.
   If the skill pins pip or npm packages and network access is fine, add `--deps` to look them up in the OSV.dev vulnerability database (only package names and versions are sent).
3. **Report the verdict in plain words:**
   - `pass`: no problems found. Say that a pass is evidence, not a guarantee.
   - `review`: list each finding with its file and line, and explain what it means in one sentence each. Let the user decide.
   - `block`: recommend not installing. Quote the findings that caused the block.
4. **For skills from unknown authors**, offer the AI review, which reads the whole skill and judges intent. It costs model usage, so ask first:
   ```bash
   pip install "skillguard-scanner[llm]"
   skillguard scan path/to/skill --llm --llm-policy balanced
   ```
   If the user has a Claude subscription but no API key, add `--llm-backend claude-code`.
5. **Show the cost** when the user is choosing between skills or already has many installed:
   ```bash
   skillguard footprint path/to/skills
   skillguard conflicts path/to/skills
   ```
   `footprint` gives the tokens each skill adds on every turn and when it is used. `conflicts` finds skills whose descriptions compete for the same requests.
6. **After the user approves a skill**, offer to record it so later updates are checked:
   ```bash
   skillguard lock path/to/skills
   skillguard diff
   ```
   `diff` fails when an approved skill changes for the worse, for example a new script, wider tool permissions or a worse verdict.

## Finding skills for a technology

To suggest skills, use the public catalog of about 5,900 scanned skills:

```bash
skillguard catalog show <technology>
```

Or point the user to https://abdullahayyad.github.io/skillguard/.

## Rules for this skill

- Never run scripts from the skill being checked, and never install it until the user agrees after seeing the result.
- Report findings as they are. Do not downgrade a `block` because the skill looks popular.
- Findings inside security documentation can be false alarms. Say so when the evidence is a description of an attack rather than an instruction to perform one.

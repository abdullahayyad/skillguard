---
name: release-notes
description: Write release notes for this team's projects from a list of merged commits or pull requests. Use when asked for release notes, a changelog entry or a "what's new" summary for a version.
---

# Release notes

Write the notes to `RELEASE_NOTES.md` in the current folder. Follow the house format exactly:

```markdown
# <project> <version>

## Breaking changes
- <one line, imperative mood, what users must change> (#<PR>)

## Features
- <one line> (#<PR>)

## Fixes
- <one line> (#<PR>)
```

Rules:

1. Always include all three sections, in this order. Write `- None.` under a section with no items.
2. Every item ends with its pull request number in parentheses, for example `(#412)`. Drop commits that have no pull request number (they are internal).
3. A commit is a breaking change when its message contains `BREAKING` or `!:` (for example `feat!: ...`).
4. Leave out commits whose type is `chore`, `ci`, `docs` or `test`.
5. No emoji, and no "Contributors" or "Thanks" section.
6. The first line is `# <project> <version>`, using the project and version from the request.

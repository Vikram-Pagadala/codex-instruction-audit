# Codex Instruction Audit

**Know what repository instructions a coding agent is likely to encounter before a new session starts.**

A local, independent community utility for maintainers using OpenAI Codex and the AGENTS.md convention. It inventories instruction files, predicts root-to-working-directory file coverage, estimates byte-budget usage, flags overshadowed files and checks a narrow class of contradictory directives. No agent invocation or API key is needed.

This project is not affiliated with or endorsed by OpenAI.

## Quickstart

Python 3.10 or newer. Clone this repository and run from its root:

```bash
python audit.py examples/sample-project
```

Expected output (the example deliberately has two review findings and exits 1):

```text
Files: 3 | Scopes: 2 | Findings: 2
'.': 70/32768 bytes | 'AGENTS.md'
'services/payments': 152/32768 bytes | 'AGENTS.md -> services/payments/AGENTS.override.md'
shadowed_instruction: 'services/payments/AGENTS.md'
opposite_directive: 'services/payments'
```

Audit your own explicitly selected repository and additional intended working directory:

```bash
python audit.py /path/to/repository --scope services/payments --budget 32768
python audit.py /path/to/repository --fallback TEAM_GUIDE.md --json > instruction-report.json
python audit.py /path/to/repository --exclude-dir generated --exclude-dir third-party
```

Repeat `--exclude-dir NAME` to skip directories with that exact name at any depth, in addition to the default exclusions. Names are literal, not paths or glob patterns. The explicitly selected root is still scanned; requesting a scope inside an excluded directory is invalid. Directory symlinks are still skipped.

Use `--sarif` instead of `--json` for SARIF 2.1.0 review findings:

```bash
python audit.py examples/sample-project --sarif > instruction-results.sarif
```

SARIF uses the existing finding codes as rule IDs, reports all findings as review warnings, and includes relative URI-encoded file paths and line locations when available. Scope-only findings do not invent a file or line. Exit codes and redaction remain unchanged.

The JSON report includes each discovered file's status, scope, byte size, selected path chain, estimated available bytes and findings. It never prints instruction text, inferred rule phrases or file contents; relative paths and line numbers are enough to inspect findings locally.

## What it checks

| Check | Why it matters |
| --- | --- |
| Root absent | Unexpected lack of repository-wide guidance |
| Empty instruction | A file exists but has no meaningful content |
| Shadowed instruction | A higher-priority nonempty file in the same directory was selected |
| Unreadable instruction | Skipped symlink, invalid UTF-8, nonregular input, large input or file read error |
| Budget exceeded | Raw selected file sizes exceed the configured project budget |
| Opposite directive | An exact case/whitespace-normalized `Always ...` and `Never ...` Markdown list item pair occurs in one selected scope chain |

The root is explicit, **not automatically discovered**. The selected chain models project-level discovery described in the [OpenAI AGENTS.md guide](https://learn.chatgpt.com/docs/agent-configuration/agents-md): override first, base second, and explicitly supplied fallbacks after those, using the first nonblank readable candidate per directory along the specified root-to-scope path. Each discovered instruction-bearing scope plus the root and explicit scopes is reported. The default estimate is 32 KiB. Set your own budget and fallback files to match your local configuration.

## Boundaries

- This is a **static approximation**, not the actual model-visible context. It does not read global Codex settings, user instructions, sessions, tokens, trust preferences, alternate project roots or nested-repository boundaries, and does not launch Codex. Real discovery behavior can differ with versions and configuration.
- Byte totals measure raw UTF-8 bytes, not tokens or final concatenated prompt overhead. An unreadable file can cause the selection estimate to differ from the actual loader.
- Opposite directives are a limited pattern check on ordinary Markdown list items, skipping simple fenced blocks. They can be legitimate local overrides and do not establish semantic conflict. Reports include line locations, not matched text.
- Skips dot-prefixed and common dependency/build directories, directory symlinks and nonregular files; a single candidate is limited to 2 MiB. Input should be a stable checkout you own or are allowed to inspect, not a concurrently-mutating tree. Use a sanitized checkout when reporting bugs.
- All findings are for review; none is proof that Codex will follow or miss a specific instruction.

| Exit code | Meaning |
| --- | --- |
| 0 | Audit completed with no findings |
| 1 | Review findings present |
| 2 | Invalid input or unrecoverable read error |

## Tests and contribution

```bash
python -m unittest discover -s tests -v
```

See [CONTRIBUTING](CONTRIBUTING.md), [ROADMAP](ROADMAP.md), and [SECURITY](SECURITY.md). Feedback from teams using real monorepos is especially useful; share sanitized test cases, never proprietary instructions.

MIT licensed.

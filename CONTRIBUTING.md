# Contributing

Thanks for improving this tool! Features, reproducible bugs and documentation fixes are welcome.

1. Read the README and ROADMAP. Open an issue for changes beyond a small fix so we can agree on scope.
2. Fork and clone the project; create a descriptive branch. Python 3.10+ is sufficient, no dependencies or API credentials needed.
3. Include small synthetic fixtures and regression tests for changed behavior.
4. From the repository root, run `python -m unittest discover -s tests -v`.
5. Submit a pull request explaining the change, why it matters, how to reproduce and how it was tested. Link relevant issues.

Do not include private repository content, tokens, personal settings, session transcripts or customer data in issues, fixtures, logs or pull requests. Commands and external links supplied to a fixture are inert data; the tool must never execute them. Preserve read-only behavior, deterministic reports, relative locations and redaction. Avoid new runtime dependencies unless agreed with maintainers.

Disagreement is welcome; keep feedback constructive and respectful. Good first issue candidates are listed in ROADMAP.md.

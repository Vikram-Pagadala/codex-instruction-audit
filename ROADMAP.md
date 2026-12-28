# Roadmap

These are proposed additions, not shipped features.

- **Good first issue: SARIF export.** Add an optional JSON-based SARIF view with stable rule identifiers, file path and line ranges, retaining the existing exit codes and redaction. Add tests for duplicate findings and unknown locations.
- **Good first issue: configurable excluded folders.** Let users add literal ignored directory names without overriding the default no-symlink safety rule; verify nested folders, roots and explicit scopes.
- **Help wanted: Markdown-aware directive extraction.** Handle multiline list items, multiple fence lengths and Markdown headings while preserving conservative exact-opposite matching. Verify no false trigger from code blocks.

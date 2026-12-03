# Polymorph development

- Work in the `sPROFFEs/polymorph-studio` fork. Preserve upstream copyright and LICENSE.
- Read ARCHITECTURE.md before cross-cutting changes and update ROADMAP.md with verified behavior and pending checks.
- Keep the analysis core independent of Qt and OS privileges. Keep GUI I/O and capture-wide work off the event loop.
- Treat files, byte spans, rule expressions and imported Python source as untrusted input. Never run imported source on load. Preserve original frame bytes and capture metadata.
- Use reproducible synthetic packet fixtures for normal tests. Keep driver, permission and native binary validation separate.
- Run the commands in CONTRIBUTING.md and record platform restrictions accurately.

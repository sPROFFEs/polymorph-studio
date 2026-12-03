# Contributing to Polymorph

Use Python 3.11–3.13 and an isolated environment. The optional classic console is included in the verification environment so its compatibility tests can run.

    python -m pip install -c packaging/constraints.txt -e ".[gui,legacy,dev,build]"
    python -m ruff check
    python -m ruff format --check
    python -m mypy
    QT_QPA_PLATFORM=offscreen python -m pytest --cov=polymorph.core --cov=polymorph.backends --cov=polymorph.gui
    QT_QPA_PLATFORM=offscreen python -m polymorph.gui --smoke-test

In PowerShell set $env:QT_QPA_PLATFORM = "offscreen" before the last two commands. TShark integration tests skip when the executable is absent. CI includes TShark on Linux. The normal suite uses synthetic traffic bytes, an isolated helper process and temporary SQLite files. It runs without opening live interfaces or requesting system privileges.

To update the Spanish catalog:

    pyside6-lupdate polymorph/gui/*.py -locations none -no-obsolete -ts polymorph/gui/es.ts
    pyside6-linguist polymorph/gui/es.ts
    pyside6-lrelease polymorph/gui/es.ts -qm polymorph/gui/es.qm

Use Qt translation calls with literal source strings for new controls. Keep the TS and compiled catalog together. Prefer synthetic packets based on documentation addresses in fixtures. Update [the roadmap](ROADMAP.md) with the verification outcome and add a regression test when correcting a parser, privilege or persistence failure.

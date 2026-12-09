# Building and publishing releases

## Install from a release

A tagged release attaches a Python wheel, a source distribution and `SHA256SUMS.txt`. The wheel includes Polymorph's CLI, desktop code and translations. Python 3.11–3.13 is required. Install the GUI extra to have pip fetch the Qt runtime separately for your local installation.

    python -m pip install "./polymorph_studio-2.2.2-py3-none-any.whl[gui]"
    polymorph-studio

The native desktop archives, when attached, include the runtime. They support running the desktop without a separate Python installation.

## Local native archive

On a Windows or Linux x86-64 host with a Python 3.11–3.13 environment:

    python -m pip install -c packaging/constraints.txt ".[gui,build]"
    python packaging/build.py

PyInstaller stages an executable and its dependencies in dist/Polymorph-<OS>-x86_64/. The builder extracts the archive into a temporary directory, verifies the Spanish translation and the h11 license, and opens PCAP, PCAPNG and SQLite fixtures in the frozen Qt application. It also checks the frozen Python sample worker. It writes the resulting ZIP or tar.gz in dist/archives/. The Windows archive has a Polymorph-Windows-x86_64.exe launcher. Keep the launcher beside its dependency directory. The Linux runner uses Ubuntu 22.04 as the build baseline. On Linux, Qt's X11 or Wayland integration can require system libraries even if an offscreen smoke test passes. See the README for troubleshooting.

The current build uses one-directory packaging to keep Qt runtime files accessible and to avoid startup extraction. Standalone one-file executables, AppImage and signing are pending. Distribution artifacts are unsigned.

## GitHub Actions

- **CI** covers pinned dependencies, lint, formatting, static types, import checks, Qt startup, tests and coverage reports on Windows and Linux.
- **Native builds** runs the native packaging matrix on pushes to main or on demand. After each extracted executable passes its smoke checks, the job uploads a JSON report with archive name, size, SHA-256, package version and commit. The binary upload remains subject to redistribution approval.
- **Passive capture smoke** verifies BPF, capture on real Linux interfaces and HTTP-to-TCP correlation in an isolated network namespace. Its permissions and triggers are independent of normal CI.
- **Release** runs CI, builds the Python packages, and checks Provisioning Audit and derived UDP export from the installed wheel before installing Qt. It also checks desktop startup and runs both native builds. The Linux and Windows build reports must match the release commit. The plan contains `release-assets.json`, `SHA256SUMS.txt` for the public files and `native-builds.json` for the desktop build reports. A manual run, such as `gh workflow run release.yml --ref main`, leaves the packages and plan in Actions for verification.

A push of a stable version tag such as `v2.2.2` publishes when the tag matches `pyproject.toml` and the checks pass. Tagged builds install pinned dependencies without relying on the GitHub Actions cache. The workflow verifies the downloaded files against the plan, creates a draft with the matching changelog section and GitHub's generated changes, and publishes it after GitHub reports matching SHA-256 digests for every expected asset. A rerun accepts matching assets and uploads missing files. An existing asset with a different digest requires review. [Latest release](https://github.com/sPROFFEs/polymorph-studio/releases/latest) · [GitHub release asset metadata](https://docs.github.com/en/rest/releases/assets)

**BINARY_REDISTRIBUTION=approved** adds both native desktop archives to the same release. Enable that setting after establishing compatible terms for the exact bundle and supplying the required materials under **packaging/redistribution/**. The native builder includes those files in approved archives. The wheel and source distribution publish independently of that setting. [Distribution notes](../packaging/THIRD_PARTY.md)

Use **Re-run failed jobs** to retry publication with the same verified artifacts. A fresh native build of the same version can yield different archive checksums.

To verify the downloaded files on Linux, open their directory and run **sha256sum -c SHA256SUMS.txt**. On Windows use **Get-FileHash -Algorithm SHA256** for each file and compare its output with the manifest.

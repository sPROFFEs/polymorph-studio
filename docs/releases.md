# Building and publishing releases

## Local native archive

On a Windows or Linux x86-64 host with a Python 3.11–3.13 environment:

    python -m pip install -c packaging/constraints.txt ".[gui,build]"
    python packaging/build.py

PyInstaller stages an executable and its dependencies in dist/Polymorph-<OS>-x86_64/. The builder extracts the generated archive into a temporary directory, verifies its Spanish resource, loads a fixture capture in the frozen Qt application in offscreen mode and checks the frozen Python sample worker. It writes the resulting ZIP or tar.gz in dist/archives/. The Windows archive has a Polymorph-Windows-x86_64.exe launcher. Keep the launcher beside its dependency directory. The Linux runner uses Ubuntu 22.04 as the build baseline. On Linux, Qt's X11 or Wayland integration can require system libraries even if an offscreen smoke test passes. See the README for troubleshooting.

The current build uses one-directory packaging to keep Qt runtime files accessible and to avoid startup extraction. Standalone one-file executables, AppImage and signing are pending. Distribution artifacts are unsigned.

## GitHub Actions

- **CI** covers pinned dependencies, lint, formatting, static types, import checks, Qt startup, tests and coverage reports on Windows and Linux.
- **Native builds** runs the native packaging matrix on pushes to main or on demand when defined on the default branch. The release workflow reuses it on version tags.
- **Passive capture smoke** verifies BPF and capture on real Linux interfaces inside an isolated network namespace. Its permissions and triggers are independent of normal CI.
- **Release** runs on version tags such as v2.2.0. It validates the tag against package metadata, runs CI and builds both archives. When binary distribution has been approved it merges the archives, verifies expected filenames, creates SHA256SUMS.txt, and creates the GitHub Release with generated notes or updates an existing release's assets.

The repository variable **BINARY_REDISTRIBUTION=approved** enables binary uploads and the public release job. Set it only once the owner has established compatible terms and supplied the required licenses, notices and corresponding source or compliant offer for the exact bundle under **packaging/redistribution/**. The native builder adds that material to approved archives and fails when the directory is absent or empty. See [the distribution notes](../packaging/THIRD_PARTY.md). CI coverage reports and the locally verified build path are available independently of this publication decision.

To verify a downloaded pair of archives on Linux, open their directory and run **sha256sum -c SHA256SUMS.txt**. On Windows use **Get-FileHash -Algorithm SHA256** for each archive and compare its output with the manifest.

# Security

Use [GitHub private vulnerability reporting](https://github.com/sPROFFEs/polymorph-studio/security/advisories/new) when enabled for the fork. If private reporting is unavailable, contact the repository owner privately through a listed channel. Include the commit, OS and Python/Qt/TShark versions, and the smallest synthetic capture or template that reproduces the problem. Keep private captures and credentials out of public issues.

## Trust boundaries

- Capture, project and template input is parsed as data. Classic serialized callback records are skipped. Project files store Python as source and it is never executed during load.
- Explicit sample tests execute in a child process with the current user's filesystem and network permissions. Use local source you trust. The timeout and output limits protect the desktop's execution path from accidental hangs and output floods.
- Passive capture opens interfaces through the local dumpcap executable. The desktop never grants privileges, installs drivers or manages firewall rules. Keep external dissectors and capture tools updated through your platform's package manager.
- Diagnostic exports omit capture contents, usernames, addresses and interface identifiers by default. Local sessions, optional recovery backups and temporary frame storage contain captured data in cleartext. The operating system releases temporary spool files when the workspace and its readers close. Recovery is opt-in through preferences.

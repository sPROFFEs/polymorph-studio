# Security

Use [GitHub private vulnerability reporting](https://github.com/sPROFFEs/polymorph-studio/security/advisories/new) when enabled for the fork. If private reporting is unavailable, contact the repository owner privately through a listed channel. Include the commit, OS and Python/Qt/TShark versions, and the smallest synthetic capture or template that reproduces the problem. Keep private captures and credentials out of public issues.

## Trust boundaries

- Capture, project and template input is parsed as data. Classic serialized callback records are skipped. Project files store Python as source and it is never executed during load.
- Explicit sample tests execute in a child process with the current user's filesystem and network permissions. Use local source you trust. The timeout and output limits protect the desktop's execution path from accidental hangs and output floods.
- Passive capture opens interfaces through the local dumpcap executable. The desktop never grants privileges, installs drivers or manages firewall rules. Keep external dissectors and capture tools updated through your platform's package manager.
- Neighbor Audit and Provisioning Audit operate on captured frames. Reports contain observed network addresses, times and interface metadata, so treat them as network inventory data.
- The explicit HTTP audit binds IPv4 loopback and relays authenticated requests to a single configured loopback port. The per-session token is scoped to the listener and removed before forwarding. Redacted audit files omit URLs, header values, tokens, bodies and socket endpoints used for correlation. Optional body previews remain in process memory until the history is cleared or the application closes. The token is placed on the system clipboard only through **Copy token**. Passive captures retain the original bytes, including any cleartext token or application data in the client connection.
- With service TLS enabled, Polymorph verifies the certificate chain and the localhost identity. The optional PEM path establishes the trust store for that session. HTTP direction digests are retained only in memory and cover complete bounded cleartext directions.
- An HTTPS listener loads a user-supplied certificate and unencrypted PEM key for the local session. The client must trust its CA and still supply its session token. Listener paths, private keys and TLS secrets stay out of projects and reports.
- Diagnostic exports omit capture contents, usernames, addresses and interface identifiers by default. Local sessions, optional recovery backups and temporary frame storage contain captured data in cleartext. The operating system releases temporary spool files when the workspace and its readers close. Recovery is opt-in through preferences.

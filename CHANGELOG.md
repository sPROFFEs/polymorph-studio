# Changelog

## 2.2.2 — Workspace imports and packet search

- Cancel PCAP, PCAPNG and project imports while keeping the open workspace. Ask again before replacing a workspace edited during the import.
- Reopen recently opened captures and sessions from the File menu, with an option to clear the local history.
- Show filter errors beside the search bar and identify the active filter when editing a different expression.
- Add bilingual offline guides for opening files and finding packets. Improve help search and show a message when it finds no topics.
- Run tagged release checks independently of the dependency cache.

## 2.2.1 — Workspace data protection

- Protect open captures and sessions from export destinations that point to the same file. The CLI also rejects conversion, resize and report destinations that alias the input capture.
- Display a persistent recovery warning when autosave fails. A successful retry updates the recovery snapshot and clears the warning.
- Keep the desktop open until file exports finish, including conversations, capture statistics and protocol sample comparisons.
- Save the applied expression and the matching frames together. Older projects show their saved search expression for reapplication when the expression and cached frames cannot be associated reliably.

## 2.2.0 — Desktop modernization

- Added the Qt desktop workspace, offline inspection, passive capture controls, independent byte and field editing, and versioned SQLite sessions.
- Introduced declarative protocol definitions, offline rule simulation, payload views, conversation statistics, explicit Python sample execution and offline documentation.
- Added visual protocol field editing, reordering and dependency-aware renaming. Multi-sample comparisons show field and byte variation, navigate to the correct bytes and export JSON reports.
- Added protocol and conversation grouping, navigation to matching frames, BPF preflight, token-aware display-filter completion and two-pass TShark context inspection.
- Added sortable endpoint and protocol statistics, an interactive packet and wire-byte timeline, and JSON statistics export. TCP previews now link captured payload ranges back to physical frame bytes.
- Added authenticated HTTP/1.1 audit of explicitly configured clients and a fixed loopback service. The desktop shows bounded exchange history, optional memory-only body previews and redacted export, with cancellation of in-flight exchanges.
- Linked HTTP audit exchanges to candidate TCP frames using observed socket endpoints and capture timestamps. Added a manual release verification run and checksum validation before draft publication.
- Added byte-verified HTTP evidence in TCP captures, with navigation to the frame spans contributing verified bytes. The local service can use TLS with a verified localhost certificate.
- Added inline hexadecimal and ASCII editing, a Byte Interpreter for selected working-copy bytes, and derived UDP PCAPNG export with recalculated lengths and checksums.
- Enabled display-filter snapshots while passive capture continues. Diagnostic reports can optionally include interface names and the configuration path.
- Added HTTP start-line, header and body evidence, HTTPS listeners with explicitly supplied certificates, and links to original TCP segments and IPv4/IPv6 fragments reported by TShark.
- Added undoable UDP payload resizing and SQLite project format version 4, with migration from versions 1 to 3. Translated the offline protocol encyclopedia, contextual field reference and glossary into Spanish.
- Added passive Ethernet neighbor auditing for ARP and IPv6 NDP, capture-scoped MAC claim findings, original frame evidence, and headless JSON export.
- Added passive gateway and DNS auditing for DHCPv4 and IPv6 Router Advertisements, with configuration variants, byte navigation and JSON export.
- Enabled tagged releases of the verified Python wheel and source distribution with SHA-256 checksums. Approved desktop archives can be attached to the same release.
- Added configurable workspace limits and a spool that moves original frames to temporary storage. The desktop reads frame details on selection and streams session imports and exports.
- Retained supported PCAPNG comments, interface identities and packet options through inspection, SQLite sessions and export. Added searchable capture comments, opt-in export of workspace notes, and validation of recorded Ethernet frame checksums. Classic PCAP metadata loss now requires explicit consent.
- Added editing for existing rule predicates, groups and priorities. The condition dialog offers operators based on the selected value type.
- Added a headless CLI and replaced legacy template slice and layout evaluation with bounded parsing. Classic serialized callbacks are skipped with a warning. Import original Python source to retain it.
- Replaced shared classic packet buffers and fixed masked writes. Classic packet offsets are now relative to the frame supplied by the caller. Classic capture template generation uses the built-in physical decoder and optional TShark display filtering.
- Retired in-process interception, global firewall cleanup, and ARP redirection from supported entry points.
- Switched installation metadata from the inconsistent MIT label to GPL-2.0-only and added native build and release workflows.

# Roadmap

The implementation targets the sPROFFEs/polymorph-studio fork. A phase's status records the delivered entry points and their verification.

| Phase | Status | Verified behavior and remaining work |
| --- | --- | --- |
| 1. Audit and foundations | Implemented | Upstream issues and module audit recorded. Bounded legacy layout parsing, inert classic function imports, fixed masks and instance-owned frame buffers have regression coverage. Package source metadata uses the checked-in GPLv2 license. |
| 2. Desktop | Implemented | Native Qt workspace, nine menus, compact toolbar, docks, preferences, persisted layout and Spanish UI labels. Offscreen startup and Linux X11 startup verified. The reference articles and backend messages are initially in English. |
| 3. Capture and dissection | Offline and Linux live verified | PCAP/PCAPNG round-trips, offsets, filters, marking, read/export and TShark PDML verified. Real passive capture of local UDP traffic on lo and any passed inside an isolated Linux network namespace, including BPF preflight, mixed link types and helper cleanup. Direct capture outside that namespace requires OS permissions. Npcap verification remains open. |
| 4. Editing and protocols | Implemented for supported layouts | Tested immutable originals, typed edits, bitmasks, undo/restore, checksum validation, custom dynamic definitions and classic layout conversion. Visual editing, dependency-aware renaming, reordering and multi-sample reports are available with navigation to resolved field spans and JSON export. General resizing, arbitrary transport rewriting and unknown link-type decoding are outside the current editor. |
| 5. Rules and interception | Offline rules implemented | Visual editing for conditions, AND/OR groups, rule names, priorities and activation. Predicate operators follow the selected input type. JSON exchange and capture simulation are available. The legacy active interception and ARP redirection entry points report unavailability. NFQUEUE and WinDivert sessions, reinjection and firewall automation are unavailable in this build. |
| 6. Analysis and sessions | Implemented within documented limits | Payload representations, TCP/UDP statistics, grouped TCP/UDP conversation navigation, bounded TCP-direction preview, two-pass TShark context with verified HTTP reassembly, Python sample worker, SQLite sessions, migration and opt-in recovery. The offline encyclopedia covers the requested protocol set. The built-in decoder reports IP fragments per frame. Further reassembly context depends on the installed TShark dissectors. Encrypted payload decoding is unavailable. |
| 7. Distribution | Linux and Windows native builds verified; publication pending | The Linux and Windows GitHub runners completed packaging and executable checks. The local Linux archive also passes extraction and launch checks. Native workflows and tag validation are implemented. Public binaries require a documented compatible license basis and distribution materials for the Qt bundle. Standalone Windows installer, AppImage and signing remain pending. |

## Verification

- Tests use deterministic PCAP/PCAPNG frames, temporary SQLite files and local helper processes. The suite passed on local Linux with Python 3.11 and 3.13 and TShark 4.4.19.
- Ruff, progressive mypy, actionlint, Qt headless launch and Linux X11 launch passed. The desktop screenshot was captured from the running app with a real, reproducible PCAPNG fixture.
- Capture throughput and physical-interface behavior across deployed systems remain unmeasured. New workspaces default to 100,000 frames and 192 MiB of packet data plus working copies. The storage and memory budgets are configurable. Original frames can spill to a private temporary file.
- Future enhancements include byte-aligned reassembly mappings, plotting and benchmarking on deployed capture interfaces. Current TCP previews preserve gaps, report overlaps and retain the original capture independently.

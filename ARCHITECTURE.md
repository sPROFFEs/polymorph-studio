# Architecture

## Audit of the fork

Baseline is `sPROFFEs/polymorph-studio` at `7feaa50`. The checked-in LICENSE is GNU GPL version 2, while setup.py claimed MIT. Preserve the license and contributor notices. The GPL text alone does not establish an upgrade grant for the entire project. Scapy 2.6.1 declares GPL-2.0-only. Qt for Python Essentials uses LGPLv3/GPLv3 or a commercial license. Verify a compatible distribution basis and the corresponding-source and notice obligations before publishing combined binaries. The historical ARP module separately declares GPLv3-or-later. Its source and attribution are retained in the checkout and excluded from installable packages.

| Original modules | Responsibility and findings |
| --- | --- |
| converter, ftype, tfield | Convert template values and infer representations from TShark types. Bit writing lost the least significant mask bit and mishandled sparse masks. Unknown or invalid conversions need explicit bounds. |
| template, tlayer | JSON packet descriptions, ordered layers, and Construct layouts. Imported slices and expressions used Python evaluation. Functions were stored as dill bytecode. |
| tgenerator, tlist | Build and enumerate packet templates. Private PyShark fields and matching a protocol's raw bytes by searching the frame can select an earlier identical sequence. Reassembled bytes may come from another frame. |
| packet | Layer/field access for callbacks. Frames shared a module-level buffer. The implicit 14-byte prefix assumed Ethernet. |
| interceptor | Linux NFQUEUE and Windows WinDivert callback pipeline. It applied shell commands as firewall rules and flushed unrelated rules. Cleanup, state reuse, checksum slicing, timeout and queue ownership need isolation. The new app uses passive capture only. |
| utils, spoofs | Capture, file import, host forwarding and historical ARP redirection. The forwarding and ARP paths are excluded from supported application entry points because they change host/network state. |
| UI and bin | Legacy command parsing, template navigation, terminals, external tools and launchers. Preserve offline compatibility where practical. The new CLI and GUI share services directly. |

Reviewed the [open upstream issues](https://github.com/shramos/polymorph/issues). #35–36 concern empty capture and cancellation, #32 filter handling, #33 and #31 interception behavior, #29/#26/#20 dissector offsets and decoding, #28 layer visibility, #27 callback loading, #25 dependency compatibility, and #23 link-layer field access. #39 describes a Minecraft mod and is unrelated. Issue reports inform the tests and capability disclosures. An upstream issue is only considered resolved when reproduced and verified.

## Boundaries

- `core` owns immutable frames, byte-range edits, deterministic template and rule evaluation, validation and SQLite sessions. It can be used without Qt.
- `backends` owns capture I/O and optional Wireshark integration. Passive capture delegates privilege checks and BPF compilation to the installed capture helper. TShark display filtering is a separate operation. No firewall rules are needed.
- `gui` owns models, selection, window state and presentation. Work that can scan a capture or block on an external tool runs outside the event loop. GUI models consume bounded batches.
- Physical offsets are zero-based, end-exclusive and qualified by their source buffer. Synthetic/reassembled dissector fields are read-only unless a physical span can be established. Offline working copies retain the original length and bytes independently.
- Imported templates, rules and projects are data. Functions are represented as source, with execution confined to an explicitly invoked offline sample test. A child process runs with the user's permissions.
- Checksums cover specific supported headers; structural checks, transport checksums and cryptographic integrity are separate results.

See the [Qt license options](https://doc.qt.io/qtforpython-6/), [Scapy metadata](https://github.com/secdev/scapy/blob/v2.6.1/pyproject.toml) and the [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html).

## Format and dependency decisions

The GUI uses PySide6 Essentials to keep the Qt Widgets runtime small. The modern offline path uses bounded binary readers and a physical header decoder for portability. The optional CLI dependence on Scapy remains for classic passive capture and regression fixtures. Construct adapts classic dynamic layouts through validated callbacks. The modern dynamic layout format uses a small integer interpreter with position checks on each sample. Visual field renames update parsed identifier references and the editor validates the full layout before accepting a change. Sample comparison retains one reference frame, compares valid samples incrementally and resolves fields again when navigating to a specific frame. TShark and dumpcap use argument vectors and public CLI output. The single-frame TShark path verifies physical bytes before attaching offsets. The two-pass path streams a snapshot to a seekable PCAPNG file and presents capture-context fields as read-only. Dumpcap compiles BPF independently for each selected interface.

The SQLite workspace format stores frame payloads in transactional snapshots, with optional opt-in rotation of a single recovery file. It uses read-only connections and trusted_schema disabled for imported databases. Imports and live capture stop at explicit frame and byte limits. Capture threads use a bounded queue. Packet rows retain frame metadata and a reference to originals in a workspace spool. The spool moves to a private temporary file at the configured threshold. Background operations read original bytes from the spool as needed and the desktop loads current frame details on selection. SQLite projects stream through the same load path. Working copies have a separate memory budget and editing is available after capture stops. No throughput guarantee has been established on real hardware.

Bounded capture provenance belongs to the immutable frame and stays separate from editable workspace notes. SQLite version 3 normalizes section and interface metadata and stores supported per-packet options alongside frame records. The reader retains distinct source interface IDs even when names match. PCAPNG export preserves the association while writing a new block layout, with new interface numbers when necessary. Simple Packet Blocks constrain an untimestamped packet to the first interface and accept no per-packet options. Captures with an explicit Ethernet FCS record can map and check that trailer without including it in the protocol payload. See the [PCAPNG specification draft](https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcapng-06) and [PCAP specification draft](https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcap-09).

Capture statistics use immutable frame references and cached dissection summaries. The worker groups endpoints and protocols, counts recorded wire lengths and builds a bounded timeline with half-open intervals. Untimestamped frames have a separate count. The desktop uses virtual tables and a Qt-painted timeline, and a report selection composes with the existing packet search. JSON exports stream records to an atomic file.

The TCP preview records the frame number and physical span for every accepted payload contribution. It sorts observed segments by relative sequence position and uses frame number to break equal-start ties. Overlapping bytes are counted independently of the payload chosen for display. It stops at explicit bounds or reports ambiguous sequence ordering. This reconstruction uses observed bytes and does not model receiver acceptance. See [RFC 9293, Sequence Numbers](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.4).

The original in-process Interceptor, legacy shell firewall commands and CLI ARP workflow were unsuitable for a desktop application. Their supported entry points now fail closed with availability information. Offline rule simulation, working-copy exports and sample functions have independent entry points. Dumpcap uses the host's configured capture privileges without elevation by the GUI. No privileged interception helper is shipped.

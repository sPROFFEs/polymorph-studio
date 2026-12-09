# Polymorph Studio

Polymorph Studio is a Qt Widgets desktop workbench for inspecting packet captures, creating protocol definitions and testing edits against captured data. It is the desktop modernization of [Santiago Hernández Ramos's Polymorph](https://github.com/shramos/polymorph).

![Polymorph Studio inspecting an imported PCAPNG with the IPv4 source address selected in the packet tree and highlighted in the hexadecimal pane](docs/images/workspace.png)

Screenshot from the running desktop application on Linux. It shows an imported PCAPNG built from the synthetic regression fixture. The app opens with an empty workspace. The same fixture demonstrates the [conversation table](docs/images/conversations.png) and [protocol sample comparison](docs/images/protocol-samples.png).

The capture provenance view shows the source interface, a packet comment from the capture file and a note added in the workspace. [Capture provenance screenshot](docs/images/capture-provenance.png)

The traffic timeline shows a selected interval and its matching packets from a synthetic capture opened in the running application. [Traffic timeline screenshot](docs/images/traffic-timeline.png)

The Byte Interpreter shows signed and unsigned integers in both byte orders alongside binary and text previews of the selected bytes. [Byte Interpreter screenshot](docs/images/byte-interpreter.png)

## What you can do

- Open PCAP and PCAPNG without elevated privileges. Cancel an import and keep the current workspace, or reopen a capture or session from **File → Open Recent**. Inspect immutable frames with physical offsets for Ethernet, VLAN, ARP, Linux cooked, loopback and raw IP layouts plus common IPv4/IPv6 transport headers.
- Inspect imported packet comments, capture interface provenance, drop counts and recorded FCS information. Search packet comments alongside workspace notes. PCAPNG export and SQLite sessions retain supported provenance.
- Search captured bytes by text, hex or field. With TShark, apply Wireshark display expressions, complete field names inside an expression and request either frame-level dissection or a two-pass dissection using the capture context. During passive capture, filters use a snapshot and can be reapplied while capture continues. Configure and validate per-interface BPF separately with dumpcap.
- Audit traffic in line from a deliberately configured HTTP/1.1 client or HTTPS client using a local certificate you supply. Polymorph supports verified TLS to the fixed local service. It verifies complete cleartext directions and links HTTP header and body evidence to the corresponding TCP frames. [Local HTTP audit guide](docs/http-audit.md)
- Inventory captured ARP and IPv6 NDP address claims, compare MAC changes by interface and VLAN, and open the original bytes for each observation. [Neighbor Audit guide](docs/network-audit.md)
- Review advertised gateways and DNS servers in DHCPv4 replies and IPv6 Router Advertisements, with configuration variants and packet evidence. [Provisioning Audit guide](docs/network-audit.md#advertised-gateways-and-dns)
- Edit bytes directly in hex or ASCII, edit typed fields, or resize a supported UDP payload in the working copy. The Byte Interpreter decodes signed and unsigned integers, binary and text for the selected range. Export the working capture or a separate derived PCAPNG frame.
- Generate protocol definitions from selected frames, import classic layout JSON, and edit or reorder layers and fields visually. Compare dynamic layouts across samples, review constant, changed or missing byte ranges, jump to a field in a chosen frame, and export the comparison as JSON.
- Edit and simulate grouped classification rules with type-aware operators. Inspect payload encodings and group frames by protocol or conversation.
- Explore sortable endpoint, protocol and conversation statistics or filter packets from a traffic timeline. Export a full statistics report as JSON or conversation statistics as CSV. Follow a TCP direction and jump from a preview range to the bytes contributed by its source frame.
- Store frames, annotations, edits, definitions and Python source in SQLite sessions. Run explicitly selected Python code on a sample in a separate process. The child uses your account permissions.
- Use the offline help center, protocol encyclopedia and glossary in English or Spanish, alongside redacted diagnostics.

## Installation

The source installation works with Python 3.11–3.13. In a clone of this repository:

    python -m venv .venv
    source .venv/bin/activate
    python -m pip install -c packaging/constraints.txt -e ".[gui]"
    polymorph-studio

On Windows PowerShell, activate with .venv\Scripts\Activate.ps1. Use x86-64 Python for a Windows source installation.

On Linux, Qt needs your graphical environment's display libraries. On Debian and Ubuntu, install libegl1, libgl1, libxkbcommon0 and libxcb-cursor0 through the system package manager if these are missing.

| Capability | Additional component |
| --- | --- |
| Offline PCAP/PCAPNG and built-in dissection | Available after installing the GUI extra |
| Wireshark display filters and extended dissection | Wireshark's tshark on PATH or in its standard Windows installation |
| Live passive capture | Wireshark's dumpcap plus permission to open the interface. On Windows use a supported, separately installed Npcap driver. Linux administrators can configure the distro's dumpcap permissions for selected users. Launch Polymorph Studio as a regular user. |
| Local HTTP audit | An HTTP/1.1 client and your service on IPv4 loopback. The app supplies the audit listener and session token. |
| Classic terminal | Install the legacy extra, then run **polymorph legacy** |

See the [Wireshark downloads](https://www.wireshark.org/download.html), [Wireshark capture privilege documentation](https://gitlab.com/wireshark/wireshark/-/wikis/CaptureSetup/CapturePrivileges) and [Npcap guide](https://npcap.com/guide/).

## Quick start

1. Use **File → Open Capture** and choose a PCAP or PCAPNG. Select a frame, then a field in **Packet Inspector**. The editor highlights the corresponding bytes.
2. Use **Hex search** or **Field search** to narrow the list. For full Wireshark expressions select **TShark display filter**. Search errors appear below the filter bar, alongside the currently active filter. Focus the search box and press **F1** for examples. **Capture → Interfaces** configures a BPF filter for future passive capture. Use **Validate BPF** to check the expression against the link type of each selected interface.
3. For an edit, type into a byte cell or press **F2**. Use **Replace…** for a range, or open **Window → Packet Editor** for typed fields. **Window → Byte Interpreter** shows integers in both byte orders and text representations. Use **Analyze → Compare Original and Working Copy** and **Analyze → Validate Structure and Checksums** to review the result.
4. Choose **Analyze → Generate Protocol Template** to begin a field definition. Edit a layer or field with a double-click in **Protocol Builder**. Select capture rows and use **Test samples**. In the results, choose a frame and double-click a field or byte region to show its bytes. For rule simulation open **Window → Rule Builder**. Double-click a rule, group or condition to edit it, then use **Simulate capture** to see matches.
5. Use **Analyze → Endpoints and Conversations** to compute statistics for the workspace. In **Timeline**, switch between frames and wire bytes and select an interval to filter its packets. In **Conversations**, choose a TCP direction and use **Show source frame** to highlight the selected contribution.
6. Save a project through **File → Save Session**. **Export Capture** writes original frames. **Export Working Copies** writes edited bytes for frames with changes. Press **F1** for offline help.

**File → Open Recent** remembers up to ten successful opens and session saves in local preferences. Use **Clear Recent Files** to remove those paths. **Cancel import** is available while an offline file is being read.

The core also provides commands without a GUI installation:

    polymorph inspect capture.pcapng --limit 20
    polymorph inspect capture.pcapng --display-filter "udp.dstport == 53"
    polymorph template capture.pcapng --number 12
    polymorph convert input.pcap output.pcapng
    polymorph resize-udp input.pcapng derived.pcapng --number 12 --payload-hex "01 02 03"
    polymorph doctor

## Executables and releases

Tagged releases publish an installable Python wheel, a source archive and SHA-256 checksums. Install the wheel with the `gui` extra to use the desktop with your local Python installation. [GitHub Releases](https://github.com/sPROFFEs/polymorph-studio/releases) · [Installation from a release](docs/releases.md#install-from-a-release)

The workflows also build unsigned Windows and Linux x86-64 desktop archives. Those archives are attached when redistribution of the bundled Qt runtime has been approved. Extract the entire archive and launch the executable from its directory. Driver installation is separate. [Native build instructions](docs/releases.md#local-native-archive)

## Current limits

Protocol sample comparisons use immutable original frames. They accept up to 1,024 samples and 256 MiB of input bytes. The field table measures resolved offsets and sizes across valid layouts. The byte table covers up to the first 64 KiB of each frame.

New workspaces default to 100,000 frames and 192 MiB of original and working-copy bytes. Preferences can lower the frame limit, raise the storage budget to 2 GiB and control the two memory budgets. Original bytes spill from the in-memory buffer to a private temporary file. Working copies stay in memory, and live capture stops at the configured storage or frame limit. Editing controls are available after capture stops.

PCAPNG export preserves frame bytes, wire lengths, timestamps at nanosecond precision, distinct interfaces, section and interface comments, packet comments, capture flags and reported drops. Export normalizes blocks and can renumber interfaces. It omits unreferenced interfaces, name-resolution records, decryption secrets, packet hashes, verdicts and custom options. Workspace notes stay in the project by default. You can include them as additional comments on timestamped packets during PCAPNG export. Classic PCAP export requests confirmation if supported metadata will be omitted. On the CLI, use `polymorph convert --allow-metadata-loss` to opt in. Classic PCAP still requires a single link type and a uniform, representable FCS length.

Frame-level TShark details use the selected working frame and map fields when the physical bytes can be verified. **Analyze → Dissect Selected Frame in Capture Context** uses a two-pass snapshot of the original capture. The context fields are read-only. Double-click a reassembly frame reference to navigate to a contributing TCP segment or IPv4/IPv6 fragment.

When a display filter is applied during capture, packets added after the snapshot stay out of the results until the filter is reapplied or cleared. While updates are paused, the snapshot contains packets already visible to the workspace model.

**Edit → Resize UDP Payload** updates the working copy with undo and redo. Save it in a session or export it with the other working copies. **File → Export Packet with New UDP Payload** directly creates a separate one-frame PCAPNG. Both paths handle complete IPv4 and IPv6 datagrams with ordinary headers and recompute IP and UDP lengths and supported checksums. IPv4 options, IP fragments, IPv6 extensions, recorded FCS and unknown link trailers are outside the resize scope. Application data and its integrity checks remain the user's responsibility.

Capture Statistics counts original wire bytes from the frames in the workspace snapshot. The table uses the addresses and highest protocol decoded by the built-in decoder. The timeline groups timestamped frames into up to 72 intervals and lists untimestamped frames separately. Run the analysis again to update a live snapshot. The independent TCP preview works on one direction and uses up to 1 MiB of output. It preserves gaps, reports conflicting overlaps and maps each displayed contribution to original frame bytes. Endpoint reuse without a visible handshake can still make a capture ambiguous.

**Intercept → Local HTTP Audit** is an explicit IPv4 loopback reverse proxy. It accepts token-authenticated clients over HTTP or HTTPS and can verify TLS to a service with a certificate for `localhost`. Byte verification applies to complete cleartext directions. [Scope and protocol bounds](docs/http-audit.md)

See [the roadmap](ROADMAP.md) for verified features, platform checks and remaining work.

## Development

- [Contribution guide](CONTRIBUTING.md) for setup, tests, and translation commands.
- [Architecture and audit](ARCHITECTURE.md) for module boundaries and upstream findings.
- [Core API](docs/api.md) for frame I/O, templates, rules, sessions and Python sample functions.
- [Security policy](SECURITY.md) for reporting security issues.
- [Changelog](CHANGELOG.md) for compatibility changes.

## License and credits

The original repository includes the [GNU GPL version 2 license](LICENSE). Installation metadata now points to that license. The code retains the original contributor attributions, including Santiago Hernández Ramos and the notices in archived legacy modules. See the [third-party distribution notes](packaging/THIRD_PARTY.md) for Qt, Python, PyInstaller and external tools.

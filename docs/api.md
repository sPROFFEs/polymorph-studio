# Core API

The core, capture readers and headless CLI can be used without Qt. The desktop's PySide6 dependency and the classic console dependencies are optional installation extras.

## Capture and edit

    from pathlib import Path
    from polymorph.backends.capture import read_capture, export_capture
    from polymorph.core.decode import decode
    from polymorph.core.editing import WorkingCopy
    from polymorph.core.frames import Span
    from polymorph.core.validation import validate, with_data

    reader = read_capture(Path("sample.pcapng"))
    frame = next(reader)
    reader.close()
    info = decode(frame)
    copy = WorkingCopy(frame.data)
    if info.payload and info.payload.size:
        copy.replace(Span(info.payload.start, 1), b"X")
    updated = with_data(frame, copy.data)
    fixed_bytes, checks = validate(updated, fix=True)
    export_capture(Path("sample-copy.pcapng"), [with_data(updated, fixed_bytes)])

Frame.data is immutable. Span.start is zero-based and Span.end is exclusive. A missing span means the field lacks a verified physical mapping. Capture timestamps use nanoseconds relative to the Unix epoch. A Simple Packet Block may have no timestamp. A captured length can be smaller than the original wire length. Checksum results report valid, invalid or unavailable. Cryptographic integrity is outside this API.

`resize_udp_payload(frame, replacement)` in `polymorph.core.editing` creates a derived frame from a complete UDP datagram with an ordinary IPv4 or IPv6 header. It recomputes IP and UDP lengths and verifies the supported checksums. The returned frame retains the timestamp and link type and receives a derived-data comment when it has a timestamp. Export it with `export_capture(path, (derived,))` using a PCAPNG path. The original interface metadata and capture observations belong to the source frame.

`Frame.capture` holds capture provenance. It contains packet comments, flags and a reported drop count when present. Its optional interface record describes the source section and interface index, snapshot length, description, comments and FCS length. PCAPNG export preserves supported options and can renumber interfaces. `export_capture(path, frames, allow_metadata_loss=True)` permits dropping supported PCAPNG-only options when writing classic PCAP. An explicitly recorded, byte-aligned FCS maps to a span when the captured frame is complete. `validate` checks and can repair a recorded four-byte Ethernet CRC. Other FCS formats produce an unavailable result.

## Capture statistics and TCP previews

`capture_statistics(rows)` in `polymorph.core.statistics` accepts a sequence of frame metadata and `PacketInfo` pairs. It returns directional endpoint totals, protocol and conversation totals, and up to 72 timeline intervals. Timeline boundaries are in Unix nanoseconds, with the upper boundary excluded. Gaps contribute empty intervals and frames without timestamps are counted separately. Byte totals use the recorded wire length. `export_statistics(path, report)` writes the complete version 1 JSON report atomically.

`tcp_stream(frames, source, destination)` in `polymorph.core.analysis` returns the observed payload chunks for one TCP direction. The default preview holds up to 1 MiB of payload. A `StreamContribution` identifies the observed stream offset, the source frame number, the physical `Span`, and the index of the output chunk. Contributions cover the emitted bytes. Retransmitted and conflicting bytes are tracked as overlap counts and only contribute new ranges when they extend the preview. The preview rejects an ambiguous sequence window and distinct visible SYN sequence numbers for the same direction. Packets without a visible handshake can still mix distinct connections with reused endpoints.

## Local HTTP audit

`LocalHttpAudit(AuditConfig(target_port))` in `polymorph.backends.http_audit` creates a single-use audit session. Run `run()` in a worker and read `state().port` when the listener is ready. A configured local client authenticates with the session's `token` in the `X-Polymorph-Audit-Token` header. `drain()` reads bounded batches of exchange records. `stop()` requests cancellation from another thread. Wait for the worker to exit before discarding the session. `export_audit_report(path, records)` writes version 1 JSON atomically with redacted metadata. [Scope and protocol bounds](http-audit.md)

Live audit records can include the client and service `AuditConnection` objects. `correlate_audit_packets(packets, connections)` in `polymorph.core.audit_correlation` accepts frame number, capture timestamp and decoded flow key triples. The result is a set of candidate original frame numbers based on endpoint and time agreement. Redacted audit reports omit socket endpoints. [Correlation behavior](http-audit.md#find-the-captured-tcp-packets)

`verify_http_payload(frames, source, destination, wire)` compares a recorded direction's bounded `WireDigest` with the reassembled capture bytes. `verify_http_evidence(..., response=True)` maps parsed message parts to physical spans after the same complete match. `AuditConfig(service_tls=True, service_ca=path, target_port=port)` verifies the fixed localhost identity against a PEM file. Omit the CA path for system trust. `AuditConfig(target_port=port, listener_tls=ListenerTls(certificate, private_key))` enables HTTPS for clients that trust the certificate. TLS directions have no cleartext wire digest. [Local TLS](http-audit.md#configure-tls)
## Passive neighbor audit

`audit_neighbors(frames)` in `polymorph.core.neighbor_audit` consumes original frames in capture order. It returns explicit Ethernet ARP and IPv6 NDP address claims grouped by capture source and ordered VLAN stack, plus findings with physical evidence spans. `export_neighbor_audit(path, report)` writes version 1 JSON atomically. Each binding and finding uses a zero-based index into the shared `scopes` array. [Evidence scope](network-audit.md#evidence-scope)

`audit_provisioning(frames)` in `polymorph.core.provisioning_audit` returns the gateway and DNS values in supported DHCPv4 Offer and ACK messages and IPv6 Router Advertisements. Each configuration retains first and latest observations and an earlier variant when present. An IPv6 lifetime of zero is a withdrawal. `export_provisioning_audit(path, report)` writes version 1 JSON with a shared `scopes` array and physical byte spans. [Protocol scope](network-audit.md#advertised-gateways-and-dns)

## Protocol definitions

ProtocolTemplate.from_json(source) validates a version 1 document. Its apply(data) method resolves the field spans and values for a particular buffer. An expression may reference earlier uint fields and use signed constants, parentheses, addition, subtraction, multiplication, integer division and remainder. Fields accept uint, bytes, hex, text, ipv4, ipv6 and mac. The endian property is big or little. Numeric masks can use decimal or a hex string. Enum keys are decimal integers.

    {
      "version": 1,
      "name": "Length-prefixed sample",
      "layers": [
        {
          "name": "Sample",
          "fields": [
            {"name": "length", "type": "uint", "offset": 0, "size": 2, "endian": "little"},
            {"name": "body", "type": "bytes", "offset": 2, "size": "length"}
          ]
        }
      ]
    }

The import_classic(source) function converts contiguous slices and supported dependencies from classic JSON. It skips legacy functions and renders unsupported classic representations as bytes. Dynamic layouts must refer to valid numeric fields and fit each sample.

### Sample comparison

The compare_layout(template, frames) function in polymorph.core.sample_layout consumes original Frame objects and returns a LayoutComparison. Invalid layouts retain the frame number and error in the sample list. The first valid frame is the reference. Field statistics report start and size ranges plus differences in decoded values or raw bytes. Region statuses use absolute frame offsets. Beyond the shortest valid sample, a region is marked as missing. With one valid sample, the report labels its regions as a reference. Comparison bounds are 1,024 samples, 256 MiB of input and a 64 KiB byte region window. Field statistics use the full resolved spans.

ProtocolTemplate.apply(data, preview_bytes=96) clips large byte, hex and text representations while keeping the complete physical spans. Text validation still checks the entire declared field. The protocol sample panel can export a versioned JSON report containing the definition and the comparison results.

## Classification rules

compile_rules(source) returns rules in descending priority order. A rule predicate accepts typed values built by field_values(frame.data, decode(frame).fields). Nested all and any groups combine conditions. Integers support eq, ne, gt, ge, lt and le. Text supports eq, ne and contains. The exists operator works with any field. Results are offline matches.

    {
      "version": 1,
      "rules": [
        {
          "name": "Tagged service traffic",
          "priority": 10,
          "enabled": true,
          "match": {
            "all": [
              {"field": "vlan.id", "op": "eq", "value": 25},
              {"field": "udp.dstport", "op": "eq", "value": 8000}
            ]
          }
        }
      ]
    }

## Sessions and Python samples

`save_session(path, entries, metadata)` atomically replaces a version 4 SQLite file. Entries combine the original frame, optional working copy, annotation flags, workspace note and bounded edit log. Working copies may have a different size from the original within the frame and workspace limits. Capture provenance is stored separately with shared section and interface rows. `load_session(path)` opens the database read-only and accepts versions 1 through 4. Versions 1 and 2 load without capture provenance, and version 1 loads with an empty edit history. The next save writes version 4.

A Python sample source defines analyze(packet), where packet is immutable bytes. Return a value for the console or print to the console. run_source(source, data) runs the source explicitly, with a five-second timeout and a size limit for recorded output. Source uses the running account's rights. Source stays inert in imported projects.

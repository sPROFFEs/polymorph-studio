from hashlib import sha256

from scapy.all import IP, TCP

from polymorph.core.audit_correlation import (
    TIMESTAMP_MARGIN_NS,
    AuditConnection,
    WireDigest,
    correlate_audit_packets,
    verify_http_payload,
)
from polymorph.core.frames import Frame, Span


def test_audit_correlation_requires_both_tcp_endpoints_and_capture_time():
    client = AuditConnection(("127.0.0.2", 51000), ("127.0.0.1", 8000), 10**9, 2 * 10**9)
    service = AuditConnection(("127.0.0.1", 52000), ("127.0.0.1", 8080), 10**9, 2 * 10**9)
    margin = TIMESTAMP_MARGIN_NS
    packets = (
        (1, client.started_ns - margin, client.flow),
        (2, service.ended_ns + margin, service.flow),
        (3, client.ended_ns + margin + 1, client.flow),
        (4, None, client.flow),
        (5, client.started_ns, ("UDP", *client.flow[1:])),
        (6, client.started_ns, ("TCP", ("127.0.0.1", 8000), ("127.0.0.1", 51000))),
        (7, client.started_ns, None),
    )
    assert correlate_audit_packets(packets, (client, service)) == {1, 2}
    assert correlate_audit_packets(packets, (service,)) == {2}
    assert not correlate_audit_packets(packets, ())


def test_http_byte_evidence_requires_a_complete_unambiguous_direction():
    source, destination = ("127.0.0.1", 41000), ("127.0.0.1", 8080)
    sample = b"HTTP/1.1 204 No Content\r\n\r\n"
    expected = WireDigest(len(sample), sha256(sample).digest())

    def frame(number, offset, data):
        packet = (
            IP(src=source[0], dst=destination[0])
            / TCP(sport=source[1], dport=destination[1], flags="PA", seq=100 + offset)
            / data
        )
        raw = bytes(packet)
        return Frame(number, number, 101, len(raw), raw)

    first, last = frame(3, 0, sample[:7]), frame(1, 7, sample[7:])
    duplicate = frame(4, 2, sample[2:10])
    evidence = verify_http_payload((last, first, duplicate), source, destination, expected)
    assert [(part.frame_number, part.span) for part in evidence] == [
        (3, Span(40, 7)),
        (4, Span(45, 3)),
        (1, Span(43, len(sample) - 10)),
    ]
    assert not verify_http_payload((last,), source, destination, expected)
    assert not verify_http_payload((first, last, frame(5, 2, b"?")), source, destination, expected)
    assert not verify_http_payload(
        (first, last, frame(5, len(sample), b"X")), source, destination, expected
    )
    assert not verify_http_payload((first, frame(5, 8, sample[8:])), source, destination, expected)
    assert not verify_http_payload((first, last), destination, source, expected)

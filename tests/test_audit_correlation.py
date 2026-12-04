from polymorph.core.audit_correlation import (
    TIMESTAMP_MARGIN_NS,
    AuditConnection,
    correlate_audit_packets,
)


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

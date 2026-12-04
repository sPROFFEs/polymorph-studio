import json
from dataclasses import replace

from polymorph.core.decode import decode
from polymorph.core.statistics import MAX_BUCKETS, capture_statistics, export_statistics


def test_statistics_counts_directions_sparse_intervals_and_missing_times(tmp_path, frames):
    a, b, c, d = frames
    captures = (
        replace(a, timestamp_ns=-(10**12), wire_length=a.wire_length + 30),
        replace(b, timestamp_ns=None),
        replace(c, timestamp_ns=10**12),
        replace(d, timestamp_ns=-(10**12) + 1),
    )
    report = capture_statistics(tuple((frame, decode(frame)) for frame in reversed(captures)))
    assert report.frames == 4
    assert (report.untimed_frames, report.untimed_bytes) == (1, b.wire_length)
    udp = next(item for item in report.protocols if item.protocol == "UDP")
    assert (udp.frames, udp.wire_bytes) == (2, a.wire_length + 30 + d.wire_length)
    endpoint = next(item for item in report.endpoints if item.address == "198.51.100.20")
    assert (endpoint.sent_frames, endpoint.received_frames) == (1, 1)
    assert (endpoint.sent_bytes, endpoint.received_bytes) == (d.wire_length, a.wire_length + 30)
    assert 2 < len(report.timeline) <= MAX_BUCKETS
    assert report.timeline[0].start_ns == -(10**12)
    assert report.timeline[0].frames == 2 and report.timeline[-1].frames == 1
    assert all(bucket.frames == bucket.wire_bytes == 0 for bucket in report.timeline[1:-1])
    assert sum(bucket.wire_bytes for bucket in report.timeline) + report.untimed_bytes == sum(
        frame.wire_length for frame in captures
    )
    assert report.timeline[-1].start_ns <= 10**12 < report.timeline[-1].end_ns

    path = tmp_path / "report.json"
    export_statistics(path, report)
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["version"] == 1 and saved["frames"] == 4
    assert {item["protocol"] for item in saved["conversations"]} == {"TCP", "UDP"}
    assert saved["timeline"][0]["start_ns"] == -(10**12)
    assert saved["untimed_frames"] == 1


def test_statistics_handles_zero_no_timestamp_and_span_boundaries(frames):
    first = replace(frames[0], timestamp_ns=0)
    second = replace(frames[1], timestamp_ns=72)
    third = replace(frames[2], timestamp_ns=2)
    report = capture_statistics(tuple((frame, decode(frame)) for frame in (first, second, third)))
    assert (report.timeline[0].start_ns, report.timeline[0].end_ns, report.timeline[0].frames) == (
        0,
        2,
        1,
    )
    assert report.timeline[1].frames == 1
    assert report.timeline[-1].frames == 1
    assert not capture_statistics(()).timeline
    untimed = replace(second, timestamp_ns=None)
    assert not capture_statistics(((untimed, decode(untimed)),)).timeline

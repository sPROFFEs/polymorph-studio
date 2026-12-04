"""Internet checksums and validation of complete IPv4/IPv6 packet buffers."""

from dataclasses import dataclass, replace
from zlib import crc32

from polymorph.core.decode import decode
from polymorph.core.frames import Frame, Span


@dataclass(frozen=True, slots=True)
class Check:
    name: str
    detail: str
    valid: bool | None


def checksum(data: bytes) -> int:
    paired = memoryview(data)
    total = sum((paired[i] << 8) | paired[i + 1] for i in range(0, len(data) - 1, 2))
    if len(data) & 1:
        total += data[-1] << 8
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def validate(frame: Frame, fix: bool = False) -> tuple[bytes, tuple[Check, ...]]:
    data, checks = _validate_ip(frame, fix)
    fcs = frame.fcs_span
    if fcs is None or fcs.size != 4 or frame.link_type != 1 or fcs.start < 14:
        if frame.capture.fcs_bits:
            checks += (Check("Link FCS", "Unavailable for this capture or link type", None),)
        return data, checks
    actual = fcs.read(data)
    expected = crc32(data[: fcs.start]).to_bytes(4, "little")
    if fix and actual != expected:
        data = data[: fcs.start] + expected
    return data, checks + (
        Check(
            "Ethernet FCS",
            f"Stored {actual.hex(' ')}; calculated {expected.hex(' ')}",
            fix or actual == expected,
        ),
    )


def _validate_ip(frame: Frame, fix: bool) -> tuple[bytes, tuple[Check, ...]]:
    data = frame.data
    info = decode(frame)
    checks: list[Check] = []
    if any(field.name == "error" for field in info.fields):
        return data, (Check("Structure", info.info, False),)
    ip = next((field for field in info.fields if field.name in ("ip", "ipv6")), None)
    if ip is None or ip.span is None:
        return data, (Check("Structure", "No supported IP header", None),)
    offset = ip.span.start
    ipv4 = ip.name == "ip"
    length_offset = offset + (2 if ipv4 else 4)
    declared = int.from_bytes(data[length_offset : length_offset + 2], "big")
    end = offset + declared + (0 if ipv4 else 40)
    fcs = frame.fcs_span
    truncated_ip = end > (fcs.start if fcs else len(data))
    checks.append(
        Check(
            "Structure",
            "Declared IP bytes exceed the capture"
            if truncated_ip
            else "Declared IP length fits the capture",
            not truncated_ip,
        )
    )

    def check(
        name: str, target: Span, position: int, prefix: bytes = b"", zero_udp: bool = False
    ) -> None:
        nonlocal data
        sample = target.read(data)
        relative = position - target.start
        expected = checksum(prefix + sample[:relative] + bytes(2) + sample[relative + 2 :])
        if name == "UDP" and expected == 0:
            expected = 0xFFFF
        actual = int.from_bytes(data[position : position + 2], "big")
        if zero_udp and actual == 0 and not fix:
            checks.append(Check(name, "Checksum omitted by sender", None))
            return
        if fix and actual != expected:
            data = data[:position] + expected.to_bytes(2, "big") + data[position + 2 :]
        checks.append(
            Check(
                name,
                f"Stored 0x{actual:04x}; calculated 0x{expected:04x}",
                fix or actual == expected,
            )
        )

    if ipv4:
        check("IPv4 header", ip.span, offset + 10)
    transport = next(
        (field for field in info.fields if field.name in ("tcp", "udp", "icmp", "icmpv6")), None
    )
    extensions = {field.label for field in info.fields if field.name == "ipv6.ext"}
    if (
        truncated_ip
        or transport is None
        or transport.span is None
        or extensions.intersection(("IPv6 extension (43)", "IPv6 extension (51)"))
    ):
        checks.append(
            Check("Transport checksum", "Unavailable for this capture or header layout", None)
        )
        return data, tuple(checks)
    if ipv4 and ip.span.size > 20 and transport.name in ("tcp", "udp"):
        options = data[offset + 20 : ip.span.end]
        while options and options[0] != 0:
            if options[0] == 1:
                options = options[1:]
                continue
            if len(options) < 2 or not 2 <= options[1] <= len(options) or options[0] in (131, 137):
                checks.append(
                    Check("Transport checksum", "Unsupported or invalid IPv4 routing options", None)
                )
                return data, tuple(checks)
            options = options[options[1] :]
    start = transport.span.start
    name = transport.name
    size = end - start
    if name == "udp":
        declared_udp = int.from_bytes(data[start + 4 : start + 6], "big")
        if declared_udp != size:
            checks.append(
                Check("UDP length", "UDP length differs from the declared IP payload", False)
            )
            if not 8 <= declared_udp <= size:
                return data, tuple(checks)
        size = declared_udp
    protocol, position = {"tcp": (6, 16), "udp": (17, 6), "icmp": (1, 2), "icmpv6": (58, 2)}[name]
    prefix = b""
    if ipv4 and name in ("tcp", "udp"):
        prefix = data[offset + 12 : offset + 20] + bytes((0, protocol)) + size.to_bytes(2, "big")
    elif not ipv4 and name in ("tcp", "udp", "icmpv6"):
        prefix = (
            data[offset + 8 : offset + 40] + size.to_bytes(4, "big") + bytes((0, 0, 0, protocol))
        )
    check(name.upper(), Span(start, size), start + position, prefix, ipv4 and name == "udp")
    return data, tuple(checks)


def with_data(frame: Frame, data: bytes) -> Frame:
    return replace(frame, data=data)

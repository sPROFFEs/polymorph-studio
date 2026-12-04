"""Read-only inventory of Ethernet ARP and IPv6 neighbor advertisements."""

import json
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path
from typing import IO, Literal

from polymorph.core.capture_metadata import CaptureMetadataBudget
from polymorph.core.decode import decode
from polymorph.core.files import atomic_path
from polymorph.core.frames import Field, Frame, Span
from polymorph.core.storage import MAX_FRAMES
from polymorph.core.validation import validate

MAX_FINDINGS = 10_000


@dataclass(frozen=True, slots=True)
class LinkScope:
    interface: str
    section: int | None
    interface_id: int | None
    vlan: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class Observation:
    number: int
    timestamp_ns: int | None
    protocol: Literal["ARP", "NDP"]
    address: str
    advertised_mac: str
    ethernet_source: str
    span: Span


@dataclass(slots=True)
class Binding:
    scope: LinkScope
    first: Observation
    last: Observation
    count: int = 1


@dataclass(frozen=True, slots=True)
class Finding:
    kind: Literal["multiple_mac", "source_mismatch"]
    scope: LinkScope
    current: Observation
    previous: Observation | None = None


@dataclass(frozen=True, slots=True)
class NeighborAudit:
    examined: int
    observations: int
    bindings: tuple[Binding, ...]
    findings: tuple[Finding, ...]
    omitted_findings: int
    frame_limit_reached: bool


def _arp(arp: Field) -> tuple[str, Span] | None:
    fields = {child.name: child for child in arp.children}
    if fields["arp.hw.type"].value != "1" or fields["arp.opcode"].value not in ("1", "2"):
        return None
    sender = fields.get("arp.src.proto_ipv4")
    hardware = fields.get("arp.src.hw_mac")
    if sender is None or hardware is None or hardware.span is None:
        return None
    address = IPv4Address(sender.value)
    if address.is_unspecified or address.is_multicast or int(address) == 0xFFFFFFFF:
        return None
    return str(address), hardware.span


def _advertisement(
    frame: Frame, ipv6: Field, icmp: Field, payload: Span
) -> tuple[str, Span] | None:
    if ipv6.span is None or icmp.span is None or payload.size < 20:
        return None
    data = frame.data
    offset = icmp.span.start
    ip = ipv6.span.start
    if data[offset : offset + 2] != b"\x88\x00" or data[ip + 7] != 255:
        return None
    destination = IPv6Address(data[ip + 24 : ip + 40])
    if destination.is_multicast and data[payload.start] & 0x40:
        return None
    target = IPv6Address(data[payload.start + 4 : payload.start + 20])
    if target.is_multicast or target.is_unspecified:
        return None

    position = payload.start + 20
    hardware = None
    while position + 2 <= payload.end:
        option, length = data[position : position + 2]
        size = length * 8
        if not size or position + size > payload.end:
            return None
        if option == 2:
            if hardware is not None or size != 8:
                return None
            hardware = Span(position + 2, 6)
        position += size
    if position != payload.end or hardware is None:
        return None
    if not any(check.name == "ICMPV6" and check.valid is True for check in validate(frame)[1]):
        return None
    return str(target), hardware


def observe_neighbor(frame: Frame) -> tuple[LinkScope, Observation] | None:
    if frame.link_type != 1:
        return None
    decoded = decode(frame)
    if any(field.name == "error" for field in decoded.fields):
        return None
    layers = {field.name: field for field in decoded.fields}
    protocol: Literal["ARP", "NDP"]
    if (arp := layers.get("arp")) is not None:
        mapped = _arp(arp)
        protocol = "ARP"
    elif "icmpv6" in layers and "ipv6" in layers and decoded.payload is not None:
        mapped = _advertisement(frame, layers["ipv6"], layers["icmpv6"], decoded.payload)
        protocol = "NDP"
    else:
        return None
    if mapped is None:
        return None
    address, span = mapped
    hardware = span.read(frame.data)
    if hardware[0] & 1 or hardware == bytes(6):
        return None
    ethernet_source = next(
        child.value for child in layers["eth"].children if child.name == "eth.src"
    )
    vlan = tuple(
        int(child.value)
        for layer in decoded.fields
        if layer.name == "vlan"
        for child in layer.children
        if child.name == "vlan.id"
    )
    interface = frame.capture.interface
    scope = LinkScope(
        frame.interface,
        interface.section.index
        if interface is not None and interface.section is not None
        else None,
        interface.index if interface else None,
        vlan,
    )
    return scope, Observation(
        frame.number,
        frame.timestamp_ns,
        protocol,
        address,
        hardware.hex(":"),
        ethernet_source,
        span,
    )


def audit_neighbors(frames: Iterable[Frame]) -> NeighborAudit:
    """Group claims in capture order without inferring which host owns an address."""
    known: dict[tuple[LinkScope, str], dict[str, Binding]] = {}
    mismatches: set[tuple[LinkScope, str, str, str]] = set()
    findings: list[Finding] = []
    budget = CaptureMetadataBudget()
    examined = observations = omitted = 0
    limited = False

    def record(finding: Finding) -> None:
        nonlocal omitted
        if len(findings) < MAX_FINDINGS:
            findings.append(finding)
        else:
            omitted += 1

    for frame in frames:
        if examined == MAX_FRAMES:
            limited = True
            break
        examined += 1
        result = observe_neighbor(frame)
        if result is None:
            continue
        budget.add(frame.interface, frame.capture)
        scope, current = result
        observations += 1
        claims = known.setdefault((scope, current.address), {})
        binding = claims.get(current.advertised_mac)
        if binding is None:
            if claims:
                previous = next(iter(claims.values())).first
                record(Finding("multiple_mac", scope, current, previous))
            claims[current.advertised_mac] = Binding(scope, current, current)
        else:
            binding.last = current
            binding.count += 1
        if current.ethernet_source != current.advertised_mac:
            key = (scope, current.address, current.advertised_mac, current.ethernet_source)
            if key not in mismatches:
                mismatches.add(key)
                record(Finding("source_mismatch", scope, current))
    bindings = tuple(binding for claims in known.values() for binding in claims.values())
    return NeighborAudit(examined, observations, bindings, tuple(findings), omitted, limited)


def write_neighbor_audit(file: IO[str], report: NeighborAudit) -> None:
    scopes = dict.fromkeys(binding.scope for binding in report.bindings)
    scope_ids = {scope: index for index, scope in enumerate(scopes)}
    header = {
        "version": 1,
        "examined": report.examined,
        "observations": report.observations,
        "omitted_findings": report.omitted_findings,
        "frame_limit_reached": report.frame_limit_reached,
        "scopes": [asdict(scope) for scope in scopes],
    }
    file.write(json.dumps(header)[:-1])
    groups: tuple[tuple[str, Sequence[Binding | Finding]], ...] = (
        ("bindings", report.bindings),
        ("findings", report.findings),
    )
    for key, entries in groups:
        file.write(f',\n  "{key}": [')
        for index, entry in enumerate(entries):
            file.write(",\n    " if index else "\n    ")
            item = asdict(entry)
            item["scope"] = scope_ids[entry.scope]
            json.dump(item, file, ensure_ascii=False, separators=(",", ":"))
        file.write("\n  ]")
    file.write("\n}\n")


def export_neighbor_audit(path: Path, report: NeighborAudit) -> None:
    with atomic_path(path) as temporary, temporary.open("w", encoding="utf-8") as file:
        write_neighbor_audit(file, report)

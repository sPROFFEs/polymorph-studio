"""Review gateway and resolver declarations in captured DHCPv4 and IPv6 traffic."""

import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path
from typing import IO, Literal

from polymorph.core.capture_metadata import CaptureMetadataBudget
from polymorph.core.decode import decode
from polymorph.core.files import atomic_path
from polymorph.core.frames import Field, Frame, PacketInfo, Span
from polymorph.core.link_scope import LinkScope, ethernet_scope
from polymorph.core.storage import MAX_FRAMES
from polymorph.core.validation import validate

MAX_CONFIGURATIONS = 10_000
MAX_ADDRESS_REFERENCES = 100_000
DHCP_COOKIE = bytes.fromhex("63825363")

MessageKind = Literal["dhcp_offer", "dhcp_ack", "ipv6_ra"]
Role = Literal["gateway", "dns"]
Signature = tuple[tuple[Role, str, bool], ...]


@dataclass(frozen=True, slots=True)
class AnnouncedAddress:
    role: Role
    address: str
    lifetime_seconds: int | None
    span: Span

    @property
    def withdrawn(self) -> bool:
        return self.lifetime_seconds == 0


@dataclass(frozen=True, slots=True)
class Announcement:
    frame: int
    timestamp_ns: int | None
    kind: MessageKind
    advertiser: str
    packet_source: str
    advertiser_span: Span
    addresses: tuple[AnnouncedAddress, ...]
    relay: str | None = None

    @property
    def signature(self) -> Signature:
        return tuple((item.role, item.address, item.withdrawn) for item in self.addresses)


@dataclass(slots=True)
class Configuration:
    scope: LinkScope
    first: Announcement
    last: Announcement
    count: int = 1
    earlier: Announcement | None = None


@dataclass(frozen=True, slots=True)
class ProvisioningAudit:
    examined: int
    observed: int
    configurations: tuple[Configuration, ...]
    omitted: int
    frame_limit_reached: bool


def _dhcp_options(data: bytes, window: Span) -> dict[int, Span] | None:
    options: dict[int, Span] = {}
    position = window.start
    while position < window.end:
        code = data[position]
        position += 1
        if code == 0:
            continue
        if code == 255:
            return options
        if position >= window.end:
            return None
        length = data[position]
        position += 1
        if position + length > window.end or code == 52:
            return None
        if code in (3, 6, 53, 54, 121):
            if code in options:
                return None
            options[code] = Span(position, length)
        position += length
    return None


def _dhcp_addresses(data: bytes, span: Span, role: Role) -> tuple[AnnouncedAddress, ...] | None:
    if span.size == 0 or span.size % 4:
        return None
    records = []
    for position in range(span.start, span.end, 4):
        evidence = Span(position, 4)
        address = IPv4Address(evidence.read(data))
        if address.is_unspecified or address.is_multicast or int(address) == 0xFFFFFFFF:
            return None
        records.append(AnnouncedAddress(role, str(address), None, evidence))
    return tuple(records)


def _classless_gateways(data: bytes, span: Span) -> tuple[AnnouncedAddress, ...] | None:
    if span.size < 5:
        return None
    position = span.start
    gateways = []
    while position < span.end:
        prefix = data[position]
        start = position + 1 + (prefix + 7) // 8
        if prefix > 32 or start + 4 > span.end:
            return None
        if prefix == 0:
            evidence = Span(start, 4)
            address = IPv4Address(evidence.read(data))
            if address.is_multicast or int(address) == 0xFFFFFFFF:
                return None
            if not address.is_unspecified:
                gateways.append(AnnouncedAddress("gateway", str(address), None, evidence))
        position = start + 4
    return tuple(gateways)


def _dhcp(frame: Frame, info: PacketInfo, udp: Field, payload: Span) -> Announcement | None:
    if (
        udp.span is None
        or (info.source_port, info.destination_port) not in ((67, 68), (67, 67))
        or payload.size < 241
    ):
        return None
    data = frame.data
    start = payload.start
    if data[start] != 2 or data[start + 236 : start + 240] != DHCP_COOKIE:
        return None
    relay = IPv4Address(data[start + 24 : start + 28])
    if info.destination_port == 67 and relay.is_unspecified:
        return None
    udp_start = udp.span.start
    if int.from_bytes(data[udp_start + 4 : udp_start + 6], "big") != 8 + payload.size:
        return None
    options = _dhcp_options(data, Span(start + 240, payload.size - 240))
    if options is None:
        return None
    message = options.get(53)
    server = options.get(54)
    if message is None or server is None or message.size != 1 or server.size != 4:
        return None
    message_type = message.read(data)
    if message_type not in (b"\x02", b"\x05"):
        return None
    advertiser = IPv4Address(server.read(data))
    if advertiser.is_unspecified or advertiser.is_multicast or int(advertiser) == 0xFFFFFFFF:
        return None

    if 121 in options:
        gateways = _classless_gateways(data, options[121])
    else:
        gateways = _dhcp_addresses(data, options[3], "gateway") if 3 in options else ()
    resolvers = _dhcp_addresses(data, options[6], "dns") if 6 in options else ()
    if gateways is None or resolvers is None:
        return None

    checks = {check.name: check.valid for check in validate(frame)[1]}
    if (
        checks.get("Structure") is not True
        or checks.get("IPv4 header") is not True
        or "UDP" not in checks
        or checks["UDP"] is False
    ):
        return None
    return Announcement(
        frame.number,
        frame.timestamp_ns,
        "dhcp_offer" if message_type == b"\x02" else "dhcp_ack",
        str(advertiser),
        info.source,
        server,
        (*gateways, *resolvers),
        None if relay.is_unspecified else str(relay),
    )


def _rdnss_addresses(data: bytes, options: Span) -> tuple[AnnouncedAddress, ...] | None:
    addresses = []
    position = options.start
    while position < options.end:
        if position + 2 > options.end:
            return None
        code, length = data[position : position + 2]
        size = length * 8
        if not size or position + size > options.end:
            return None
        if code == 25:
            if length < 3 or length % 2 == 0:
                return None
            lifetime = int.from_bytes(data[position + 4 : position + 8], "big")
            for offset in range(position + 8, position + size, 16):
                evidence = Span(offset, 16)
                address = IPv6Address(evidence.read(data))
                if address.is_unspecified or address.is_multicast:
                    return None
                addresses.append(AnnouncedAddress("dns", str(address), lifetime, evidence))
        position += size
    return tuple(addresses)


def _router(frame: Frame, ipv6: Field, icmp: Field, payload: Span) -> Announcement | None:
    if ipv6.span is None or icmp.span is None or payload.size < 12:
        return None
    data = frame.data
    ip = ipv6.span.start
    offset = icmp.span.start
    if data[offset : offset + 2] != b"\x86\x00" or data[ip + 7] != 255:
        return None
    origin_span = Span(ip + 8, 16)
    router = IPv6Address(origin_span.read(data))
    if not router.is_link_local:
        return None
    option_start = payload.start + 12
    dns = _rdnss_addresses(data, Span(option_start, payload.end - option_start))
    if dns is None:
        return None
    if not any(check.name == "ICMPV6" and check.valid is True for check in validate(frame)[1]):
        return None
    lifetime_span = Span(payload.start + 2, 2)
    lifetime = int.from_bytes(lifetime_span.read(data), "big")
    default = AnnouncedAddress("gateway", str(router), lifetime, lifetime_span)
    return Announcement(
        frame.number,
        frame.timestamp_ns,
        "ipv6_ra",
        str(router),
        str(router),
        origin_span,
        (default, *dns),
    )


def observe_provisioning(frame: Frame) -> tuple[LinkScope, Announcement] | None:
    if frame.link_type != 1:
        return None
    info = decode(frame)
    if info.payload is None or any(field.name == "error" for field in info.fields):
        return None
    layers = {field.name: field for field in info.fields}
    if "ip" in layers and "udp" in layers:
        announcement = _dhcp(frame, info, layers["udp"], info.payload)
    elif "ipv6" in layers and "icmpv6" in layers:
        announcement = _router(frame, layers["ipv6"], layers["icmpv6"], info.payload)
    else:
        return None
    if announcement is None:
        return None
    return ethernet_scope(frame, info.fields), announcement


def audit_provisioning(frames: Iterable[Frame]) -> ProvisioningAudit:
    groups: dict[
        tuple[LinkScope, MessageKind, str, str | None], dict[Signature, Configuration]
    ] = {}
    configurations: list[Configuration] = []
    budget = CaptureMetadataBudget()
    examined = observed = omitted = references = 0
    limited = False
    for frame in frames:
        if examined == MAX_FRAMES:
            limited = True
            break
        examined += 1
        result = observe_provisioning(frame)
        if result is None:
            continue
        budget.add(frame.interface, frame.capture)
        scope, current = result
        observed += 1
        group_key = (scope, current.kind, current.advertiser, current.relay)
        variants = groups.get(group_key)
        signature = current.signature
        configuration = variants.get(signature) if variants else None
        if configuration is not None:
            configuration.last = current
            configuration.count += 1
            continue
        cost = len(current.addresses)
        if len(configurations) == MAX_CONFIGURATIONS or references + cost > MAX_ADDRESS_REFERENCES:
            omitted += 1
            continue
        if variants is None:
            variants = groups[group_key] = {}
        earlier = next(iter(variants.values())).first if variants else None
        configuration = Configuration(scope, current, current, earlier=earlier)
        variants[signature] = configuration
        configurations.append(configuration)
        references += cost
    return ProvisioningAudit(examined, observed, tuple(configurations), omitted, limited)


def write_provisioning_audit(file: IO[str], report: ProvisioningAudit) -> None:
    scopes = dict.fromkeys(configuration.scope for configuration in report.configurations)
    ids = {scope: index for index, scope in enumerate(scopes)}
    header = {
        "version": 1,
        "examined": report.examined,
        "observed": report.observed,
        "omitted": report.omitted,
        "frame_limit_reached": report.frame_limit_reached,
        "scopes": [asdict(scope) for scope in scopes],
    }
    file.write(json.dumps(header)[:-1] + ',\n  "configurations": [')
    for index, configuration in enumerate(report.configurations):
        file.write(",\n    " if index else "\n    ")
        item = asdict(configuration)
        item["scope"] = ids[configuration.scope]
        json.dump(item, file, ensure_ascii=False, separators=(",", ":"))
    file.write("\n  ]\n}\n")


def export_provisioning_audit(path: Path, report: ProvisioningAudit) -> None:
    with atomic_path(path) as temporary, temporary.open("w", encoding="utf-8") as file:
        write_provisioning_audit(file, report)

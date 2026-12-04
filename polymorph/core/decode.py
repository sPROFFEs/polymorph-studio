"""Offline header dissection with physical spans for the supported link types."""

from dataclasses import dataclass, field
from ipaddress import ip_address

from polymorph.core.frames import ByteOrder, Field, Frame, PacketInfo, Span


@dataclass
class Decoder:
    data: bytes
    layers: list[Field] = field(default_factory=list)
    source: str = ""
    destination: str = ""
    protocol: str = ""
    details: str = ""
    source_port: int | None = None
    destination_port: int | None = None
    payload: Span | None = None

    def need(self, start: int, size: int, limit: int, label: str) -> None:
        if start + size > limit:
            raise ValueError(f"{label} is truncated or has an invalid length")

    def integer(self, offset: int, size: int) -> int:
        return int.from_bytes(self.data[offset : offset + size], "big")

    def field(
        self,
        name: str,
        offset: int,
        size: int,
        kind: str = "uint",
        mask: int | None = None,
        label: str = "",
    ) -> Field:
        raw = self.data[offset : offset + size]
        if kind in ("ipv4", "ipv6"):
            value = str(ip_address(raw))
        elif kind == "mac":
            value = raw.hex(":")
        else:
            number = int.from_bytes(raw, "big")
            if mask:
                number = (number & mask) >> ((mask & -mask).bit_length() - 1)
            value = str(number) if kind == "uint" else f"0x{number:0{size * 2}x}"
        return Field(name, label or name, value, Span(offset, size), kind, mask=mask)

    def layer(self, name: str, label: str, start: int, size: int, *fields: Field) -> None:
        self.protocol = label
        self.layers.append(Field(name, label, span=Span(start, size), children=fields))

    def link(self, link_type: int, limit: int) -> tuple[int, int]:
        if link_type == 1:
            self.need(0, 14, limit, "Ethernet")
            destination = self.field("eth.dst", 0, 6, "mac")
            source = self.field("eth.src", 6, 6, "mac")
            self.source, self.destination = source.value, destination.value
            self.layer(
                "eth", "Ethernet", 0, 14, destination, source, self.field("eth.type", 12, 2, "hex")
            )
            offset, kind = 14, self.integer(12, 2)
            while kind in (0x8100, 0x88A8, 0x9100):
                self.need(offset, 4, limit, "VLAN")
                self.layer(
                    "vlan",
                    "VLAN",
                    offset,
                    4,
                    self.field("vlan.priority", offset, 2, mask=0xE000),
                    self.field("vlan.dei", offset, 2, mask=0x1000),
                    self.field("vlan.id", offset, 2, mask=0x0FFF),
                    self.field("vlan.etype", offset + 2, 2, "hex"),
                )
                kind = self.integer(offset + 2, 2)
                offset += 4
                if len(self.layers) > 32:
                    raise ValueError("Too many nested VLAN tags")
            return offset, kind
        if link_type in (113, 276):
            size, position = (16, 14) if link_type == 113 else (20, 0)
            self.need(0, size, limit, "Linux cooked capture")
            self.layer(
                "sll", "Linux cooked", 0, size, self.field("sll.protocol", position, 2, "hex")
            )
            return size, self.integer(position, 2)
        if link_type in (0, 108):
            self.need(0, 4, limit, "Loopback")
            endian: ByteOrder = "big" if link_type == 108 else "little"
            family = int.from_bytes(self.data[:4], endian)
            families = {2: 0x800, 10: 0x86DD, 24: 0x86DD, 28: 0x86DD, 30: 0x86DD}
            if family not in families and link_type == 0:
                family = self.integer(0, 4)
            self.layer("null", "Loopback", 0, 4)
            return 4, families.get(family, 0)
        if link_type in (101, 228, 229):
            self.need(0, 1, limit, "Raw IP")
            version = self.data[0] >> 4
            if (link_type == 228 and version != 4) or (link_type == 229 and version != 6):
                raise ValueError("Raw IP version does not match the capture link type")
            return 0, {4: 0x800, 6: 0x86DD}.get(version, 0)
        self.protocol = f"Link {link_type}"
        return 0, 0

    def ipv4(self, start: int, limit: int) -> tuple[int, int, int]:
        self.need(start, 20, limit, "IPv4")
        size = (self.data[start] & 15) * 4
        total = self.integer(start + 2, 2)
        if self.data[start] >> 4 != 4 or size < 20 or total < size:
            raise ValueError("Invalid IPv4 version, header length or total length")
        self.need(start, size, limit, "IPv4 options")
        source = self.field("ip.src", start + 12, 4, "ipv4")
        destination = self.field("ip.dst", start + 16, 4, "ipv4")
        fragment = self.integer(start + 6, 2)
        self.source, self.destination = source.value, destination.value
        options = (
            (Field("ip.options", "Options", span=Span(start + 20, size - 20)),) if size > 20 else ()
        )
        self.layer(
            "ip",
            "IPv4",
            start,
            size,
            self.field("ip.version", start, 1, mask=0xF0),
            self.field("ip.hdr_len", start, 1, mask=15, label="Header length (words)"),
            self.field("ip.dsfield", start + 1, 1, "hex"),
            self.field("ip.len", start + 2, 2),
            self.field("ip.id", start + 4, 2, "hex"),
            self.field("ip.flags", start + 6, 2, "hex", 0xE000),
            self.field("ip.frag_offset", start + 6, 2, mask=0x1FFF),
            self.field("ip.ttl", start + 8, 1),
            self.field("ip.proto", start + 9, 1),
            self.field("ip.checksum", start + 10, 2, "hex"),
            source,
            destination,
            *options,
        )
        if start + total > limit:
            self.details = "Truncated IPv4 payload"
        protocol = self.data[start + 9]
        if fragment & 0x3FFF:
            self.details = "IPv4 fragment; reassembly unavailable"
            protocol = -1
        return start + size, min(limit, start + total), protocol

    def ipv6(self, start: int, limit: int) -> tuple[int, int, int]:
        self.need(start, 40, limit, "IPv6")
        size = self.integer(start + 4, 2)
        if self.data[start] >> 4 != 6:
            raise ValueError("Invalid IPv6 version")
        source = self.field("ipv6.src", start + 8, 16, "ipv6")
        destination = self.field("ipv6.dst", start + 24, 16, "ipv6")
        self.source, self.destination = source.value, destination.value
        self.layer(
            "ipv6",
            "IPv6",
            start,
            40,
            self.field("ipv6.version", start, 1, mask=0xF0),
            self.field("ipv6.tclass", start, 4, "hex", 0x0FF00000),
            self.field("ipv6.flow", start, 4, "hex", 0x000FFFFF),
            self.field("ipv6.plen", start + 4, 2),
            self.field("ipv6.nxt", start + 6, 1),
            self.field("ipv6.hlim", start + 7, 1),
            source,
            destination,
        )
        protocol = self.data[start + 6]
        offset = start + 40
        end = min(limit, offset + size)
        if offset + size > limit:
            self.details = "Truncated IPv6 payload"
        if size == 0:
            if protocol != 59:
                self.details = "Empty IPv6 payload or unsupported jumbogram"
            return offset, end, -1
        for _ in range(32):
            if protocol not in (0, 43, 44, 51, 60, 135):
                return offset, end, protocol
            self.need(offset, 2, end, "IPv6 extension")
            following, length = self.data[offset : offset + 2]
            if protocol == 44:
                length = 8
            elif protocol == 51:
                length = (length + 2) * 4
            else:
                length = (length + 1) * 8
            self.need(offset, length, end, "IPv6 extension")
            fields = [self.field("ipv6.ext.nxt", offset, 1)]
            if protocol == 44:
                fields.extend(
                    (
                        self.field("ipv6.frag.offset", offset + 2, 2, mask=0xFFF8),
                        self.field("ipv6.frag.more", offset + 2, 2, mask=1),
                        self.field("ipv6.frag.id", offset + 4, 4, "hex"),
                    )
                )
            self.layer("ipv6.ext", f"IPv6 extension ({protocol})", offset, length, *fields)
            offset += length
            if protocol == 44:
                self.details = "IPv6 fragment; reassembly unavailable"
                return offset, end, -1
            protocol = following
        raise ValueError("Too many IPv6 extension headers")

    def arp(self, start: int, limit: int) -> None:
        self.need(start, 8, limit, "ARP")
        hardware, address = self.data[start + 4 : start + 6]
        size = 8 + 2 * (hardware + address)
        self.need(start, size, limit, "ARP addresses")
        fields = [
            self.field("arp.hw.type", start, 2),
            self.field("arp.proto.type", start + 2, 2, "hex"),
            self.field("arp.hw.size", start + 4, 1),
            self.field("arp.proto.size", start + 5, 1),
            self.field("arp.opcode", start + 6, 2),
        ]
        if hardware == 6 and address == 4 and self.integer(start + 2, 2) == 0x800:
            fields.extend(
                (
                    self.field("arp.src.hw_mac", start + 8, 6, "mac"),
                    self.field("arp.src.proto_ipv4", start + 14, 4, "ipv4"),
                    self.field("arp.dst.hw_mac", start + 18, 6, "mac"),
                    self.field("arp.dst.proto_ipv4", start + 24, 4, "ipv4"),
                )
            )
            self.source, self.destination = fields[-3].value, fields[-1].value
        self.layer("arp", "ARP", start, size, *fields)

    def transport(self, start: int, end: int, protocol: int) -> None:
        if protocol == 6:
            self.need(start, 20, end, "TCP")
            size = (self.data[start + 12] >> 4) * 4
            if size < 20:
                raise ValueError("Invalid TCP header length")
            self.need(start, size, end, "TCP options")
            flags = tuple(
                self.field(f"tcp.flags.{name}", start + 13, 1, mask=1 << i)
                for i, name in enumerate(("fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr"))
            )
            options = (
                (Field("tcp.options", "Options", span=Span(start + 20, size - 20)),)
                if size > 20
                else ()
            )
            self.layer(
                "tcp",
                "TCP",
                start,
                size,
                self.field("tcp.srcport", start, 2),
                self.field("tcp.dstport", start + 2, 2),
                self.field("tcp.seq_raw", start + 4, 4),
                self.field("tcp.ack_raw", start + 8, 4),
                self.field("tcp.hdr_len", start + 12, 1, mask=0xF0, label="Header length (words)"),
                *flags,
                self.field("tcp.window_size_value", start + 14, 2),
                self.field("tcp.checksum", start + 16, 2, "hex"),
                self.field("tcp.urgent_pointer", start + 18, 2),
                *options,
            )
        elif protocol == 17:
            size = 8
            self.need(start, size, end, "UDP")
            declared = self.integer(start + 4, 2)
            if declared < size:
                raise ValueError("Invalid UDP length")
            if start + declared > end:
                self.details = "Truncated UDP payload"
            end = min(end, start + declared)
            self.layer(
                "udp",
                "UDP",
                start,
                size,
                self.field("udp.srcport", start, 2),
                self.field("udp.dstport", start + 2, 2),
                self.field("udp.length", start + 4, 2),
                self.field("udp.checksum", start + 6, 2, "hex"),
            )
        elif protocol in (1, 58):
            size = 4
            name, label = ("icmp", "ICMP") if protocol == 1 else ("icmpv6", "ICMPv6")
            self.need(start, size, end, label)
            self.layer(
                name,
                label,
                start,
                size,
                self.field(name + ".type", start, 1),
                self.field(name + ".code", start + 1, 1),
                self.field(name + ".checksum", start + 2, 2, "hex"),
            )
        elif protocol == 59:
            return
        else:
            size = 0
        if protocol in (6, 17):
            self.source_port, self.destination_port = (
                self.integer(start, 2),
                self.integer(start + 2, 2),
            )
            self.details = self.details or f"{self.source_port} → {self.destination_port}"
        self.payload = Span(start + size, end - start - size)
        if self.payload.size:
            self.layers.append(Field("data", "Payload bytes", span=self.payload))


def decode(frame: Frame, include_fields: bool = True) -> PacketInfo:
    reader = Decoder(frame.data)
    fcs = frame.fcs_span
    limit = fcs.start if fcs else len(frame.data)
    try:
        start, kind = reader.link(frame.link_type, limit)
        if kind in (0x800, 0x86DD):
            start, end, protocol = (
                reader.ipv4(start, limit) if kind == 0x800 else reader.ipv6(start, limit)
            )
            if (kind == 0x800 and protocol == 58) or (kind == 0x86DD and protocol == 1):
                raise ValueError("ICMP protocol does not match the IP version")
            reader.transport(start, end, protocol)
        elif kind == 0x806:
            reader.arp(start, limit)
        else:
            reader.payload = Span(start, limit - start)
    except ValueError as error:
        reader.details = str(error)
        reader.layers.append(Field("error", "Decode error", reader.details))
    if fcs and include_fields:
        reader.layers.append(Field("frame.fcs", "Captured FCS", fcs.read(frame.data).hex(" "), fcs))
    if not reader.details and len(frame.data) < frame.wire_length:
        reader.details = "Capture truncated"
    return PacketInfo(
        reader.source,
        reader.destination,
        reader.protocol,
        reader.details,
        tuple(reader.layers) if include_fields else (),
        reader.payload,
        reader.source_port,
        reader.destination_port,
    )

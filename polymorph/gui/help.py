"""Offline protocol reference and context-sensitive help."""

import html
from unicodedata import combining, normalize

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QSplitter,
    QTextBrowser,
    QVBoxLayout,
)

from polymorph.gui import help_es

RFC = "https://www.rfc-editor.org/rfc/rfc"
# Layer, summary, ordered wire layout (bytes where fixed), ports, example, guidance, source.
PROTOCOLS = {
    "eth": (
        "Ethernet",
        "2 · Data link",
        "Carries frames between devices on a local link.",
        "Destination 6 | Source 6 | EtherType/Length 2 | Data | FCS 4",
        "Destination and source identify link endpoints. EtherType 0x0800 carries IPv4 and 0x86DD carries IPv6. VLAN tags add four bytes per tag.",
        "—",
        "ff ff ff ff ff ff  02 00 00 00 00 01  08 06 (broadcast ARP header)",
        "Capture NICs commonly strip FCS. A source MAC can be forged.",
        "https://standards.ieee.org/standard/802_3-2022.html",
    ),
    "arp": (
        "ARP",
        "2 · Data link",
        "Resolves protocol addresses to link addresses on the local network.",
        "Hardware type 2 | Protocol type 2 | Addr sizes 1+1 | Opcode 2 | Sender addresses | Target addresses",
        "Ethernet/IPv4 uses hardware type 1, protocol 0x0800, address lengths 6 and 4. Opcode 1 requests; 2 replies.",
        "—",
        "00 01 08 00 06 04 00 01 (Ethernet/IPv4 request header)",
        "ARP replies have no built-in authentication. Verify unexpected address changes.",
        RFC + "826.html",
    ),
    "ip": (
        "IPv4",
        "3 · Network",
        "Routes connectionless datagrams addressed with 32-bit addresses.",
        "Version/IHL 1 | DS field 1 | Length 2 | ID 2 | Flags/offset 2 | TTL 1 | Protocol 1 | Checksum 2 | Source 4 | Destination 4 | Options",
        "IHL counts 32-bit words. Total length includes the header. TTL decreases at hops. The header checksum covers IHL bytes only.",
        "—",
        "45 00 00 1c 12 34 00 00 40 11 (IHL 5, length 28, UDP)",
        "Fragment offset uses eight-byte units. Compare captured length with declared length before accessing payload.",
        RFC + "791.html",
    ),
    "ipv6": (
        "IPv6",
        "3 · Network",
        "Routes datagrams with 128-bit addresses and an extensible header chain.",
        "Version/Traffic Class/Flow Label 4 | Payload Length 2 | Next Header 1 | Hop Limit 1 | Source 16 | Destination 16",
        "Payload Length excludes the fixed 40-byte header. Next Header identifies an extension header or upper-layer protocol.",
        "—",
        "60 00 00 00 00 08 11 40 (fixed header prefix, UDP, hop limit 64)",
        "Only the source fragments. Upper-layer checksums and extension chains require complete context.",
        RFC + "8200.html",
    ),
    "icmp": (
        "ICMP",
        "3 · Network",
        "Reports IPv4 delivery issues and supplies diagnostics.",
        "Type 1 | Code 1 | Checksum 2 | Type-specific bytes",
        "Type selects the message structure and Code refines the reason. Echo requests have type 8 and echo replies type 0.",
        "—",
        "08 00 f7 ff 00 00 00 00 (minimal echo request)",
        "Quoted packets may be truncated. Message reception alone does not authenticate the sender.",
        RFC + "792.html",
    ),
    "icmpv6": (
        "ICMPv6",
        "3 · Network",
        "Supplies IPv6 errors and informational messages.",
        "Type 1 | Code 1 | Checksum 2 | Type-specific bytes",
        "Error types are below 128. Echo request is 128 and reply is 129. Checksum uses an IPv6 pseudo-header.",
        "—",
        "80 00 (echo request type and code)",
        "Packet Too Big is required for path MTU discovery. Validate the message and context before reacting.",
        RFC + "4443.html",
    ),
    "tcp": (
        "TCP",
        "4 · Transport",
        "Provides a reliable ordered byte stream between two endpoints.",
        "Ports 2+2 | Sequence 4 | Acknowledgment 4 | Header length/flags 2 | Window 2 | Checksum 2 | Urgent pointer 2 | Options",
        "Data offset counts 32-bit words. Sequence numbers index bytes modulo 2³². Acknowledgment is the next expected sequence number.",
        "Application-dependent",
        "c0 00 01 bb 00 00 00 01 (source 49152, destination 443, sequence 1)",
        "Retransmission and missing frames complicate stream reconstruction. The checksum does not authenticate data.",
        RFC + "9293.html",
    ),
    "udp": (
        "UDP",
        "4 · Transport",
        "Transfers independent datagrams with endpoint ports.",
        "Source port 2 | Destination port 2 | Length 2 | Checksum 2 | Data",
        "Length includes the eight-byte header. Under IPv4 a zero checksum indicates omission. IPv6 generally requires the checksum.",
        "Application-dependent",
        "00 35 c0 00 00 08 00 00 (empty IPv4 UDP datagram with omitted checksum)",
        "There is no delivery or ordering guarantee. Correlate requests and responses at the application layer.",
        RFC + "768.html",
    ),
    "dns": (
        "DNS",
        "7 · Application",
        "Maps names to resource records such as address and mail-exchange records.",
        "ID 2 | Flags 2 | QDCOUNT 2 | ANCOUNT 2 | NSCOUNT 2 | ARCOUNT 2 | Sections",
        "ID correlates messages. QR distinguishes response from query. Counts describe section entries. Name compression pointers refer to message offsets.",
        "53 UDP/TCP",
        "12 34 01 00 00 01 00 00 00 00 00 00 (one-question DNS header)",
        "DNSSEC validation and encrypted transport solve different problems. Counts and pointers need bounds checks.",
        RFC + "1035.html",
    ),
    "dhcp": (
        "DHCP",
        "7 · Application",
        "Assigns IPv4 configuration and timed address leases.",
        "BOOTP fixed header 236 | Magic cookie 4 | Options",
        "Transaction ID correlates client/server messages. Option 53 identifies the DHCP message type. Options use type-length-value encoding, with special Pad and End codes.",
        "67 server / 68 client UDP",
        "63 82 53 63 35 01 01 ff (cookie, Discover option, End)",
        "Untrusted offers can change host configuration. Inspect server identification, leases and source network.",
        RFC + "2131.html",
    ),
    "http": (
        "HTTP",
        "7 · Application",
        "Transfers requests and responses. This article summarizes HTTP/1.1 wire syntax.",
        "Start line | Header lines | Empty line | Optional body",
        "A request begins with method, target and version. A response begins with status line. Content-Length and transfer coding affect framing.",
        "80 TCP (HTTP); 443 for HTTPS",
        "GET / HTTP/1.1\\r\\nHost: example.com\\r\\n\\r\\n",
        "Conflicting framing headers require careful handling. HTTPS captures generally expose encrypted records rather than HTTP contents.",
        RFC + "9112.html",
    ),
    "tls": (
        "TLS",
        "6 · Presentation (approximate)",
        "Authenticates peers and protects application traffic in transit.",
        "Content type 1 | Legacy record version 2 | Length 2 | Fragment",
        "Record Length excludes the five-byte header. TLS 1.3 encrypted records use an outer application-data type and carry the true type inside.",
        "Service-dependent; 443 common",
        "16 03 03 00 2a (handshake record header declaring 42 bytes)",
        "Record metadata alone does not expose encrypted application bytes.",
        RFC + "8446.html",
    ),
    "mqtt": (
        "MQTT",
        "7 · Application",
        "Publishes messages to topics through a broker.",
        "Packet type/flags 1 | Remaining Length 1–4 | Variable header | Payload",
        "Remaining Length counts bytes after its own encoding. Packet type dictates permitted flags and remaining header fields.",
        "1883 TCP; 8883 with TLS",
        "c0 00 (PINGREQ)",
        "Use broker access controls and TLS where required. Topic names alone do not identify the publisher.",
        "https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html",
    ),
    "coap": (
        "CoAP",
        "7 · Application",
        "Provides request/response semantics for constrained endpoints.",
        "Version/Type/Token length 1 | Code 1 | Message ID 2 | Token | Options | Payload",
        "The Message ID supports deduplication, and the token correlates requests and responses. Options use delta encoding.",
        "5683 UDP; 5684 for CoAP over DTLS",
        "40 01 12 34 (confirmable GET, empty token)",
        "Unauthenticated messages can be spoofed. Use DTLS or an application security mechanism as appropriate.",
        RFC + "7252.html",
    ),
    "modbus": (
        "Modbus TCP",
        "7 · Application",
        "Exchanges device data and control requests using the Modbus application protocol over TCP.",
        "Transaction ID 2 | Protocol ID 2 | Length 2 | Unit ID 1 | Function code 1 | Data",
        "The MBAP length counts Unit ID and PDU bytes. Protocol ID 0 identifies Modbus. Function code determines the data structure.",
        "502 TCP",
        "00 01 00 00 00 06 01 03 00 00 00 01 (read one holding register)",
        "Standard Modbus TCP lacks cryptographic authentication. Separate management and control networks.",
        "https://www.modbus.org/modbus-specifications",
    ),
    "bacnet": (
        "BACnet",
        "7 · Application with network and link components",
        "Interconnects building automation devices.",
        "BACnet/IP BVLC Type 1 | Function 1 | Length 2 | NPDU | APDU",
        "On classic BACnet/IP, 0x81 identifies the BVLC type and Length includes the BVLC header. APDU structure depends on its service and PDU type.",
        "47808 UDP (classic BACnet/IP)",
        "81 0b 00 08 01 20 ff ff (illustrative broadcast prefix; incomplete NPDU)",
        "Classic BACnet/IP and BACnet Secure Connect use different trust models. Avoid treating a visible object identifier as authentication.",
        "https://www.ashrae.org/technical-resources/bookstore/bacnet",
    ),
    "dnp3": (
        "DNP3",
        "7 · Application with transport and data-link components",
        "Exchanges telemetry and control messages between outstations and masters.",
        "Start 2 | Length 1 | Link control 1 | Destination 2 | Source 2 | CRC 2 | Data/CRC blocks",
        "The link prefix uses 0x05 0x64. Addresses are little-endian. Data blocks carry separate CRC fields, so wire offsets differ from reassembled application offsets.",
        "20000 TCP/UDP",
        "05 64 05 c0 01 00 00 04 (link header prefix without CRC)",
        "CRC detects corruption. Validate Secure Authentication separately where the deployment uses it.",
        "https://www.dnp.org/",
    ),
    "snmp": (
        "SNMP",
        "7 · Application",
        "Reads and manages structured information from networked devices.",
        "ASN.1 BER sequence | Version | Version-specific header/security | PDU",
        "Request ID correlates requests and responses. Variable bindings pair object identifiers with values. SNMPv3 uses a different message envelope.",
        "161 requests / 162 notifications, usually UDP",
        "30 … 02 01 01 … (BER sequence with SNMPv2c version field)",
        "SNMPv1/v2c community strings can be visible on the wire. SNMPv3 protection depends on the security level.",
        RFC + "3416.html",
    ),
    "ntp": (
        "NTP",
        "7 · Application",
        "Synchronizes clocks using timed request/response messages.",
        "Flags/Version/Mode 1 | Stratum/Poll/Precision 3 | Root delay/dispersion 8 | Reference ID 4 | Timestamps 32",
        "Mode 3 is a client request and 4 is a server response. Four timestamps are used to estimate delay and offset.",
        "123 UDP",
        "23 00 06 ec (NTP version 4 client header prefix)",
        "Untrusted responses can spoil clock synchronization. Time sources and any authentication need independent verification.",
        RFC + "5905.html",
    ),
    "quic": (
        "QUIC",
        "4 · Transport (above UDP)",
        "Offers secure multiplexed streams with integrated TLS.",
        "Long header: flags 1 | version 4 | destination CID length/bytes | source CID length/bytes | type-specific fields",
        "Long and short headers use different layouts. Connection IDs can survive address changes. Packet number bits are protected.",
        "UDP service port; 443 common",
        "c0 00 00 00 01 08 … (illustrative version-1 long-header prefix)",
        "Packet contents and protected header fields require appropriate keys and context. Port alone does not prove a packet carries QUIC.",
        RFC + "9000.html",
    ),
}

PROTOCOLS["vlan"] = (
    "802.1Q VLAN",
    "2 · Data link",
    "Carries virtual LAN priority and identifier information in Ethernet frames.",
    "Tag protocol identifier 2 | Tag control information 2 | Encapsulated EtherType/Length 2",
    "The tag control information includes a three-bit priority, one drop-eligible bit and a 12-bit VLAN ID.",
    "—",
    "81 00 00 19 08 00 (VLAN 25 carrying IPv4)",
    "A tag identifies logical membership. Its presence does not authenticate a device.",
    "https://standards.ieee.org/standard/802_1Q-2022.html",
)

GUIDES = {
    "opening-captures": (
        "Open captures and sessions",
        "Choose File → Open Capture for PCAP and PCAPNG or File → Open Session for a saved "
        "Polymorph project. Opening these files works offline. While a file is being read, "
        "Cancel import keeps your current workspace. If you edit it during the import, "
        "Polymorph asks for confirmation again before replacing it. The File → Open Recent "
        "menu remembers successful opens and saves on this computer. Use Clear Recent Files "
        "to remove the remembered paths.",
    ),
    "finding-packets": (
        "Find and filter packets",
        "Use Text search for addresses, summaries, comments and packet text. Use Hex search "
        "for byte pairs such as 48 65 6c. Field search can check whether udp.dstport exists "
        "or match a value with udp.dstport=53. Use TShark display filter for expressions "
        "such as udp.dstport == 53. Apply validates the expression and refreshes the list. "
        "Clear removes the search. Reapply a filter during capture to include later packets. "
        "To limit which packets are recorded in the first place, configure BPF separately "
        "in Capture → Interfaces.",
    ),
}

GLOSSARY = {
    "provisioning-audit": (
        "Provisioning Audit",
        "Use Analyze → Provisioning Audit to inspect DHCPv4 gateway and DNS options and IPv6 "
        "Router Advertisements. Compare multiple lists from the same advertiser and capture "
        "scope, and open packet bytes for the selected value. A zero IPv6 lifetime records "
        "a withdrawal. Different clients or normal failover can produce distinct lists.",
    ),
    "neighbor-audit": (
        "Neighbor Audit",
        "Open a capture and choose Analyze → Neighbor Audit to inspect observed Ethernet ARP "
        "messages and IPv6 Neighbor Advertisements. Compare multiple MAC claims within the same "
        "capture interface and VLAN stack. A difference can also reflect failover, reassignment "
        "or proxying. Open the corresponding evidence frame to inspect the advertised MAC bytes.",
    ),
    "http-audit": (
        "Local HTTP audit",
        "Configure the port of your own HTTP/1.1 service on 127.0.0.1. Start the session and set "
        "your client to use the displayed audit URL as its HTTP base URL. Copy the session token "
        "and send it in the X-Polymorph-Audit-Token request header. Inspect outcomes, durations, "
        "sizes and header names in the audit dock. Body previews are optional and kept in memory. "
        "The redacted report omits URLs, header values, tokens and bodies. Stop immediately closes "
        "the listener and cancels in-flight exchanges. With a loopback capture open, select an "
        "exchange and use Find TCP packets to filter candidate frames by connection and time. "
        "Open Capture evidence to navigate verified headers and body bytes. Service TLS verifies a "
        "certificate valid for localhost. The client continues to use the HTTP loopback URL.",
    ),
    "encapsulation": (
        "Encapsulation",
        "Wrapping a protocol unit with another layer's headers or trailers.",
    ),
    "endianness": ("Endianness", "The order of bytes within a multi-byte number."),
    "payload": ("Payload", "Data carried by a protocol layer after its own header."),
    "offset": (
        "Offset",
        "Position relative to the beginning of a buffer. The inspector uses zero-based offsets.",
    ),
    "bitmask": (
        "Bitmask",
        "A pattern of one-bits selecting parts of an integer. Other bits are preserved when editing a masked field.",
    ),
    "checksum": (
        "Checksum",
        "A calculated value used to detect changes. An IP checksum is independent of cryptographic integrity.",
    ),
    "crc": (
        "CRC",
        "A polynomial-based error-detection code used by some link and application protocols.",
    ),
    "mtu": ("MTU", "Maximum transmission unit for a link or path under the applicable protocol."),
    "mss": (
        "MSS",
        "TCP option that advertises the maximum segment data size an endpoint is willing to receive.",
    ),
    "fragmentation": (
        "Fragmentation",
        "Dividing a datagram into fragments to fit size constraints. Fragment offsets depend on the protocol.",
    ),
    "sequence": (
        "TCP sequence number",
        "Identifies a byte position within a TCP sequence space, which wraps modulo 2³².",
    ),
    "ack": ("TCP acknowledgment", "Indicates the next sequence number expected by the receiver."),
    "bpf": (
        "BPF",
        "A capture filter evaluated when deciding which frames to capture. Example: tcp port 443. A TShark display filter such as tcp.port == 443 is applied after capture.",
    ),
    "netfilter": (
        "Netfilter",
        "A Linux kernel framework providing network packet hooks and firewall integration.",
    ),
    "nfqueue": (
        "NFQUEUE",
        "A Netfilter mechanism for delivering packets to a userspace process that returns a verdict.",
    ),
    "windivert": (
        "WinDivert",
        "A Windows packet capture and diversion driver and userspace interface.",
    ),
    "pcap": (
        "PCAP",
        "A capture format carrying frames with timestamps and a single file-wide link type.",
    ),
    "pcapng": (
        "PCAPNG",
        "A block-based capture format that can describe multiple interfaces, link types and timestamp resolutions.",
    ),
    "network": (
        "Network byte order",
        "The big-endian byte order used for integers in many Internet protocol headers.",
    ),
    "dissector": (
        "Dissector",
        "A decoder that identifies protocol layers and renders field values and metadata.",
    ),
    "reassembly": (
        "Reassembly",
        "Combining fragments or segments. Missing or overlapping bytes affect what can be reconstructed.",
    ),
    "entropy": (
        "Entropy",
        "Shannon entropy measures byte-frequency diversity. High entropy alone cannot identify encryption or compression.",
    ),
}


FIELD_HELP = {
    "eth.type": (
        "2 bytes, unsigned, big-endian.",
        "0x0800 is IPv4, 0x0806 is ARP and 0x86DD is IPv6. Values at or below 1500 carry a length.",
    ),
    "vlan.id": ("12 bits, mask 0x0FFF.", "VLAN ID 0 marks a priority tag. ID 4095 is reserved."),
    "ip.hdr_len": (
        "4 bits, measured in 32-bit words.",
        "A value of 5 means 20 bytes. Larger values identify IPv4 options. Use this length to locate the transport header.",
    ),
    "ip.len": (
        "2 bytes, unsigned, big-endian.",
        "Total length includes the IPv4 header and data. A shorter capture may be truncated.",
    ),
    "ip.frag_offset": (
        "13 bits, measured in eight-byte units.",
        "Interpret along with More Fragments and the Identification field. A fragment may lack a transport header.",
    ),
    "ip.src": (
        "4 bytes, IPv4 address in network byte order.",
        "For TCP and UDP, changing the address affects both the IPv4 header checksum and the transport pseudo-header.",
    ),
    "ipv6.nxt": (
        "1 byte, unsigned.",
        "The value identifies the next extension header or upper-layer protocol. 59 means No Next Header.",
    ),
    "ipv6.plen": (
        "2 bytes, unsigned, big-endian.",
        "The payload length includes extension headers. A zero value may require jumbogram handling.",
    ),
    "tcp.seq_raw": (
        "4 bytes, unsigned, big-endian.",
        "Sequence numbers wrap modulo 2³². A SYN consumes one sequence position before any payload.",
    ),
    "tcp.ack_raw": (
        "4 bytes, unsigned, big-endian.",
        "This value indicates the next expected sequence number when ACK is set.",
    ),
    "tcp.dstport": (
        "2 bytes, unsigned, big-endian.",
        "The destination port identifies the endpoint's application. It cannot identify the application protocol by itself.",
    ),
    "udp.length": (
        "2 bytes, unsigned, big-endian.",
        "Ordinary UDP datagrams use a length of at least eight bytes. The field includes the header.",
    ),
    "udp.checksum": (
        "2 bytes, unsigned, big-endian.",
        "The checksum includes an IP pseudo-header. A zero value represents omission for IPv4. Most IPv6 application traffic requires a nonzero checksum.",
    ),
}


def searchable(text: str) -> str:
    return "".join(
        character for character in normalize("NFD", text.casefold()) if not combining(character)
    )


class HelpCenter(QDialog):
    def __init__(self, parent, language="en"):
        super().__init__(parent)
        self.setWindowTitle(self.tr("Polymorph Help Center"))
        self.resize(880, 610)
        self.current_field = ""
        if language == "es":
            self.protocols = {
                key: (entry[0], help_es.LAYERS[entry[1]], *help_es.PROTOCOLS[key], entry[-1])
                for key, entry in PROTOCOLS.items()
            }
            self.guides = help_es.GUIDES
            self.glossary = help_es.GLOSSARY
            self.field_help = help_es.FIELD_HELP
        else:
            self.protocols = PROTOCOLS
            self.guides = GUIDES
            self.glossary = GLOSSARY
            self.field_help = FIELD_HELP
        self.search = QLineEdit()
        self.search.setPlaceholderText(self.tr("Search help, protocols and terms"))
        self.search.setAccessibleName(self.tr("Search help"))
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self.populate)
        self.listing = QListWidget()
        self.listing.setAccessibleName(self.tr("Help topics"))
        self.listing.currentItemChanged.connect(self.article)
        self.browser = QTextBrowser()
        self.browser.setOpenExternalLinks(True)
        split = QSplitter()
        split.addWidget(self.listing)
        split.addWidget(self.browser)
        split.setSizes([240, 640])
        layout = QVBoxLayout(self)
        layout.addWidget(self.search)
        layout.addWidget(split)
        self.populate("")
        self.topic("opening-captures")

    def populate(self, text):
        current = self.listing.currentItem()
        previous = current.data(Qt.ItemDataRole.UserRole) if current is not None else None
        self.listing.clear()
        query = searchable(text).split()
        selected = 1
        for category, entries, english in (
            (self.tr("Using Polymorph"), self.guides, GUIDES),
            (self.tr("Protocols"), self.protocols, PROTOCOLS),
            (self.tr("Glossary"), self.glossary, GLOSSARY),
        ):
            hits = []
            for key, item in entries.items():
                contents = searchable(" ".join((key, *item, english[key][0])))
                if all(word in contents for word in query):
                    hits.append((key, item))
            if hits:
                heading = QListWidgetItem(category)
                heading.setFlags(Qt.ItemFlag.NoItemFlags)
                self.listing.addItem(heading)
                for key, item in sorted(hits, key=lambda match: match[1][0].casefold()):
                    if key == previous:
                        selected = self.listing.count()
                    row = QListWidgetItem(item[0])
                    row.setData(Qt.ItemDataRole.UserRole, key)
                    self.listing.addItem(row)
        if self.listing.count():
            self.listing.setCurrentRow(selected)
        else:
            self.browser.setPlainText(self.tr("No help topics match your search."))

    def topic(self, key):
        topic = key.split(".")[0]
        if not any(topic in entries for entries in (self.guides, self.protocols, self.glossary)):
            topic = key = "opening-captures"
        self.current_field = key
        self.search.clear()
        for row in range(self.listing.count()):
            item = self.listing.item(row)
            if item.data(Qt.ItemDataRole.UserRole) == topic:
                self.listing.setCurrentRow(row)
                self.article(item, None)
                return

    def article(self, current, previous):
        if current is None:
            self.browser.clear()
            return
        key = current.data(Qt.ItemDataRole.UserRole)
        if key in self.protocols:
            title, layer, summary, diagram, fields, ports, example, security, source = map(
                html.escape, self.protocols[key]
            )
            selected_help = ""
            if self.current_field.startswith(key + ".") and self.current_field in self.field_help:
                size, notes = map(html.escape, self.field_help[self.current_field])
                selected_help = f"<h3>{html.escape(self.current_field)}</h3><p>{size} {notes}</p>"
            self.browser.setHtml(
                f"<h2>{title}</h2><p>{layer}</p><p>{summary}</p>{selected_help}"
                f"<h3>{self.tr('Header layout')}</h3><p><code>{diagram}</code></p><p>{fields}</p>"
                f"<h3>{self.tr('Typical ports')}</h3><p>{ports}</p>"
                f"<h3>{self.tr('Wire example')}</h3><p><code>{example}</code></p>"
                f"<h3>{self.tr('Security considerations')}</h3><p>{security}</p>"
                f'<p><a href="{source}">{self.tr("Official specification")}</a></p>'
            )
        elif key in self.guides or key in self.glossary:
            title, article = map(html.escape, self.guides.get(key) or self.glossary[key])
            self.browser.setHtml(f"<h2>{title}</h2><p>{article}</p>")

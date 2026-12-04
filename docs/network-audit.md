# Passive network identity audit

Use **Analyze → Neighbor Audit** to build an IP-to-MAC inventory from an imported capture or a snapshot of a passive capture. This can help diagnose address changes during an authorized network audit. The analysis uses the original captured frames.

## Review a finding

1. Open a PCAP or PCAPNG containing Ethernet traffic or start a passive capture on an Ethernet interface.
2. Run **Analyze → Neighbor Audit**. **Address claims** lists the IP addresses and MACs that appeared together in supported messages.
3. In **Findings**, select a row and use **Open evidence frame**. Packet Inspector and Hex Editor show the frame and highlight the advertised MAC bytes. Where there is an earlier observation, **Open earlier evidence** opens that frame for comparison.
4. Save the records with **Export neighbor audit**. For headless use, run `polymorph neighbors capture.pcapng -o neighbor-audit.json`. Omitting `-o` writes JSON to standard output.

A **Multiple MAC claims** finding means the same IP address was advertised by distinct MACs within one capture scope. An **Ethernet source differs** finding means the sender address in the Ethernet header differs from the MAC advertised in the ARP or NDP message. Legitimate failover, address reassignment, proxying and capture topology can produce these observations. Verify findings against the capture and your network inventory.

The desktop screenshot shows the selected finding and its highlighted bytes in a reproducible synthetic PCAPNG. [Neighbor Audit screenshot](images/neighbor-audit.png)

## Evidence scope

- The IPv4 inventory uses sender claims in Ethernet ARP requests and replies. ARP probes with an unspecified sender address and entries with multicast or zero MACs are excluded. [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html) · [RFC 5227](https://www.rfc-editor.org/rfc/rfc5227.html)
- The IPv6 inventory uses Neighbor Advertisements with one Ethernet Target Link-Layer Address option. It checks Hop Limit, code, target address, flags, option lengths and the ICMPv6 checksum. Fragmented or incomplete advertisements are excluded. [RFC 4861, section 7.1.2](https://www.rfc-editor.org/rfc/rfc4861.html#section-7.1.2) · [RFC 6980](https://www.rfc-editor.org/rfc/rfc6980.html)
- The inventory keeps PCAPNG section and interface IDs and the ordered VLAN stack separate. Plain PCAP has no section/interface identifier. The scope describes what the capture retained. Linux cooked and raw IP captures have no Ethernet evidence in this audit.
- First and last frame refer to capture order. The report retains original frame numbers, nanosecond timestamps when present, and zero-based spans. Its `scopes` array contains shared capture interface and VLAN metadata. The export can contain internal addresses and interface names.
- A report can retain 10,000 findings and examine 100,000 input frames. The desktop reuses decoded packet summaries to load only Ethernet ARP and ICMPv6 candidates in the current snapshot. Re-run the audit to include frames captured subsequently.

Use the [local HTTP audit](http-audit.md) when a client you control can connect to an explicit audit listener and you want to inspect and correlate its application exchanges.

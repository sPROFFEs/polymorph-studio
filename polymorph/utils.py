# File from polymorph project
# Copyright (C) 2020 Santiago Hernandez Ramos <shramos@protonmail.com>
# For more information about the project: https://github.com/shramos/polymorph

import tempfile
from pathlib import Path

from polymorph.interceptor import Interceptor
from polymorph.template import Template
from polymorph.tgenerator import TGenerator
from polymorph.tlist import TList


def capture(userfilter=None, pcapname=".tmp.pcap", func=None, count=0, time=None, iface=None):
    """Capture a bounded passive sample with Scapy for the legacy console."""
    from scapy.sendrecv import sniff
    from scapy.utils import PcapWriter

    directory = tempfile.TemporaryDirectory(prefix="polymorph-legacy-")
    pcap_path = Path(directory.name) / pcapname if pcapname == ".tmp.pcap" else Path(pcapname)
    size = 0
    captured = 0
    try:
        with PcapWriter(str(pcap_path), sync=True) as writer:
            def receive(packet):
                nonlocal captured, size
                size += len(packet)
                if size > 64 * 1024 * 1024:
                    return
                writer.write(packet)
                captured += 1
                if func:
                    func(packet)
            sniff(prn=receive, store=False, count=min(count or 10_000, 10_000),
                  stop_filter=lambda _packet: size > 64 * 1024 * 1024, timeout=time, iface=iface)
        if captured:
            result = readpcap(str(pcap_path), userfilter)
            result._capture_directory = directory
            return result
    except BaseException:
        directory.cleanup()
        raise
    directory.cleanup()
    return None


def readpcap(pcapfile, userfilter=None):
    return TList(TGenerator(pcapfile, userfilter=userfilter), pcap_path=pcapfile)


def readtemplate(path):
    return Template(from_path=path)


def intercept(template=None):
    return Interceptor(template).intercept()


def set_ip_forwarding(value):
    raise RuntimeError("Legacy host forwarding changes are unavailable")


def get_arpspoofer(*args, **kwargs):
    raise RuntimeError("Legacy ARP redirection is unavailable")

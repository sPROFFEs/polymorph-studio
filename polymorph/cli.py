"""Polymorph automation and diagnostics without a Qt dependency."""

import argparse
import json
import subprocess
import sys
from pathlib import Path

from polymorph import __version__
from polymorph.backends.capture import export_capture, read_capture
from polymorph.backends.wireshark import display_matches
from polymorph.core.decode import decode
from polymorph.core.diagnostics import diagnostics
from polymorph.core.editing import resize_udp_payload
from polymorph.core.neighbor_audit import (
    audit_neighbors,
    export_neighbor_audit,
    write_neighbor_audit,
)
from polymorph.core.provisioning_audit import (
    audit_provisioning,
    export_provisioning_audit,
    write_provisioning_audit,
)
from polymorph.core.templates import from_fields


def main() -> int:
    parser = argparse.ArgumentParser(prog="polymorph")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser("inspect", help="Print one JSON summary per captured frame")
    inspect.add_argument("capture", type=Path)
    inspect.add_argument("--display-filter", default="")
    inspect.add_argument("--limit", type=int, default=1000)
    convert = commands.add_parser("convert", help="Write an equivalent capture in PCAP or PCAPNG")
    convert.add_argument("capture", type=Path)
    convert.add_argument("output", type=Path)
    convert.add_argument(
        "--allow-metadata-loss",
        action="store_true",
        help="Permit classic PCAP to omit PCAPNG-only annotations and interface metadata",
    )
    template = commands.add_parser("template", help="Generate a protocol definition from a frame")
    template.add_argument("capture", type=Path)
    template.add_argument("--number", type=int, default=1)
    udp_edit = commands.add_parser(
        "resize-udp", help="Export one derived PCAPNG frame with a replaced UDP payload"
    )
    udp_edit.add_argument("capture", type=Path)
    udp_edit.add_argument("output", type=Path)
    udp_edit.add_argument("--number", type=int, default=1)
    udp_edit.add_argument("--payload-hex", required=True, help="Replacement UDP payload in hex")
    neighbors = commands.add_parser("neighbors", help="Audit observed ARP and NDP address claims")
    neighbors.add_argument("capture", type=Path)
    neighbors.add_argument("-o", "--output", type=Path)
    provisioning = commands.add_parser(
        "provisioning", help="Audit DHCPv4 and IPv6 gateway and DNS announcements"
    )
    provisioning.add_argument("capture", type=Path)
    provisioning.add_argument("-o", "--output", type=Path)
    doctor = commands.add_parser("doctor", help="Print a redacted diagnostic report")
    doctor.add_argument(
        "--include-interfaces", action="store_true", help="Include local capture interface names"
    )
    commands.add_parser(
        "legacy", help="Launch the classic offline console (requires the legacy extra)"
    )
    args = parser.parse_args()
    try:
        if (
            args.command in ("neighbors", "provisioning")
            and args.output is not None
            and args.output.resolve() == args.capture.resolve()
        ):
            raise ValueError("Choose a report path different from the original capture")
        if args.command == "doctor":
            print(json.dumps(diagnostics(include_private=args.include_interfaces), indent=2))
        elif args.command == "legacy":
            from polymorph.UI.maininterface import MainInterface

            MainInterface().run()  # type: ignore[no-untyped-call]
        elif args.command == "convert":
            export_capture(
                args.output,
                read_capture(args.capture),
                allow_metadata_loss=args.allow_metadata_loss,
            )
        elif args.command in ("template", "resize-udp"):
            frame = next(
                (frame for frame in read_capture(args.capture) if frame.number == args.number), None
            )
            if frame is None:
                raise ValueError(f"Frame {args.number} is not in the capture")
            if args.command == "template":
                print(from_fields(f"Packet {frame.number}", decode(frame).fields))
            else:
                if args.output.resolve() == args.capture.resolve():
                    raise ValueError("Choose an output path different from the original capture")
                if args.output.suffix.casefold() != ".pcapng":
                    raise ValueError("A derived UDP frame must use the .pcapng extension")
                derived = resize_udp_payload(frame, bytes.fromhex(args.payload_hex))
                export_capture(args.output, (derived,))
        elif args.command == "neighbors":
            report = audit_neighbors(read_capture(args.capture))
            if args.output is None:
                write_neighbor_audit(sys.stdout, report)
            else:
                export_neighbor_audit(args.output, report)
        elif args.command == "provisioning":
            provisioning_report = audit_provisioning(read_capture(args.capture))
            if args.output is None:
                write_provisioning_audit(sys.stdout, provisioning_report)
            else:
                export_provisioning_audit(args.output, provisioning_report)
        else:
            if args.limit < 1:
                raise ValueError("Limit must be positive")
            matches = (
                display_matches(read_capture(args.capture), args.display_filter)
                if args.display_filter
                else None
            )
            count = 0
            for frame in read_capture(args.capture):
                if matches is not None and frame.number not in matches:
                    continue
                summary = decode(frame, include_fields=False)
                print(
                    json.dumps(
                        dict(
                            number=frame.number,
                            timestamp_ns=frame.timestamp_ns,
                            link_type=frame.link_type,
                            length=frame.wire_length,
                            source=summary.source,
                            destination=summary.destination,
                            protocol=summary.protocol,
                            info=summary.info,
                        )
                    )
                )
                count += 1
                if count >= args.limit:
                    break
        return 0
    except (OSError, ValueError, RuntimeError, ImportError, subprocess.SubprocessError) as error:
        print(f"polymorph: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

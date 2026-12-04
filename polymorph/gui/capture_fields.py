"""Read-only capture provenance for the packet inspector."""

from PySide6.QtCore import QCoreApplication

from polymorph.core.frames import Field, Frame
from polymorph.core.storage import StoredFrame


def capture_fields(frame: Frame | StoredFrame, note: str) -> Field:
    fields = []

    def add(key: str, label: str, value: str | int) -> None:
        fields.append(Field("capture." + key, label, str(value)))

    add(
        "length",
        QCoreApplication.translate("CaptureFields", "Captured length (B)"),
        (frame.captured_length if isinstance(frame, StoredFrame) else len(frame.data)),
    )
    add(
        "wire_length",
        QCoreApplication.translate("CaptureFields", "Wire length (B)"),
        frame.wire_length,
    )
    add("link_type", QCoreApplication.translate("CaptureFields", "Link type"), frame.link_type)
    if frame.interface:
        add(
            "interface",
            QCoreApplication.translate("CaptureFields", "Capture interface"),
            frame.interface,
        )
    meta = frame.capture
    interface = meta.interface
    if interface is not None:
        add(
            "snap_length",
            QCoreApplication.translate("CaptureFields", "Snapshot length (B)"),
            interface.snap_length or QCoreApplication.translate("CaptureFields", "Unlimited"),
        )
        if interface.section is not None:
            add(
                "section",
                QCoreApplication.translate("CaptureFields", "Source section index"),
                interface.section.index,
            )
            add(
                "interface_id",
                QCoreApplication.translate("CaptureFields", "Source interface ID"),
                str(interface.index),
            )
            for comment in interface.section.comments:
                add(
                    "section_comment",
                    QCoreApplication.translate("CaptureFields", "Section comment"),
                    comment,
                )
        if interface.description:
            add(
                "interface_description",
                QCoreApplication.translate("CaptureFields", "Interface description"),
                interface.description,
            )
        for comment in interface.comments:
            add(
                "interface_comment",
                QCoreApplication.translate("CaptureFields", "Interface comment"),
                comment,
            )
    if meta.fcs_bits is not None:
        add(
            "fcs_length",
            QCoreApplication.translate("CaptureFields", "Recorded FCS length (bits)"),
            meta.fcs_bits,
        )
    if meta.flags is not None:
        add(
            "flags",
            QCoreApplication.translate("CaptureFields", "Original capture flags"),
            f"0x{meta.flags:08X}",
        )
    if meta.dropped is not None:
        add(
            "dropped",
            QCoreApplication.translate(
                "CaptureFields", "Reported drops since the preceding packet"
            ),
            meta.dropped,
        )
    for comment in meta.comments:
        add(
            "comment",
            QCoreApplication.translate("CaptureFields", "Packet capture comment"),
            comment,
        )
    if note:
        add("note", QCoreApplication.translate("CaptureFields", "Workspace note"), note)
    return Field(
        "capture.metadata",
        QCoreApplication.translate("CaptureFields", "Capture metadata"),
        children=tuple(fields),
    )

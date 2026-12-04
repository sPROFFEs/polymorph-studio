"""Shared Ethernet capture scope for passive audit tools."""

from collections.abc import Sequence
from dataclasses import dataclass

from polymorph.core.frames import Field, Frame


@dataclass(frozen=True, slots=True)
class LinkScope:
    interface: str
    section: int | None
    interface_id: int | None
    vlan: tuple[int, ...]


def ethernet_scope(frame: Frame, fields: Sequence[Field]) -> LinkScope:
    vlan = tuple(
        int(child.value)
        for layer in fields
        if layer.name == "vlan"
        for child in layer.children
        if child.name == "vlan.id"
    )
    interface = frame.capture.interface
    return LinkScope(
        frame.interface,
        interface.section.index
        if interface is not None and interface.section is not None
        else None,
        interface.index if interface else None,
        vlan,
    )

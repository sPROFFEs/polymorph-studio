"""Physical ranges in complete, previously verified HTTP/1.x wire messages."""

import re
from dataclasses import dataclass
from typing import Literal

from polymorph.core.frames import Span

MAX_REGIONS = 4096
MAX_HEADER_BYTES = 16 * 1024
HEADER_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
CHUNK_SIZE = re.compile(rb"[0-9a-fA-F]{1,8}")
STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?")
REQUEST_LINE = re.compile(rb"[^ \r\n]+ [^ \r\n]+ HTTP/1\.[01]")

Part = Literal["start", "header", "framing", "body", "wire"]


@dataclass(frozen=True, slots=True)
class HttpRegion:
    part: Part
    span: Span
    name: str = ""


def _chunk_regions(data: bytes, start: int, limit: int) -> list[HttpRegion] | None:
    output: list[HttpRegion] = []
    while start < len(data) and len(output) < limit:
        end = data.find(b"\r\n", start, start + MAX_HEADER_BYTES)
        if end < 0:
            return None
        token = data[start:end].partition(b";")[0].strip()
        if not CHUNK_SIZE.fullmatch(token):
            return None
        size = int(token, 16)
        body = end + 2
        if size == 0:
            if data[body:] != b"\r\n":
                return None
            output.append(HttpRegion("framing", Span(start, len(data) - start)))
            return output
        end = body + size
        if data[end : end + 2] != b"\r\n":
            return None
        output.extend(
            (
                HttpRegion("framing", Span(start, body - start)),
                HttpRegion("body", Span(body, size)),
                HttpRegion("framing", Span(end, 2)),
            )
        )
        start = end + 2
    return None


def _structured_regions(data: bytes, response: bool) -> tuple[HttpRegion, ...]:
    regions: list[HttpRegion] = []
    start = 0
    while start < len(data) and len(regions) < MAX_REGIONS:
        end = data.find(b"\r\n\r\n", start, start + MAX_HEADER_BYTES)
        if end < 0:
            return ()
        block = data[start:end]
        lines = block.split(b"\r\n")
        status = STATUS_LINE.fullmatch(lines[0]) if response else None
        if (response and status is None) or (not response and not REQUEST_LINE.fullmatch(lines[0])):
            return ()
        size = len(lines[0]) + 2
        regions.append(HttpRegion("start", Span(start, size)))
        position = start + size
        chunked = False
        for line in lines[1:]:
            name, colon, value = line.partition(b":")
            if not colon or not HEADER_NAME.fullmatch(name) or b"\n" in value or b"\r" in value:
                return ()
            key = name.decode("ascii").lower()
            if key == "transfer-encoding":
                if value.strip().lower() != b"chunked":
                    return ()
                chunked = True
            size = len(line) + 2
            regions.append(HttpRegion("header", Span(position, size), key))
            position += size
        regions.append(HttpRegion("framing", Span(end + 2, 2)))
        start = end + 4
        if len(regions) > MAX_REGIONS:
            return ()
        if status is not None and status[1].startswith(b"1"):
            continue
        if start < len(data):
            if chunked:
                chunks = _chunk_regions(data, start, MAX_REGIONS - len(regions))
                if chunks is None or len(regions) + len(chunks) > MAX_REGIONS:
                    return ()
                regions.extend(chunks)
            else:
                regions.append(HttpRegion("body", Span(start, len(data) - start)))
        return tuple(regions)
    return ()


def http_regions(data: bytes, *, response: bool) -> tuple[HttpRegion, ...]:
    """Partition an already verified direction, with whole-wire fallback for framing variants."""
    return _structured_regions(data, response) or (HttpRegion("wire", Span(0, len(data))),)

"""Compare a declared protocol across captured samples without retaining all payloads."""

from collections.abc import Iterable
from dataclasses import dataclass
from itertools import groupby
from typing import Literal

from polymorph.core.frames import Field, Frame, Span
from polymorph.core.templates import ProtocolTemplate

MAX_SAMPLES = 1024
MAX_SAMPLE_BYTES = 256 * 1024 * 1024
REGION_LIMIT = 64 * 1024
PREVIEW_BYTES = 96
RegionStatus = Literal["same", "different", "missing", "reference"]


@dataclass(frozen=True, slots=True)
class SampleStatus:
    number: int
    captured_length: int
    error: str | None = None


@dataclass(slots=True)
class FieldVariation:
    layer: str
    identifier: str
    reference: Span
    first_offset: int
    last_offset: int
    min_size: int
    max_size: int
    value_changed: bool = False
    bytes_changed: bool = False


@dataclass(frozen=True, slots=True)
class ByteRegion:
    span: Span
    status: RegionStatus


@dataclass(frozen=True, slots=True)
class LayoutComparison:
    samples: tuple[SampleStatus, ...]
    reference_number: int | None
    valid_samples: int
    fields: tuple[FieldVariation, ...]
    regions: tuple[ByteRegion, ...]
    covered_bytes: int
    clipped: bool


def _leaves(layers: Iterable[Field]) -> Iterable[tuple[str, Field, Span]]:
    for layer in layers:
        for field in layer.children:
            if field.span is not None:
                yield layer.label, field, field.span


def compare_layout(template: ProtocolTemplate, frames: Iterable[Frame]) -> LayoutComparison:
    statuses: list[SampleStatus] = []
    variations: list[FieldVariation] = []
    baseline: Frame | None = None
    baseline_fields: tuple[tuple[str, Field, Span], ...] = ()
    shortest = longest = valid = total = 0
    delta = 0
    for index, frame in enumerate(frames, 1):
        total += len(frame.data)
        if index > MAX_SAMPLES or total > MAX_SAMPLE_BYTES:
            raise ValueError("Comparison exceeds 1,024 samples or 256 MiB of input bytes")
        try:
            resolved = tuple(_leaves(template.apply(frame.data, preview_bytes=PREVIEW_BYTES)))
        except ValueError as error:
            statuses.append(SampleStatus(frame.number, len(frame.data), str(error)))
            continue
        statuses.append(SampleStatus(frame.number, len(frame.data)))
        valid += 1
        if baseline is None:
            baseline, baseline_fields = frame, resolved
            shortest = longest = len(frame.data)
            variations = [
                FieldVariation(
                    layer, field.name, span, span.start, span.start, span.size, span.size
                )
                for layer, field, span in resolved
            ]
            continue

        shortest = min(shortest, len(frame.data))
        longest = max(longest, len(frame.data))
        common_length = min(shortest, REGION_LIMIT)
        delta |= int.from_bytes(baseline.data[:common_length], "little") ^ int.from_bytes(
            frame.data[:common_length], "little"
        )
        original = memoryview(baseline.data)
        current = memoryview(frame.data)
        for variation, (_, reference, span), (_, field, actual) in zip(
            variations, baseline_fields, resolved, strict=True
        ):
            variation.first_offset = min(variation.first_offset, actual.start)
            variation.last_offset = max(variation.last_offset, actual.start)
            variation.min_size = min(variation.min_size, actual.size)
            variation.max_size = max(variation.max_size, actual.size)
            changed = original[span.start : span.end] != current[actual.start : actual.end]
            variation.bytes_changed |= changed
            variation.value_changed |= (
                reference.value != field.value if field.kind == "uint" else changed
            )

    covered = min(longest, REGION_LIMIT)
    common = min(shortest, REGION_LIMIT)
    # Earlier samples can contribute bits past the shortest frame; those offsets are missing.
    different = (delta & ((1 << (common * 8)) - 1)).to_bytes(common, "little")
    regions = []
    offset = 0
    for differs, group in groupby(different, key=bool):
        size = sum(1 for _ in group)
        status: RegionStatus = "reference" if valid == 1 else "different" if differs else "same"
        regions.append(ByteRegion(Span(offset, size), status))
        offset += size
    if covered > common:
        regions.append(ByteRegion(Span(common, covered - common), "missing"))
    return LayoutComparison(
        tuple(statuses),
        baseline.number if baseline else None,
        valid,
        tuple(variations),
        tuple(regions),
        covered,
        longest > REGION_LIMIT,
    )

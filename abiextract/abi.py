"""Parse contract ABI JSON and derive selectors and event topics.

Selectors need Keccak-256, which the standard library does not ship, so a
compact implementation lives at the top of this module. The rest is plain
json and pathlib work.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

MASK64 = (1 << 64) - 1
RATE_BYTES = 136
SELECTOR_BYTES = 4

_ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

_ROTATIONS = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _rol(value: int, shift: int) -> int:
    shift %= 64
    return ((value << shift) | (value >> (64 - shift))) & MASK64


def _permute(state: list[int]) -> None:
    for constant in _ROUND_CONSTANTS:
        columns = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        delta = [columns[(x - 1) % 5] ^ _rol(columns[(x + 1) % 5], 1) for x in range(5)]
        for index in range(25):
            state[index] ^= delta[index % 5]
        lanes = [0] * 25
        for x in range(5):
            for y in range(5):
                lanes[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(state[x + 5 * y], _ROTATIONS[x][y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = lanes[x + 5 * y] ^ ((~lanes[(x + 1) % 5 + 5 * y]) & lanes[(x + 2) % 5 + 5 * y])
        state[0] ^= constant


def keccak256(data: bytes) -> bytes:
    """Return the 32-byte Keccak-256 digest of ``data``."""
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % RATE_BYTES:
        padded.append(0x00)
    padded[-1] ^= 0x80
    state = [0] * 25
    for offset in range(0, len(padded), RATE_BYTES):
        block = padded[offset:offset + RATE_BYTES]
        for lane in range(RATE_BYTES // 8):
            state[lane] ^= int.from_bytes(block[lane * 8:lane * 8 + 8], "little")
        _permute(state)
    return b"".join(state[lane].to_bytes(8, "little") for lane in range(4))


class AbiError(ValueError):
    """Raised when the ABI document is missing or malformed."""


@dataclass(frozen=True)
class Entry:
    """One function or event with its canonical signature and digest."""

    kind: str
    name: str
    signature: str
    inputs: tuple[str, ...] = ()
    anonymous: bool = False

    @property
    def digest(self) -> str:
        return keccak256(self.signature.encode("utf-8")).hex()

    @property
    def selector(self) -> str:
        return "0x" + self.digest[: SELECTOR_BYTES * 2]

    @property
    def topic(self) -> str:
        return "0x" + self.digest

    @property
    def value(self) -> str:
        return self.selector if self.kind == "function" else self.topic


def canonical_type(param: dict) -> str:
    """Expand tuple components into the form solc hashes."""
    kind = str(param.get("type", ""))
    if kind.startswith("tuple"):
        suffix = kind[len("tuple"):]
        components = param.get("components") or []
        inner = ",".join(canonical_type(component) for component in components)
        return f"({inner}){suffix}"
    return kind


def build_signature(name: str, inputs: list[dict]) -> str:
    return f"{name}({','.join(canonical_type(param) for param in inputs)})"


def load_abi(path: str | Path) -> list[Entry]:
    """Read an ABI array or a compiler artifact object and return its entries."""
    target = Path(path)
    try:
        text = target.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise AbiError(f"ABI file not found: {target}") from exc
    except OSError as exc:
        raise AbiError(f"cannot read {target}: {exc.strerror}") from exc
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AbiError(f"invalid JSON in {target}: {exc.msg} (line {exc.lineno})") from exc
    if isinstance(payload, dict):
        payload = payload.get("abi")
    if not isinstance(payload, list):
        raise AbiError("expected a JSON array of ABI entries or an object with an 'abi' key")
    entries: list[Entry] = []
    for index, item in enumerate(payload):
        if not isinstance(item, dict):
            raise AbiError(f"entry {index} is not an object")
        kind = item.get("type")
        if kind not in ("function", "event"):
            continue
        name = item.get("name")
        if not name:
            raise AbiError(f"entry {index} has no name")
        inputs = item.get("inputs") or []
        entries.append(
            Entry(
                kind=kind,
                name=str(name),
                signature=build_signature(str(name), inputs),
                inputs=tuple(canonical_type(param) for param in inputs),
                anonymous=bool(item.get("anonymous", False)),
            )
        )
    return entries


def select_functions(entries: list[Entry]) -> list[Entry]:
    return [entry for entry in entries if entry.kind == "function"]


def select_events(entries: list[Entry]) -> list[Entry]:
    return [entry for entry in entries if entry.kind == "event"]

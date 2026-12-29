# SPDX-License-Identifier: GPL-3.0-or-later
"""Guest kernel/module hash registry model.

Original clean-room model. Hash registration only; signature is
always reported absent and never impersonates a real signature.
Tamper/mismatch is a deterministic error, never silent accept.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import ClassVar


class KernelHashError(ValueError):
    pass


@dataclass(frozen=True)
class HashEntry:
    name: str
    kind: str  # "kernel" | "module"
    algorithm: str
    digest: str
    size: int
    signature: str = "absent"


class GuestKernelHashRegistry:
    IMPLEMENTED_ALGORITHMS: ClassVar[tuple[str, ...]] = ("sha256", "sha512")
    _DIGEST_RE: ClassVar[dict[str, re.Pattern[str]]] = {
        "sha256": re.compile(r"^[0-9a-f]{64}$"),
        "sha512": re.compile(r"^[0-9a-f]{128}$"),
    }

    def __init__(self) -> None:
        self._entries: dict[str, HashEntry] = {}

    def remove(self, name: str) -> HashEntry:
        entry = self._entries.pop(name, None)
        if entry is None:
            raise KernelHashError(f"unregistered {name!r}")
        return entry

    def list_entries(self) -> tuple[HashEntry, ...]:
        return tuple(self._entries[k] for k in sorted(self._entries))

    def report(self) -> dict:
        return {
            "algorithms": list(self.IMPLEMENTED_ALGORITHMS),
            "signature": "absent",
            "entries": len(self._entries),
        }

    def register(self, name: str, kind: str, algorithm: str,
                 digest: str, size: int) -> HashEntry:
        if not name or not name.strip():
            raise KernelHashError("empty name")
        if kind not in ("kernel", "module"):
            raise KernelHashError(f"unknown kind {kind!r}")
        if algorithm not in self.IMPLEMENTED_ALGORITHMS:
            raise KernelHashError(f"unreported algorithm {algorithm!r}")
        if not self._DIGEST_RE[algorithm].match(digest):
            raise KernelHashError("digest shape mismatch")
        if size <= 0:
            raise KernelHashError("size must be positive")
        if name in self._entries:
            raise KernelHashError(f"duplicate entry {name!r}")
        entry = HashEntry(name, kind, algorithm, digest, size)
        self._entries[name] = entry
        return entry

    def register_bytes(self, name: str, kind: str, algorithm: str,
                       data: bytes) -> HashEntry:
        if algorithm not in self.IMPLEMENTED_ALGORITHMS:
            raise KernelHashError(f"unreported algorithm {algorithm!r}")
        digest = hashlib.new(algorithm, data).hexdigest()
        return self.register(name, kind, algorithm, digest, len(data))

    def verify(self, name: str, data: bytes) -> HashEntry:
        entry = self._entries.get(name)
        if entry is None:
            raise KernelHashError(f"unregistered {name!r}")
        if len(data) != entry.size:
            raise KernelHashError("size mismatch: tamper")
        digest = hashlib.new(entry.algorithm, data).hexdigest()
        if digest != entry.digest:
            raise KernelHashError("digest mismatch: tamper")
        return entry

    def get(self, name: str) -> HashEntry:
        entry = self._entries.get(name)
        if entry is None:
            raise KernelHashError(f"unregistered {name!r}")
        return entry

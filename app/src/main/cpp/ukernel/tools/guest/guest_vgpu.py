# SPDX-License-Identifier: GPL-3.0-or-later
# android-ukernel guest virtual GPU protocol surface.
# Original clean-room implementation. Command/capability shapes
# align with the measured virtio-gpu protocol surface
# (batches 234/236/241/246); citations: mesa virtio headers
# and virglrenderer side differ per file, so this module keeps
# its own versioned encoding and never copies header layouts.
# Second round (batch 276): height limit, VRAM accounting,
# flush requires a live scanout; resource_ref increments
# the refcount, reset() resets id counters, and injected
# capabilities are validated against implemented surfaces
# instead of being reported as-is.
# Third round (batch 293) reviewed: refcount/reset/caps
# semantics already present in stronger form (injected
# caps rejected, not silently replaced by a fixed report
# that overclaims e.g. MSAA samples) and kept; review
# fixes copy caps in (no aliasing) and validate capset/
# format sets and resource dimensions by type. Further
# review fixes: module tables are immutable (no global
# caps/command mutation), decode rejects a minor-version
# mismatch, and reset() does not restart id counters --
# reusing ids would alias stale handles to new objects.

import struct
from dataclasses import dataclass, field, replace
from types import MappingProxyType


class VgpuError(ValueError):
    pass


PROTOCOL_MAJOR = 1
PROTOCOL_MINOR = 0
HEADER = struct.Struct("<HHI")  # major, minor, command id

COMMANDS = MappingProxyType({
    "get_capset_info": 1,
    "get_capset": 2,
    "resource_create": 3,
    "resource_unref": 4,
    "resource_attach_backing": 5,
    "resource_detach_backing": 6,
    "transfer_to_host": 7,
    "transfer_from_host": 8,
    "submit": 9,
    "set_scanout": 10,
    "resource_flush": 11,
    "ctx_create": 12,
    "ctx_destroy": 13,
    "fence_poll": 14,
})
_COMMAND_BY_ID = MappingProxyType(
    {v: k for k, v in COMMANDS.items()})

# Bytes per pixel for VRAM accounting. A reported format with
# no entry here cannot be accounted and is rejected, so the
# capability report and the accounting never drift apart.
FORMAT_BYTES = MappingProxyType(
    {"BGRA8888": 4, "RGBA8888": 4})


IMPLEMENTED_CAPSETS = ("virgl",)


@dataclass
class CapabilityReport:
    """Same-source report: reported means implemented subset.

    Injected values are validated, not reported as-is: no
    compute surface exists, one queue, no MSAA surface
    (max_samples == 1), formats must be VRAM-accountable.
    validate() also runs on report/create so post-hoc
    mutation cannot smuggle unimplemented claims in.
    """
    capsets: tuple = ("virgl",)
    formats: tuple = ("BGRA8888", "RGBA8888")
    max_texture_2d: int = 4096
    max_viewport: int = 4096
    max_samples: int = 1
    supports_compute: bool = False
    supports_present: bool = True
    vram_bytes: int = 256 * 1024 * 1024
    queue_count: int = 1

    def __post_init__(self):
        self.capsets = tuple(self.capsets)
        self.formats = tuple(self.formats)
        self.validate()

    def validate(self):
        if not self.capsets or not self.formats \
                or len(set(self.capsets)) != len(self.capsets) \
                or len(set(self.formats)) != len(self.formats):
            raise VgpuError("invalid reported capsets/formats")
        for value in (self.max_texture_2d, self.max_viewport,
                      self.max_samples, self.vram_bytes,
                      self.queue_count):
            if not isinstance(value, int) \
                    or isinstance(value, bool):
                raise VgpuError("invalid reported caps value")
        for capset in self.capsets:
            if capset not in IMPLEMENTED_CAPSETS:
                raise VgpuError(
                    "unimplemented capset: %s" % capset)
        for fmt in self.formats:
            if fmt not in FORMAT_BYTES:
                raise VgpuError("unaccounted format: %s" % fmt)
        if self.supports_compute:
            raise VgpuError("compute not implemented")
        if self.max_texture_2d <= 0 or self.max_viewport <= 0:
            raise VgpuError("invalid reported size limits")
        if self.max_samples != 1:
            raise VgpuError("MSAA not implemented")
        if self.vram_bytes < 0:
            raise VgpuError("negative vram_bytes")
        if self.queue_count != 1:
            raise VgpuError("only one queue implemented")
        return True

    def check_format(self, fmt):
        if fmt not in self.formats:
            raise VgpuError("unreported format: %s" % fmt)
        return fmt

    def check_capset(self, capset):
        if capset not in self.capsets:
            raise VgpuError("unreported capset: %s" % capset)
        return capset


@dataclass
class Resource:
    resource_id: int
    width: int
    height: int
    fmt: str
    backing_attached: bool = False
    refcount: int = 1
    size_bytes: int = 0


@dataclass
class Fence:
    fence_id: int
    signaled: bool = False


@dataclass
class GuestVgpu:
    caps: CapabilityReport = field(default_factory=CapabilityReport)
    resources: dict = field(default_factory=dict)
    contexts: set = field(default_factory=set)
    fences: dict = field(default_factory=dict)
    scanout_resource: int = 0  # 0 = no scanout, never a resource
    vram_used_bytes: int = 0
    _next_resource: int = 1
    _next_fence: int = 1
    _next_context: int = 1

    def __post_init__(self):
        # Copy caps in: mutating the caller's CapabilityReport
        # (or its lists) must not drift this instance's report.
        self.caps = replace(
            self.caps, capsets=tuple(self.caps.capsets),
            formats=tuple(self.caps.formats))
        self.caps.validate()

    # --- wire encoding -------------------------------------------
    def encode(self, command, payload=b""):
        if command not in COMMANDS:
            raise VgpuError("unknown command: %s" % command)
        return HEADER.pack(PROTOCOL_MAJOR, PROTOCOL_MINOR,
                           COMMANDS[command]) + payload

    @staticmethod
    def decode(data):
        if len(data) < HEADER.size:
            raise VgpuError("short frame")
        major, minor, command_id = HEADER.unpack_from(data)
        if major != PROTOCOL_MAJOR or minor != PROTOCOL_MINOR:
            raise VgpuError(
                "protocol version mismatch: %d.%d"
                % (major, minor))
        if command_id not in _COMMAND_BY_ID:
            raise VgpuError("unknown command id: %d" % command_id)
        return _COMMAND_BY_ID[command_id], data[HEADER.size:]

    # --- capability reporting ------------------------------------
    def get_capset_info(self):
        self.caps.validate()
        return {"capsets": list(self.caps.capsets),
                "formats": list(self.caps.formats),
                "max_texture_2d": self.caps.max_texture_2d,
                "max_samples": self.caps.max_samples,
                "supports_compute": self.caps.supports_compute,
                "supports_present": self.caps.supports_present,
                "vram_bytes": self.caps.vram_bytes,
                "vram_used_bytes": self.vram_used_bytes,
                "max_viewport": self.caps.max_viewport,
                "queue_count": self.caps.queue_count,
                "protocol": (PROTOCOL_MAJOR, PROTOCOL_MINOR)}

    def get_capset(self, capset):
        self.caps.check_capset(capset)
        return self.get_capset_info()

    # --- resources / contexts ------------------------------------
    def ctx_create(self):
        ctx = self._next_context
        self._next_context += 1
        self.contexts.add(ctx)
        return ctx

    def ctx_destroy(self, ctx):
        if ctx not in self.contexts:
            raise VgpuError("unknown context: %s" % ctx)
        self.contexts.discard(ctx)

    def resource_create(self, width, height, fmt):
        self.caps.validate()
        self.caps.check_format(fmt)
        if not isinstance(width, int) or isinstance(width, bool) \
                or not isinstance(height, int) \
                or isinstance(height, bool) \
                or width <= 0 or height <= 0:
            raise VgpuError("invalid size")
        if width > self.caps.max_texture_2d:
            raise VgpuError("width exceeds reported limit")
        if height > self.caps.max_texture_2d:
            raise VgpuError("height exceeds reported limit")
        if fmt not in FORMAT_BYTES:
            raise VgpuError("unaccounted format: %s" % fmt)
        size = width * height * FORMAT_BYTES[fmt]
        if self.vram_used_bytes + size > self.caps.vram_bytes:
            raise VgpuError(
                "vram exhausted: used=%d size=%d total=%d"
                % (self.vram_used_bytes, size, self.caps.vram_bytes))
        rid = self._next_resource
        self._next_resource += 1
        self.resources[rid] = Resource(rid, width, height, fmt,
                                       size_bytes=size)
        self.vram_used_bytes += size
        return rid

    def _resource(self, rid):
        if rid not in self.resources:
            raise VgpuError("unknown resource: %s" % rid)
        return self.resources[rid]

    def resource_attach_backing(self, rid):
        self._resource(rid).backing_attached = True

    def resource_detach_backing(self, rid):
        self._resource(rid).backing_attached = False

    def resource_ref(self, rid):
        resource = self._resource(rid)
        resource.refcount += 1
        return resource.refcount

    def resource_unref(self, rid):
        resource = self._resource(rid)
        resource.refcount -= 1
        if resource.refcount <= 0:
            del self.resources[rid]
            self.vram_used_bytes -= resource.size_bytes
            if self.scanout_resource == rid:
                self.scanout_resource = 0
            return 0
        return resource.refcount

    def transfer(self, rid, direction):
        resource = self._resource(rid)
        if direction not in ("to_host", "from_host"):
            raise VgpuError("invalid direction")
        if not resource.backing_attached:
            raise VgpuError("no backing attached")
        return (rid, direction)

    # --- submit / fence / present --------------------------------
    def submit(self, ctx, resource_ids):
        if ctx not in self.contexts:
            raise VgpuError("unknown context: %s" % ctx)
        for rid in resource_ids:
            self._resource(rid)
        fence = Fence(self._next_fence)
        self._next_fence += 1
        self.fences[fence.fence_id] = fence
        return fence.fence_id

    def signal_fence(self, fence_id):
        if fence_id not in self.fences:
            raise VgpuError("unknown fence: %s" % fence_id)
        self.fences[fence_id].signaled = True

    def fence_poll(self, fence_id):
        if fence_id not in self.fences:
            raise VgpuError("unknown fence: %s" % fence_id)
        return self.fences[fence_id].signaled

    def set_scanout(self, rid):
        if not self.caps.supports_present:
            raise VgpuError("present not reported")
        self._resource(rid)
        self.scanout_resource = rid

    def resource_flush(self, rid):
        # rid 0 is the no-scanout sentinel, not a resource: it
        # must fail even when scanout_resource is also 0 (e.g.
        # right after reset), never pass by equality.
        if rid == 0 or rid not in self.resources \
                or rid != self.scanout_resource:
            raise VgpuError("flush of non-scanout resource")
        return rid

    def reset(self):
        self.resources.clear()
        self.contexts.clear()
        self.fences.clear()
        self.scanout_resource = 0
        self.vram_used_bytes = 0
        # Id counters are NOT restarted: reusing ids would
        # alias a stale pre-reset handle to a new object.

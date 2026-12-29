# SPDX-License-Identifier: GPL-3.0-or-later
# android-ukernel guest audio effect method surface.
# Original clean-room implementation. Shapes align with
# the measured audio effect surface (batches 237/264).
# Capability, descriptor and parameter range share one
# source; over-range values are rejected, never clamped,
# and unknown extensions fail deterministically.
# Batch 275 plus review fixes: the descriptor is handed
# out (and taken in) as an immutable-by-copy snapshot,
# ranges must be finite with minimum <= maximum, and a
# disabled effect rejects set_parameter.
# Batch 292 reviewed: those semantics were already
# present in stronger form (finite ranges, constructor
# parameter validation) and are kept; review fix adds
# descriptor drift detection -- post-construction
# mutation of the descriptor is rejected on every
# report/parameter use instead of being reported or
# checked against as-is.

import copy
import math
from dataclasses import dataclass, field


class EffectError(ValueError):
    pass


@dataclass
class ParameterRange:
    minimum: float
    maximum: float

    def __post_init__(self):
        if not (math.isfinite(self.minimum)
                and math.isfinite(self.maximum)):
            raise EffectError("non-finite parameter range")
        if self.minimum > self.maximum:
            raise EffectError("parameter range minimum > maximum")

    def check(self, name, value):
        self.__post_init__()  # re-check a mutated range
        if not math.isfinite(value):
            raise EffectError("non-finite parameter: %s" % name)
        if not (self.minimum <= value <= self.maximum):
            raise EffectError(
                "parameter out of reported range: %s" % name)
        return value


@dataclass
class EffectDescriptor:
    name: str
    version: str
    ranges: dict = field(default_factory=dict)
    # name -> ParameterRange, the reported surface

    def __post_init__(self):
        if not self.name or not str(self.name).strip() \
                or not self.version \
                or not str(self.version).strip():
            raise EffectError("empty descriptor name/version")
        if not self.ranges:
            raise EffectError("descriptor reports no parameters")
        for param, param_range in self.ranges.items():
            if not param or not str(param).strip():
                raise EffectError("empty parameter name")
            if not isinstance(param_range, ParameterRange):
                raise EffectError(
                    "range for %s is not a ParameterRange" % param)
            param_range.__post_init__()  # re-check mutated ranges


@dataclass
class GuestAudioEffect:
    """One effect instance, capability same-source."""
    descriptor: EffectDescriptor = None
    parameters: dict = field(default_factory=dict)
    enabled: bool = False
    _descriptor_snapshot: object = field(
        default=None, repr=False, compare=False)

    def __post_init__(self):
        if self.descriptor is None:
            self.descriptor = EffectDescriptor(
                name="agc", version="v2",
                ranges={"gain_db": ParameterRange(-24.0, 24.0),
                        "level": ParameterRange(0.0, 1.0)})
        # Snapshot: later mutation of the caller's descriptor
        # must not rewrite this instance's reported surface.
        self.descriptor = copy.deepcopy(self.descriptor)
        self.descriptor.__post_init__()
        self._descriptor_snapshot = copy.deepcopy(self.descriptor)
        # Initial parameters are injection: parameters are
        # set only via set_parameter on an enabled effect,
        # never pre-loaded at construction.
        if self.parameters:
            raise EffectError(
                "initial parameters not accepted: %s"
                % sorted(self.parameters))
        self.parameters = {}
        self.enabled = False

    def _validate_descriptor(self):
        self.descriptor.__post_init__()
        snap = self._descriptor_snapshot
        if snap is not None and (
                self.descriptor.name != snap.name
                or self.descriptor.version != snap.version
                or set(self.descriptor.ranges) != set(snap.ranges)
                or any(
                    (r.minimum, r.maximum)
                    != (snap.ranges[n].minimum,
                        snap.ranges[n].maximum)
                    for n, r in self.descriptor.ranges.items())):
            raise EffectError(
                "descriptor mutated after construction")

    def get_capability(self):
        self._validate_descriptor()
        return {"name": self.descriptor.name,
                "version": self.descriptor.version,
                "parameters": {
                    name: [r.minimum, r.maximum]
                    for name, r in
                    self.descriptor.ranges.items()}}

    def get_descriptor(self):
        self._validate_descriptor()
        # Copy, so callers cannot mutate the reported surface.
        return copy.deepcopy(self.descriptor)

    def set_parameter(self, name, value):
        self._validate_descriptor()
        if not self.enabled:
            raise EffectError("effect disabled")
        param_range = self.descriptor.ranges.get(name)
        if param_range is None:
            raise EffectError(
                "unreported parameter: %s" % name)
        param_range.check(name, value)
        self.parameters[name] = value
        return value

    def get_parameter(self, name):
        self._validate_descriptor()
        if name not in self.descriptor.ranges:
            raise EffectError(
                "unreported parameter: %s" % name)
        if name not in self.parameters:
            raise EffectError(
                "parameter not set: %s" % name)
        return self.parameters[name]

    def command(self, command_id, payload=None):
        if command_id == "enable":
            self.enabled = True
            return True
        if command_id == "disable":
            self.enabled = False
            return False
        raise EffectError(
            "unknown command/extension: %s" % command_id)

    def reset(self):
        self.parameters.clear()
        self.enabled = False

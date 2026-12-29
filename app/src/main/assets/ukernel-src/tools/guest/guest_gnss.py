# SPDX-License-Identifier: GPL-3.0-or-later
# android-ukernel guest GNSS method surface.
# Original clean-room implementation. Shapes align with the
# measured gnss interface/type surface (batches 231/245/252).
# Real location is host-authorized forwarding; fixes are
# never fabricated and revocation degrades deterministically
# without stale-cache fallback.
# Second round (batch 273): only implemented capabilities
# are reported and none can be injected, accuracy/speed/
# bearing range-checked (NaN included), min_interval
# enforced, stop() clears the last location.
# Third round (batch 289, review-fixed): capabilities are
# fixed to the implemented set for report/check, bearing
#口径 is [0, 360) degrees (360 itself is rejected, it is
# the same heading as 0), constellations are validated
# against the known set same-source (no injection, no
# post-mutation drift), and altitude/timestamp are
# validated (finite altitude; finite, non-negative
# timestamp) alongside accuracy/speed (finite, non-negative).
# Delivered locations are copied in and out.

import math
from dataclasses import dataclass, field, replace


class GnssError(ValueError):
    pass


@dataclass
class GnssLocation:
    latitude_deg: float
    longitude_deg: float
    altitude_m: float = 0.0
    speed_mps: float = 0.0
    bearing_deg: float = 0.0
    accuracy_m: float = 0.0
    timestamp_ms: int = 0


IMPLEMENTED_CAPABILITIES = ("location",)
# Only constellations this guest surface reports; any
# other name (QZSS/IRNSS/SBAS/...) is injection, rejected.
KNOWN_CONSTELLATIONS = ("GPS", "GLONASS", "GALILEO", "BEIDOU")


@dataclass
class GuestGnss:
    # Only implemented surfaces are reported; injecting an
    # unimplemented capability (measurements etc.) is an
    # error, never reported as-is.
    capabilities: tuple = ("location",)
    constellations: tuple = ("GPS", "GLONASS", "GALILEO", "BEIDOU")
    started: bool = False
    min_interval_ms: int = 1000
    last_location: object = None
    callback: object = None

    def __post_init__(self):
        self.capabilities = tuple(self.capabilities)
        self.constellations = tuple(self.constellations)
        for cap in self.capabilities:
            if cap not in IMPLEMENTED_CAPABILITIES:
                raise GnssError(
                    "unimplemented capability: %s" % cap)
        self._validate_constellations()
        if not (self.min_interval_ms >= 0) \
                or not math.isfinite(self.min_interval_ms):
            raise GnssError("negative interval")

    def _validate_constellations(self):
        """Same-source validation on construction and every
        report/check: unknown/empty/duplicate constellations,
        injected or mutated in afterwards, raise instead of
        being reported or accepted as-is."""
        values = tuple(self.constellations)
        if not values or len(set(values)) != len(values):
            raise GnssError("invalid reported constellations")
        for name in values:
            if name not in KNOWN_CONSTELLATIONS:
                raise GnssError(
                    "unknown constellation: %s" % name)
        self.constellations = values
        return values

    def _emit(self, name, *args):
        if self.callback is not None:
            method = getattr(self.callback, name, None)
            if method is not None:
                method(*args)

    def get_capabilities(self):
        # Fixed implemented set: construction input never
        # widens (or narrows) the capability report.
        return {"capabilities": list(IMPLEMENTED_CAPABILITIES),
                "constellations":
                    list(self._validate_constellations())}

    def check_capability(self, name):
        if name not in IMPLEMENTED_CAPABILITIES:
            raise GnssError("unreported capability: %s" % name)
        return name

    def check_constellation(self, name):
        if name not in self._validate_constellations():
            raise GnssError("unreported constellation: %s" % name)
        return name

    def set_position_mode(self, min_interval_ms):
        if not (min_interval_ms >= 0) \
                or not math.isfinite(min_interval_ms):
            raise GnssError("negative interval")
        self.min_interval_ms = min_interval_ms
        return self.min_interval_ms

    def start(self):
        if self.started:
            return True
        self.started = True
        self._emit("on_started")
        return True

    def stop(self):
        was_started = self.started
        self.started = False
        self.last_location = None  # no stale fix after stop
        if was_started:
            self._emit("on_stopped")

    def deliver_location(self, location):
        """Host source delivers; nothing is invented here."""
        if not self.started:
            raise GnssError("gnss not started")
        if not (-90.0 <= location.latitude_deg <= 90.0):
            raise GnssError("latitude out of range")
        if not (-180.0 <= location.longitude_deg <= 180.0):
            raise GnssError("longitude out of range")
        if not math.isfinite(location.accuracy_m) \
                or location.accuracy_m < 0:
            raise GnssError("invalid accuracy_m: %s"
                            % location.accuracy_m)
        if not math.isfinite(location.speed_mps) \
                or location.speed_mps < 0:
            raise GnssError("invalid speed_mps: %s"
                            % location.speed_mps)
        # Bearing口径: [0, 360); 360 is rejected (== 0),
        # NaN/inf fail the range comparison.
        if not (0.0 <= location.bearing_deg < 360.0):
            raise GnssError("bearing_deg out of range: %s"
                            % location.bearing_deg)
        if not math.isfinite(location.altitude_m):
            raise GnssError("invalid altitude_m: %s"
                            % location.altitude_m)
        if not math.isfinite(location.timestamp_ms) \
                or location.timestamp_ms < 0:
            raise GnssError(
                "invalid timestamp_ms: %s" % location.timestamp_ms)
        if (self.last_location is not None
                and location.timestamp_ms
                < self.last_location.timestamp_ms):
            raise GnssError("timestamp regression")
        if (self.last_location is not None
                and location.timestamp_ms
                - self.last_location.timestamp_ms
                < self.min_interval_ms):
            raise GnssError(
                "min_interval_ms not met: %d < %d"
                % (location.timestamp_ms
                   - self.last_location.timestamp_ms,
                   self.min_interval_ms))
        # Copy in/out: caller mutation of the delivered
        # object must not rewrite the stored fix.
        self.last_location = replace(location)
        self._emit("on_location", replace(location))
        return replace(location)

    def get_last_location(self):
        if self.last_location is None:
            return None
        return replace(self.last_location)

    def inject_time(self, time_ms, reference_ms, uncertainty_ms):
        if not all(math.isfinite(v) for v in
                   (time_ms, reference_ms, uncertainty_ms)) \
                or not (uncertainty_ms >= 0) \
                or time_ms < 0 or reference_ms < 0:
            raise GnssError("negative time injection")
        return (time_ms, reference_ms, uncertainty_ms)

    def permission_revoked(self):
        self.stop()  # also clears last_location
        self._emit("on_permission_revoked")

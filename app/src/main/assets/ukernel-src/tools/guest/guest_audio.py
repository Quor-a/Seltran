# SPDX-License-Identifier: GPL-3.0-or-later
# android-ukernel guest audio method surface.
# Original clean-room implementation. Shapes align with the
# measured audio core/common surface (batches 228/237/243/248).
# Real microphone/speaker bytes are host-authorized forwarding;
# this module owns guest state and format same-source checks,
# and never resamples or clamps silently.
# Second round (batch 271): gain range in report surface,
# negative frame_count rejected, flush/standby gated.
# Third round (batch 287, review-fixed): start is gated
# to standby/paused/flushed and idempotent from started,
# NaN gain explicitly rejected, reset() also resets the
# stream id counter, and the gain range / format sets are
# validated same-source on construction and on every use
# so injected or post-mutated values cannot drift the
# report away from the checks. Format sets are copied in
# as tuples; an opened stream copies its format.

import math
from dataclasses import dataclass, field, replace

KNOWN_ENCODINGS = ("PCM_16_BIT", "PCM_FLOAT", "PCM_8_BIT")


class AudioError(ValueError):
    pass


@dataclass
class AudioFormat:
    sample_rate_hz: int
    channel_count: int
    encoding: str = "PCM_16_BIT"

    def frame_bytes(self):
        bytes_per_sample = {"PCM_16_BIT": 2, "PCM_FLOAT": 4,
                            "PCM_8_BIT": 1}.get(self.encoding)
        if bytes_per_sample is None:
            raise AudioError("unreported encoding: %s"
                             % self.encoding)
        return bytes_per_sample * self.channel_count


@dataclass
class Stream:
    stream_id: int
    direction: str  # "out" or "in"
    fmt: AudioFormat
    state: str = "standby"  # standby/started/paused/flushed
    frames_written: int = 0
    frames_read: int = 0
    muted: bool = False
    gain_db: float = 0.0

    # Legal transitions (standby and started are idempotent
    # self-transitions; every other self-transition illegal):
    #   start:   standby/paused/flushed -> started (started: no-op)
    #   pause:   started -> paused
    #   flush:   started/paused -> flushed (clears frame counts)
    #   standby: paused/flushed -> standby (standby: no-op)
    def start(self):
        if self.state == "started":
            return
        if self.state not in ("standby", "paused", "flushed"):
            raise AudioError("start from %s" % self.state)
        self.state = "started"

    def pause(self):
        if self.state != "started":
            raise AudioError("pause from %s" % self.state)
        self.state = "paused"

    def flush(self):
        if self.state not in ("started", "paused"):
            raise AudioError("flush from %s" % self.state)
        self.state = "flushed"
        self.frames_written = 0
        self.frames_read = 0

    def standby(self):
        if self.state == "standby":
            return
        if self.state not in ("paused", "flushed"):
            raise AudioError("standby from %s" % self.state)
        self.state = "standby"

    def write(self, data):
        if self.direction != "out":
            raise AudioError("write on input stream")
        if self.state != "started":
            raise AudioError("write while %s" % self.state)
        frame = self.fmt.frame_bytes()
        if len(data) % frame:
            raise AudioError("partial frame rejected")
        self.frames_written += len(data) // frame
        return len(data)

    def read(self, frame_count, host_bytes=b""):
        if self.direction != "in":
            raise AudioError("read on output stream")
        if self.state != "started":
            raise AudioError("read while %s" % self.state)
        if frame_count < 0:
            raise AudioError("negative frame_count: %d"
                             % frame_count)
        frame = self.fmt.frame_bytes()
        want = frame_count * frame
        if len(host_bytes) < want:
            raise AudioError("host underrun: %d < %d"
                             % (len(host_bytes), want))
        self.frames_read += frame_count
        return host_bytes[:want]


@dataclass
class GuestAudioModule:
    """IModule-shaped guest simulation, capability same-source."""
    supported_rates: tuple = (8000, 16000, 44100, 48000)
    supported_channels: tuple = (1, 2)
    supported_encodings: tuple = ("PCM_16_BIT", "PCM_FLOAT")
    streams: dict = field(default_factory=dict)
    master_mute: bool = False
    # Gain range is part of the capability report and the
    # set_stream_gain check reads these same fields.
    gain_min_db: float = -60.0
    gain_max_db: float = 0.0
    _next_stream: int = 1

    def __post_init__(self):
        # Copy in as tuples: a caller's list must not alias
        # the reported format sets.
        self.supported_rates = tuple(self.supported_rates)
        self.supported_channels = tuple(self.supported_channels)
        self.supported_encodings = tuple(self.supported_encodings)
        self._validate_capabilities()

    def _validate_capabilities(self):
        """Same-source validation, run on construction and
        on every report/check, so post-mutation drift of
        the gain range or format sets is rejected instead
        of being reported or checked against as-is."""
        if not (math.isfinite(self.gain_min_db)
                and math.isfinite(self.gain_max_db)
                and self.gain_min_db <= self.gain_max_db):
            raise AudioError("invalid reported gain range")
        for values, label in (
                (self.supported_rates, "rates"),
                (self.supported_channels, "channels"),
                (self.supported_encodings, "encodings")):
            if not values or len(set(values)) != len(values):
                raise AudioError(
                    "invalid reported %s" % label)
        if any(not isinstance(r, int) or isinstance(r, bool)
               or r <= 0 for r in self.supported_rates):
            raise AudioError("invalid reported rates")
        if any(not isinstance(c, int) or isinstance(c, bool)
               or c <= 0 for c in self.supported_channels):
            raise AudioError("invalid reported channels")
        if any(e not in KNOWN_ENCODINGS
               for e in self.supported_encodings):
            raise AudioError("invalid reported encodings")

    @property
    def gain_range_db(self):
        return (self.gain_min_db, self.gain_max_db)

    def get_supported_formats(self):
        self._validate_capabilities()
        return {"rates": list(self.supported_rates),
                "channels": list(self.supported_channels),
                "encodings": list(self.supported_encodings),
                "gain_range_db": [self.gain_min_db,
                                  self.gain_max_db]}

    def _check_format(self, fmt):
        self._validate_capabilities()
        if fmt.sample_rate_hz not in self.supported_rates:
            raise AudioError("unreported rate: %d"
                             % fmt.sample_rate_hz)
        if fmt.channel_count not in self.supported_channels:
            raise AudioError("unreported channels: %d"
                             % fmt.channel_count)
        if fmt.encoding not in self.supported_encodings:
            raise AudioError("unreported encoding: %s"
                             % fmt.encoding)

    def open_stream(self, direction, fmt):
        if direction not in ("out", "in"):
            raise AudioError("invalid direction")
        self._check_format(fmt)
        sid = self._next_stream
        self._next_stream += 1
        # Copy the format: mutating the caller's AudioFormat
        # must not change the opened stream's format.
        self.streams[sid] = Stream(sid, direction, replace(fmt))
        return self.streams[sid]

    def close_stream(self, stream_id):
        if stream_id not in self.streams:
            raise AudioError("unknown stream: %s" % stream_id)
        del self.streams[stream_id]

    def set_master_mute(self, muted):
        self.master_mute = bool(muted)
        return self.master_mute

    def set_stream_gain(self, stream_id, gain_db):
        if stream_id not in self.streams:
            raise AudioError("unknown stream: %s" % stream_id)
        self._validate_capabilities()
        if math.isnan(gain_db) or not math.isfinite(gain_db) \
                or not (self.gain_min_db <= gain_db
                        <= self.gain_max_db):
            raise AudioError("gain out of reported range")
        self.streams[stream_id].gain_db = gain_db

    def reset(self):
        self.streams.clear()
        self.master_mute = False
        self._next_stream = 1

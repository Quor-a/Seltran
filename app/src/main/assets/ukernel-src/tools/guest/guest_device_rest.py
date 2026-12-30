# SPDX-License-Identifier: GPL-3.0-or-later
# Coordinator re-vendor phase27: Abe batch-1949 device (code incl next);
# local bool/NaN/inf/str/float-for-int strengthening.
"""Sounddose / fingerprint fields / vGPU present sequence models.

Original clean-room. Report surface equals implemented surface;
unsupported is deterministic error, never silent downgrade.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import ClassVar


class DeviceRestError(ValueError):
    pass


class GuestSoundDose:
    """Cumulative sound dose; only delivered values, no fabrication."""

    IMPLEMENTED: ClassVar[tuple[str, ...]] = ("dose_percent", "mel")

    def __init__(self, limit_percent: float = 100.0) -> None:
        if not math.isfinite(limit_percent) or limit_percent <= 0:
            raise DeviceRestError("invalid limit")
        self.limit_percent = limit_percent
        self._dose = 0.0
        self._mel: float | None = None

    def report(self) -> dict:
        return {"fields": list(self.IMPLEMENTED),
                "limit_percent": self.limit_percent}

    def deliver(self, dose_percent: float, mel: float) -> None:
        for v in (dose_percent, mel):
            if not math.isfinite(v) or v < 0:
                raise DeviceRestError("invalid delivered value")
        if dose_percent < self._dose:
            raise DeviceRestError("dose must not decrease")
        self._dose, self._mel = dose_percent, mel

    def get(self) -> dict:
        if self._mel is None:
            raise DeviceRestError("no delivered dose")
        return {"dose_percent": self._dose, "mel": self._mel,
                "over_limit": self._dose > self.limit_percent}


@dataclass(frozen=True)
class FingerprintFields:
    """Field-shape model only; no biometric collection."""
    sensor_id: int
    sensor_type: str
    max_enrollments: int

    TYPES: ClassVar[tuple[str, ...]] = ("capacitive", "optical", "ultrasonic")

    def __post_init__(self) -> None:
        if self.sensor_id < 0:
            raise DeviceRestError("negative sensor_id")
        if self.sensor_type not in self.TYPES:
            raise DeviceRestError(f"unreported sensor_type {self.sensor_type!r}")
        if self.max_enrollments <= 0:
            raise DeviceRestError("max_enrollments must be positive")


@dataclass
class GuestVgpuPresent:
    """Six-step present sequence state machine."""
    STEPS: ClassVar[tuple[str, ...]] = (
        "get_display_info", "resource_create_2d", "attach_backing",
        "set_scanout", "transfer_to_host_2d", "resource_flush",
    )
    _index: int = field(default=0, init=False)

    def report(self) -> dict:
        return {"steps": list(self.STEPS)}

    def advance(self, step: str) -> None:
        expected = self.STEPS[self._index % len(self.STEPS)]
        # After flush, next frame may start at transfer.
        if self._index >= len(self.STEPS) and step == "transfer_to_host_2d":
            self._index = 5
            return
        if step != expected:
            raise DeviceRestError(f"out of sequence: expected {expected}")
        self._index += 1

    def reset(self) -> None:
        self._index = 0


@dataclass(frozen=True)
class ApnFields:
    apn: str
    protocol: str = "IPV4V6"

    PROTOCOLS: ClassVar[tuple[str, ...]] = ("IP", "IPV6", "IPV4V6")

    def __post_init__(self) -> None:
        if not self.apn.strip():
            raise DeviceRestError("empty apn")
        if self.protocol not in self.PROTOCOLS:
            raise DeviceRestError("unreported protocol")


@dataclass(frozen=True)
class WifiScanFields:
    ssid: str
    bssid: str
    frequency_mhz: int
    rssi_dbm: int

    def __post_init__(self) -> None:
        if not self.ssid or not self.bssid:
            raise DeviceRestError("empty ssid/bssid")
        if self.frequency_mhz <= 0:
            raise DeviceRestError("invalid frequency")
        if not -100 <= self.rssi_dbm <= 0:
            raise DeviceRestError("rssi out of range")


@dataclass(frozen=True)
class GnssFields:
    latitude: float
    longitude: float
    accuracy_m: float
    timestamp_ms: int

    def __post_init__(self) -> None:
        for v in (self.latitude, self.longitude, self.accuracy_m):
            if not math.isfinite(v):
                raise DeviceRestError("non-finite field")
        if not -90 <= self.latitude <= 90:
            raise DeviceRestError("latitude out of range")
        if not -180 <= self.longitude <= 180:
            raise DeviceRestError("longitude out of range")
        if self.accuracy_m < 0 or self.timestamp_ms < 0:
            raise DeviceRestError("negative field")


@dataclass(frozen=True)
class SerialFields:
    """Guest serial consistency shape only.

    Delivered values only; no fabrication and no
    outward deception surface.
    """

    serial: str
    model: str

    def __post_init__(self) -> None:
        if not self.serial.strip() or not self.model.strip():
            raise DeviceRestError("empty serial/model")


@dataclass(frozen=True)
class MicFields:
    sample_rate_hz: int
    channels: int

    RATES = (8000, 16000, 44100, 48000)

    def __post_init__(self) -> None:
        if self.sample_rate_hz not in self.RATES:
            raise DeviceRestError("unreported sample rate")
        if self.channels not in (1, 2):
            raise DeviceRestError("unreported channel count")


@dataclass(frozen=True)
class LocationFields:
    """Delivered location shape; revocation clears upstream."""

    latitude: float
    longitude: float
    provider: str

    PROVIDERS = ("gps", "network", "fused")

    def __post_init__(self) -> None:
        if not math.isfinite(self.latitude) or not math.isfinite(self.longitude):
            raise DeviceRestError("non-finite coordinate")
        if not -90 <= self.latitude <= 90:
            raise DeviceRestError("latitude out of range")
        if not -180 <= self.longitude <= 180:
            raise DeviceRestError("longitude out of range")
        if self.provider not in self.PROVIDERS:
            raise DeviceRestError("unreported provider")


@dataclass(frozen=True)
class WifiStateFields:
    mode: str
    connected_bssid: str = ""

    MODES = ("virtual", "real")

    def __post_init__(self) -> None:
        if self.mode not in self.MODES:
            raise DeviceRestError("unreported wifi mode")

@dataclass(frozen=True)
class RadioStateFields:
    mode: str
    rat: str = "LTE"

    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if self.rat not in ("LTE", "NR"):
            raise DeviceRestError("unreported rat")


@dataclass(frozen=True)
class AudioStateFields:
    mode: str
    sample_rate: int = 48000

    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if self.sample_rate not in (8000, 16000, 44100, 48000):
            raise DeviceRestError("unreported sample rate")

@dataclass(frozen=True)
class GnssStateFields:
    mode: str
    provider: str = "gps"

    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if self.provider not in ("gps", "network", "fused"):
            raise DeviceRestError("unreported provider")


@dataclass(frozen=True)
class FingerprintStateFields:
    mode: str
    sensor_type: str = "capacitive"

    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if self.sensor_type not in ("capacitive", "optical", "ultrasonic"):
            raise DeviceRestError("unreported sensor type")

@dataclass(frozen=True)
class WifiStateFields2:
    mode: str
    band: str = "2.4GHz"
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if self.band not in ("2.4GHz", "5GHz"):
            raise DeviceRestError("unreported band")

@dataclass(frozen=True)
class RadioStateFields2:
    mode: str
    sim_state: str = "not_ready"
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if self.sim_state not in ("not_ready", "ready", "absent"):
            raise DeviceRestError("unreported sim state")

@dataclass(frozen=True)
class GnssStateFields2:
    mode: str
    constellation: str = "gps"
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if self.constellation not in ("gps", "glonass", "galileo", "beidou"):
            raise DeviceRestError("unreported constellation")

@dataclass(frozen=True)
class AudioStateFields2:
    mode: str
    channels: int = 2
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if self.channels not in (1, 2):
            raise DeviceRestError("unreported channel count")

@dataclass(frozen=True)
class FingerprintStateFields2:
    mode: str
    max_enrollments: int = 5
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if self.max_enrollments <= 0:
            raise DeviceRestError("max_enrollments must be positive")

@dataclass(frozen=True)
class WifiStateFields3:
    mode: str
    security: str = "wpa2"
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if self.security not in ("open", "wpa2", "wpa3"):
            raise DeviceRestError("unreported security")

@dataclass(frozen=True)
class RadioStateFields3:
    mode: str
    rat: str = "lte"
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if self.rat not in ("lte", "nr"):
            raise DeviceRestError("unreported rat")

@dataclass(frozen=True)
class GnssStateFields3:
    mode: str
    fix: str = "none"
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if self.fix not in ("none", "2d", "3d"):
            raise DeviceRestError("unreported fix")

@dataclass(frozen=True)
class AudioStateFields3:
    mode: str
    rate_hz: int = 48000
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if self.rate_hz not in (8000, 16000, 44100, 48000):
            raise DeviceRestError("unreported rate")

@dataclass(frozen=True)
class WifiStateFields4:
    mode: str
    channel: int = 1
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.channel, bool) or not isinstance(self.channel, int) or not 1 <= self.channel <= 196:
            raise DeviceRestError("channel out of range")

@dataclass(frozen=True)
class FingerprintStateFields3:
    mode: str
    sensor: str = "capacitive"
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if self.sensor not in ("capacitive", "optical", "ultrasonic"):
            raise DeviceRestError("unreported sensor")

@dataclass(frozen=True)
class RadioStateFields4:
    mode: str
    service: str = "in_service"
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if self.service not in ("in_service", "out_of_service", "emergency_only", "power_off"):
            raise DeviceRestError("unreported service")

@dataclass(frozen=True)
class GnssStateFields4:
    mode: str
    accuracy_m: float = 5.0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if not (self.accuracy_m == self.accuracy_m and 0 <= self.accuracy_m <= 1000):
            raise DeviceRestError("accuracy out of range")

@dataclass(frozen=True)
class WifiStateFields5:
    mode: str
    rssi_dbm: int = -60
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if not (-100 <= self.rssi_dbm <= 0):
            raise DeviceRestError("rssi out of range")

@dataclass(frozen=True)
class AudioStateFields4:
    mode: str
    gain_db: float = -12.0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if not (self.gain_db == self.gain_db and -60 <= self.gain_db <= 0):
            raise DeviceRestError("gain out of range")

@dataclass(frozen=True)
class RadioStateFields5:
    mode: str
    signal_dbm: int = -80
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if not (-140 <= self.signal_dbm <= -30):
            raise DeviceRestError("signal out of range")

@dataclass(frozen=True)
class FingerprintStateFields4:
    mode: str
    lockout_ms: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.lockout_ms, bool) or not isinstance(self.lockout_ms, int) or self.lockout_ms < 0:
            raise DeviceRestError("lockout negative")

@dataclass(frozen=True)
class GnssStateFields5:
    mode: str
    satellites: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.satellites, bool) or not isinstance(self.satellites, int) or not (0 <= self.satellites <= 64):
            raise DeviceRestError("satellites out of range")

@dataclass(frozen=True)
class WifiStateFields6:
    mode: str
    frequency_mhz: int = 2412
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.frequency_mhz, bool) or not isinstance(self.frequency_mhz, int) or not (2400 <= self.frequency_mhz <= 7125):
            raise DeviceRestError("frequency out of range")

@dataclass(frozen=True)
class RadioStateFields6:
    mode: str
    data_state: str = "disconnected"
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if self.data_state not in ("disconnected", "connected", "connecting"):
            raise DeviceRestError("unreported data state")

@dataclass(frozen=True)
class AudioStateFields5:
    mode: str
    volume: float = 0.5
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.volume, bool) or not isinstance(self.volume, (int, float)) or not math.isfinite(self.volume) or not (0.0 <= self.volume <= 1.0):
            raise DeviceRestError("volume out of range")

@dataclass(frozen=True)
class GnssStateFields6:
    mode: str
    interval_ms: int = 1000
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if self.interval_ms <= 0:
            raise DeviceRestError("interval non-positive")

@dataclass(frozen=True)
class FingerprintStateFields5:
    mode: str
    enrolled: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.enrolled, bool) or not isinstance(self.enrolled, int) or not (0 <= self.enrolled <= 10):
            raise DeviceRestError("enrolled out of range")

@dataclass(frozen=True)
class WifiStateFields7:
    mode: str
    link_speed_mbps: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.link_speed_mbps, bool) or not isinstance(self.link_speed_mbps, int) or self.link_speed_mbps < 0:
            raise DeviceRestError("link speed negative")

@dataclass(frozen=True)
class RadioStateFields7:
    mode: str
    roaming: bool = False
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")

@dataclass(frozen=True)
class AudioStateFields6:
    mode: str
    muted: bool = False
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")

@dataclass(frozen=True)
class GnssStateFields7:
    mode: str
    speed_mps: float = 0.0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.speed_mps, bool) or not isinstance(self.speed_mps, (int, float)) or not math.isfinite(self.speed_mps) or not (0.0 <= self.speed_mps <= 1000.0):
            raise DeviceRestError("speed out of range")

@dataclass(frozen=True)
class WifiStateFields8:
    mode: str
    tx_mbps: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.tx_mbps, bool) or not isinstance(self.tx_mbps, int) or self.tx_mbps < 0:
            raise DeviceRestError("tx out of range")

@dataclass(frozen=True)
class RadioStateFields8:
    mode: str
    emergency: bool = False
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")

@dataclass(frozen=True)
class FingerprintStateFields6:
    mode: str
    interactive: bool = False
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")

@dataclass(frozen=True)
class AudioStateFields7:
    mode: str
    latency_ms: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.latency_ms, bool) or not isinstance(self.latency_ms, int) or self.latency_ms < 0:
            raise DeviceRestError("latency out of range")

@dataclass(frozen=True)
class GnssStateFields8:
    mode: str
    bearing_deg: float = 0.0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.bearing_deg, bool) or not isinstance(self.bearing_deg, (int, float)) or not math.isfinite(self.bearing_deg) or not (0.0 <= self.bearing_deg <= 360.0):
            raise DeviceRestError("bearing out of range")

@dataclass(frozen=True)
class RadioStateFields9:
    mode: str
    cell_id: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.cell_id, bool) or not isinstance(self.cell_id, int) or self.cell_id < 0:
            raise DeviceRestError("cell id out of range")

@dataclass(frozen=True)
class WifiStateFields9:
    mode: str
    rx_mbps: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.rx_mbps, bool) or not isinstance(self.rx_mbps, int) or self.rx_mbps < 0:
            raise DeviceRestError("rx out of range")

@dataclass(frozen=True)
class FingerprintStateFields7:
    mode: str
    attempts: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.attempts, bool) or not isinstance(self.attempts, int) or self.attempts < 0:
            raise DeviceRestError("attempts out of range")

@dataclass(frozen=True)
class AudioStateFields8:
    mode: str
    sample_count: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.sample_count, bool) or not isinstance(self.sample_count, int) or self.sample_count < 0:
            raise DeviceRestError("sample count out of range")

@dataclass(frozen=True)
class GnssStateFields9:
    mode: str
    altitude_m: float = 0.0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if not (-1000.0 <= self.altitude_m <= 10000.0):
            raise DeviceRestError("altitude out of range")

@dataclass(frozen=True)
class WifiStateFields10:
    mode: str
    channel_width_mhz: int = 20
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if self.channel_width_mhz not in (20, 40, 80, 160):
            raise DeviceRestError("unreported channel width")

@dataclass(frozen=True)
class RadioStateFields10:
    mode: str
    rsrp_dbm: float = -90.0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if not (-140.0 <= self.rsrp_dbm <= -30.0):
            raise DeviceRestError("rsrp out of range")

@dataclass(frozen=True)
class AudioStateFields9:
    mode: str
    underrun_count: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.underrun_count, bool) or not isinstance(self.underrun_count, int) or self.underrun_count < 0:
            raise DeviceRestError("underrun negative")

@dataclass(frozen=True)
class FingerprintStateFields8:
    mode: str
    enrolled_count: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.enrolled_count, bool) or not isinstance(self.enrolled_count, int) or self.enrolled_count < 0:
            raise DeviceRestError("enrolled negative")

@dataclass(frozen=True)
class GnssStateFields10:
    mode: str
    accuracy_m: float = 0.0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.accuracy_m, bool) or not isinstance(self.accuracy_m, (int, float)) or not math.isfinite(self.accuracy_m) or self.accuracy_m < 0:
            raise DeviceRestError("accuracy negative")

@dataclass(frozen=True)
class WifiStateFields11:
    mode: str
    tx_mbps: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.tx_mbps, bool) or not isinstance(self.tx_mbps, int) or self.tx_mbps < 0:
            raise DeviceRestError("tx negative")

@dataclass(frozen=True)
class RadioStateFields11:
    mode: str
    rsrq_db: float = -10.0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if not (-30.0 <= self.rsrq_db <= 0.0):
            raise DeviceRestError("rsrq out of range")

@dataclass(frozen=True)
class AudioStateFields10:
    mode: str
    overrun_count: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.overrun_count, bool) or not isinstance(self.overrun_count, int) or self.overrun_count < 0:
            raise DeviceRestError("overrun negative")

@dataclass(frozen=True)
class GnssStateFields11:
    mode: str
    speed_mps: float = 0.0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.speed_mps, bool) or not isinstance(self.speed_mps, (int, float)) or not math.isfinite(self.speed_mps) or self.speed_mps < 0:
            raise DeviceRestError("speed negative")

@dataclass(frozen=True)
class FingerprintStateFields9:
    mode: str
    lockout_ms: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.lockout_ms, bool) or not isinstance(self.lockout_ms, int) or self.lockout_ms < 0:
            raise DeviceRestError("lockout negative")

@dataclass(frozen=True)
class WifiStateFields12:
    mode: str
    rssi_dbm: int = -50
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if not (-100 <= self.rssi_dbm <= 0):
            raise DeviceRestError("rssi out of range")

@dataclass(frozen=True)
class RadioStateFields12:
    mode: str
    sinr_db: float = 10.0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if not (-30.0 <= self.sinr_db <= 40.0):
            raise DeviceRestError("sinr out of range")

@dataclass(frozen=True)
class AudioStateFields11:
    mode: str
    latency_ms: int = 20
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.latency_ms, bool) or not isinstance(self.latency_ms, int) or self.latency_ms < 0:
            raise DeviceRestError("latency negative")

@dataclass(frozen=True)
class GnssStateFields12:
    mode: str
    altitude_m: float = 0.0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")

@dataclass(frozen=True)
class FingerprintStateFields10:
    mode: str
    fail_count: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.fail_count, bool) or not isinstance(self.fail_count, int) or self.fail_count < 0:
            raise DeviceRestError("fail count negative")

@dataclass(frozen=True)
class WifiStateFields13:
    mode: str
    rx_mbps: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.rx_mbps, bool) or not isinstance(self.rx_mbps, int) or self.rx_mbps < 0:
            raise DeviceRestError("rx negative")

@dataclass(frozen=True)
class RadioStateFields13:
    mode: str
    cell_id: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.cell_id, bool) or not isinstance(self.cell_id, int) or self.cell_id < 0:
            raise DeviceRestError("cell id negative")

@dataclass(frozen=True)
class AudioStateFields12:
    mode: str
    xruns: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.xruns, bool) or not isinstance(self.xruns, int) or self.xruns < 0:
            raise DeviceRestError("xruns negative")

@dataclass(frozen=True)
class GnssStateFields13:
    mode: str
    sv_count: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.sv_count, bool) or not isinstance(self.sv_count, int) or self.sv_count < 0:
            raise DeviceRestError("sv count negative")

@dataclass(frozen=True)
class FingerprintStateFields11:
    mode: str
    template_count: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.template_count, bool) or not isinstance(self.template_count, int) or self.template_count < 0:
            raise DeviceRestError("template count negative")

@dataclass(frozen=True)
class WifiStateFields14:
    mode: str
    channel: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.channel, bool) or not isinstance(self.channel, int) or self.channel < 0:
            raise DeviceRestError("channel negative")

@dataclass(frozen=True)
class RadioStateFields14:
    mode: str
    tac: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.tac, bool) or not isinstance(self.tac, int) or self.tac < 0:
            raise DeviceRestError("tac negative")

@dataclass(frozen=True)
class AudioStateFields13:
    mode: str
    sample_rate_hz: int = 48000
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if self.sample_rate_hz <= 0:
            raise DeviceRestError("sample rate nonpositive")

@dataclass(frozen=True)
class GnssStateFields14:
    mode: str
    heading_deg: float = 0.0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.heading_deg, bool) or not isinstance(self.heading_deg, (int, float)) or not math.isfinite(self.heading_deg) or not (0.0 <= self.heading_deg <= 360.0):
            raise DeviceRestError("heading out of range")

@dataclass(frozen=True)
class FingerprintStateFields12:
    mode: str
    sensor_id: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.sensor_id, bool) or not isinstance(self.sensor_id, int) or self.sensor_id < 0:
            raise DeviceRestError("sensor id negative")

@dataclass(frozen=True)
class WifiStateFields15:
    mode: str
    frequency_mhz: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.frequency_mhz, bool) or not isinstance(self.frequency_mhz, int) or self.frequency_mhz < 0:
            raise DeviceRestError("frequency negative")

@dataclass(frozen=True)
class RadioStateFields15:
    mode: str
    band: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.band, bool) or not isinstance(self.band, int) or self.band < 0:
            raise DeviceRestError("band negative")

@dataclass(frozen=True)
class AudioStateFields14:
    mode: str
    channels: int = 2
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if self.channels <= 0:
            raise DeviceRestError("channels nonpositive")

@dataclass(frozen=True)
class GnssStateFields15:
    mode: str
    ttff_ms: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ttff_ms, bool) or not isinstance(self.ttff_ms, int) or self.ttff_ms < 0:
            raise DeviceRestError("ttff negative")

@dataclass(frozen=True)
class FingerprintStateFields13:
    mode: str
    quality: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.quality, bool) or not isinstance(self.quality, int) or not (0 <= self.quality <= 100):
            raise DeviceRestError("quality out of range")

@dataclass(frozen=True)
class WifiStateFields16:
    mode: str
    width_mhz: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.width_mhz, bool) or not isinstance(self.width_mhz, int) or self.width_mhz < 0:
            raise DeviceRestError("width negative")

@dataclass(frozen=True)
class RadioStateFields16:
    mode: str
    arfcn: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.arfcn, bool) or not isinstance(self.arfcn, int) or self.arfcn < 0:
            raise DeviceRestError("arfcn negative")

@dataclass(frozen=True)
class AudioStateFields15:
    mode: str
    buffer_frames: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.buffer_frames, bool) or not isinstance(self.buffer_frames, int) or self.buffer_frames < 0:
            raise DeviceRestError("buffer_frames negative")

@dataclass(frozen=True)
class GnssStateFields16:
    mode: str
    cn0_dbhz: float = 0.0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.cn0_dbhz, bool) or not isinstance(self.cn0_dbhz, (int, float)) or not math.isfinite(self.cn0_dbhz) or not (0.0 <= self.cn0_dbhz <= 63.0):
            raise DeviceRestError("cn0 out of range")

@dataclass(frozen=True)
class FingerprintStateFields14:
    mode: str
    attempt_count: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.attempt_count, bool) or not isinstance(self.attempt_count, int) or self.attempt_count < 0:
            raise DeviceRestError("attempt_count negative")

@dataclass(frozen=True)
class WifiStateFields17:
    mode: str
    stream_count: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.stream_count, bool) or not isinstance(self.stream_count, int) or self.stream_count < 0:
            raise DeviceRestError("stream_count negative")

@dataclass(frozen=True)
class RadioStateFields17:
    mode: str
    pci: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.pci, bool) or not isinstance(self.pci, int) or self.pci < 0:
            raise DeviceRestError("pci negative")

@dataclass(frozen=True)
class AudioStateFields16:
    mode: str
    bit_depth: int = 16
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if self.bit_depth not in (8, 16, 24, 32):
            raise DeviceRestError("unreported bit_depth")

@dataclass(frozen=True)
class GnssStateFields17:
    mode: str
    fix_age_ms: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.fix_age_ms, bool) or not isinstance(self.fix_age_ms, int) or self.fix_age_ms < 0:
            raise DeviceRestError("fix_age_ms negative")

@dataclass(frozen=True)
class FingerprintStateFields15:
    mode: str
    lockout_ms: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.lockout_ms, bool) or not isinstance(self.lockout_ms, int) or self.lockout_ms < 0:
            raise DeviceRestError("lockout_ms negative")

@dataclass(frozen=True)
class WifiStateFields18:
    mode: str
    tx_retries: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.tx_retries, bool) or not isinstance(self.tx_retries, int) or self.tx_retries < 0:
            raise DeviceRestError("tx_retries negative")

@dataclass(frozen=True)
class RadioStateFields18:
    mode: str
    mcc: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.mcc, bool) or not isinstance(self.mcc, int) or not 0 <= self.mcc <= 999:
            raise DeviceRestError("mcc out of range")

@dataclass(frozen=True)
class AudioStateFields17:
    mode: str
    period_frames: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.period_frames, bool) or not isinstance(self.period_frames, int) or self.period_frames < 0:
            raise DeviceRestError("period_frames negative")

@dataclass(frozen=True)
class GnssStateFields18:
    mode: str
    vertical_accuracy_m: float = 0.0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.vertical_accuracy_m, bool) or not isinstance(self.vertical_accuracy_m, (int, float)) or not math.isfinite(self.vertical_accuracy_m) or not 0.0 <= self.vertical_accuracy_m < float("inf"):
            raise DeviceRestError("vertical_accuracy_m out of range")

@dataclass(frozen=True)
class FingerprintStateFields16:
    mode: str
    enrolled_count: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.enrolled_count, bool) or not isinstance(self.enrolled_count, int) or self.enrolled_count < 0:
            raise DeviceRestError("enrolled_count negative")

@dataclass(frozen=True)
class WifiStateFields19:
    mode: str
    roam_count: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.roam_count, bool) or not isinstance(self.roam_count, int) or self.roam_count < 0:
            raise DeviceRestError("roam_count negative")

@dataclass(frozen=True)
class RadioStateFields19:
    mode: str
    mnc: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.mnc, bool) or not isinstance(self.mnc, int) or not 0 <= self.mnc <= 999:
            raise DeviceRestError("mnc out of range")

@dataclass(frozen=True)
class AudioStateFields18:
    mode: str
    mute_count: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.mute_count, bool) or not isinstance(self.mute_count, int) or self.mute_count < 0:
            raise DeviceRestError("mute_count negative")

@dataclass(frozen=True)
class GnssStateFields19:
    mode: str
    hdop: float = 0.0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.hdop, bool) or not isinstance(self.hdop, (int, float)) or not math.isfinite(self.hdop) or not 0.0 <= self.hdop < float("inf"):
            raise DeviceRestError("hdop out of range")

@dataclass(frozen=True)
class FingerprintStateFields17:
    mode: str
    retry_count: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.retry_count, bool) or not isinstance(self.retry_count, int) or self.retry_count < 0:
            raise DeviceRestError("retry_count negative")

@dataclass(frozen=True)
class WifiStateFields20:
    mode: str
    scan_count: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.scan_count, bool) or not isinstance(self.scan_count, int) or self.scan_count < 0:
            raise DeviceRestError("scan_count negative")

@dataclass(frozen=True)
class RadioStateFields20:
    mode: str
    lac: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.lac, bool) or not isinstance(self.lac, int) or self.lac < 0:
            raise DeviceRestError("lac negative")

@dataclass(frozen=True)
class AudioStateFields19:
    mode: str
    route_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.route_index, bool) or not isinstance(self.route_index, int) or self.route_index < 0:
            raise DeviceRestError("route_index negative")

@dataclass(frozen=True)
class GnssStateFields20:
    mode: str
    pdop: float = 0.0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.pdop, bool) or not isinstance(self.pdop, (int, float)) or not math.isfinite(self.pdop) or not 0.0 <= self.pdop < float("inf"):
            raise DeviceRestError("pdop out of range")

@dataclass(frozen=True)
class FingerprintStateFields18:
    mode: str
    sensor_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.sensor_index, bool) or not isinstance(self.sensor_index, int) or self.sensor_index < 0:
            raise DeviceRestError("sensor_index negative")

@dataclass(frozen=True)
class WifiStateFields21:
    mode: str
    band_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.band_index, bool) or not isinstance(self.band_index, int) or self.band_index < 0:
            raise DeviceRestError("band_index negative")

@dataclass(frozen=True)
class RadioStateFields21:
    mode: str
    rat_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.rat_index, bool) or not isinstance(self.rat_index, int) or self.rat_index < 0:
            raise DeviceRestError("rat_index negative")

@dataclass(frozen=True)
class AudioStateFields20:
    mode: str
    stream_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.stream_index, bool) or not isinstance(self.stream_index, int) or self.stream_index < 0:
            raise DeviceRestError("stream_index negative")

@dataclass(frozen=True)
class GnssStateFields21:
    mode: str
    vdop: float = 0.0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.vdop, bool) or not isinstance(self.vdop, (int, float)) or not math.isfinite(self.vdop) or not 0.0 <= self.vdop < float("inf"):
            raise DeviceRestError("vdop out of range")

@dataclass(frozen=True)
class FingerprintStateFields19:
    mode: str
    template_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.template_index, bool) or not isinstance(self.template_index, int) or self.template_index < 0:
            raise DeviceRestError("template_index negative")

@dataclass(frozen=True)
class WifiStateFields22:
    mode: str
    ap_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.ap_index, bool) or not isinstance(self.ap_index, int) or self.ap_index < 0:
            raise DeviceRestError("ap_index negative")

@dataclass(frozen=True)
class RadioStateFields22:
    mode: str
    sim_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.sim_index, bool) or not isinstance(self.sim_index, int) or self.sim_index < 0:
            raise DeviceRestError("sim_index negative")

@dataclass(frozen=True)
class AudioStateFields21:
    mode: str
    device_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.device_index, bool) or not isinstance(self.device_index, int) or self.device_index < 0:
            raise DeviceRestError("device_index negative")

@dataclass(frozen=True)
class GnssStateFields22:
    mode: str
    sat_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.sat_index, bool) or not isinstance(self.sat_index, int) or self.sat_index < 0:
            raise DeviceRestError("sat_index negative")

@dataclass(frozen=True)
class FingerprintStateFields20:
    mode: str
    user_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.user_index, bool) or not isinstance(self.user_index, int) or self.user_index < 0:
            raise DeviceRestError("user_index negative")

@dataclass(frozen=True)
class WifiStateFields23:
    mode: str
    iface_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.iface_index, bool) or not isinstance(self.iface_index, int) or self.iface_index < 0:
            raise DeviceRestError("iface_index negative")

@dataclass(frozen=True)
class RadioStateFields23:
    mode: str
    cell_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.cell_index, bool) or not isinstance(self.cell_index, int) or self.cell_index < 0:
            raise DeviceRestError("cell_index negative")

@dataclass(frozen=True)
class AudioStateFields22:
    mode: str
    port_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.port_index, bool) or not isinstance(self.port_index, int) or self.port_index < 0:
            raise DeviceRestError("port_index negative")

@dataclass(frozen=True)
class GnssStateFields23:
    mode: str
    constellation_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.constellation_index, bool) or not isinstance(self.constellation_index, int) or self.constellation_index < 0:
            raise DeviceRestError("constellation_index negative")

@dataclass(frozen=True)
class FingerprintStateFields21:
    mode: str
    finger_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.finger_index, bool) or not isinstance(self.finger_index, int) or self.finger_index < 0:
            raise DeviceRestError("finger_index negative")

@dataclass(frozen=True)
class WifiStateFields24:
    mode: str
    network_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.network_index, bool) or not isinstance(self.network_index, int) or self.network_index < 0:
            raise DeviceRestError("network_index negative")

@dataclass(frozen=True)
class RadioStateFields24:
    mode: str
    subscription_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.subscription_index, bool) or not isinstance(self.subscription_index, int) or self.subscription_index < 0:
            raise DeviceRestError("subscription_index negative")

@dataclass(frozen=True)
class AudioStateFields23:
    mode: str
    effect_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.effect_index, bool) or not isinstance(self.effect_index, int) or self.effect_index < 0:
            raise DeviceRestError("effect_index negative")

@dataclass(frozen=True)
class GnssStateFields24:
    mode: str
    signal_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.signal_index, bool) or not isinstance(self.signal_index, int) or self.signal_index < 0:
            raise DeviceRestError("signal_index negative")

@dataclass(frozen=True)
class FingerprintStateFields22:
    mode: str
    session_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.session_index, bool) or not isinstance(self.session_index, int) or self.session_index < 0:
            raise DeviceRestError("session_index negative")

@dataclass(frozen=True)
class WifiStateFields25:
    mode: str
    profile_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.profile_index, bool) or not isinstance(self.profile_index, int) or self.profile_index < 0:
            raise DeviceRestError("profile_index negative")

@dataclass(frozen=True)
class RadioStateFields25:
    mode: str
    call_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.call_index, bool) or not isinstance(self.call_index, int) or self.call_index < 0:
            raise DeviceRestError("call_index negative")

@dataclass(frozen=True)
class AudioStateFields24:
    mode: str
    channel_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.channel_index, bool) or not isinstance(self.channel_index, int) or self.channel_index < 0:
            raise DeviceRestError("channel_index negative")

@dataclass(frozen=True)
class GnssStateFields25:
    mode: str
    provider_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.provider_index, bool) or not isinstance(self.provider_index, int) or self.provider_index < 0:
            raise DeviceRestError("provider_index negative")

@dataclass(frozen=True)
class FingerprintStateFields23:
    mode: str
    callback_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.callback_index, bool) or not isinstance(self.callback_index, int) or self.callback_index < 0:
            raise DeviceRestError("callback_index negative")

@dataclass(frozen=True)
class WifiStateFields26:
    mode: str
    peer_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.peer_index, bool) or not isinstance(self.peer_index, int) or self.peer_index < 0:
            raise DeviceRestError("peer_index negative")

@dataclass(frozen=True)
class RadioStateFields26:
    mode: str
    slot_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.slot_index, bool) or not isinstance(self.slot_index, int) or self.slot_index < 0:
            raise DeviceRestError("slot_index negative")

@dataclass(frozen=True)
class AudioStateFields25:
    mode: str
    capture_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.capture_index, bool) or not isinstance(self.capture_index, int) or self.capture_index < 0:
            raise DeviceRestError("capture_index negative")

@dataclass(frozen=True)
class GnssStateFields26:
    mode: str
    measurement_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.measurement_index, bool) or not isinstance(self.measurement_index, int) or self.measurement_index < 0:
            raise DeviceRestError("measurement_index negative")

@dataclass(frozen=True)
class FingerprintStateFields24:
    mode: str
    operation_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.operation_index, bool) or not isinstance(self.operation_index, int) or self.operation_index < 0:
            raise DeviceRestError("operation_index negative")

@dataclass(frozen=True)
class WifiStateFields27:
    mode: str
    result_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.result_index, bool) or not isinstance(self.result_index, int) or self.result_index < 0:
            raise DeviceRestError("result_index negative")

@dataclass(frozen=True)
class RadioStateFields27:
    mode: str
    bearer_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.bearer_index, bool) or not isinstance(self.bearer_index, int) or self.bearer_index < 0:
            raise DeviceRestError("bearer_index negative")

@dataclass(frozen=True)
class AudioStateFields26:
    mode: str
    queue_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.queue_index, bool) or not isinstance(self.queue_index, int) or self.queue_index < 0:
            raise DeviceRestError("queue_index negative")

@dataclass(frozen=True)
class GnssStateFields27:
    mode: str
    clock_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.clock_index, bool) or not isinstance(self.clock_index, int) or self.clock_index < 0:
            raise DeviceRestError("clock_index negative")

@dataclass(frozen=True)
class FingerprintStateFields25:
    mode: str
    challenge_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.challenge_index, bool) or not isinstance(self.challenge_index, int) or self.challenge_index < 0:
            raise DeviceRestError("challenge_index negative")

@dataclass(frozen=True)
class WifiStateFields28:
    mode: str
    frequency_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.frequency_index, bool) or not isinstance(self.frequency_index, int) or self.frequency_index < 0:
            raise DeviceRestError("frequency_index negative")

@dataclass(frozen=True)
class RadioStateFields28:
    mode: str
    carrier_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.carrier_index, bool) or not isinstance(self.carrier_index, int) or self.carrier_index < 0:
            raise DeviceRestError("carrier_index negative")

@dataclass(frozen=True)
class AudioStateFields27:
    mode: str
    format_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.format_index, bool) or not isinstance(self.format_index, int) or self.format_index < 0:
            raise DeviceRestError("format_index negative")

@dataclass(frozen=True)
class GnssStateFields28:
    mode: str
    correction_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.correction_index, bool) or not isinstance(self.correction_index, int) or self.correction_index < 0:
            raise DeviceRestError("correction_index negative")

@dataclass(frozen=True)
class FingerprintStateFields26:
    mode: str
    auth_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.auth_index, bool) or not isinstance(self.auth_index, int) or self.auth_index < 0:
            raise DeviceRestError("auth_index negative")

@dataclass(frozen=True)
class WifiStateFields29:
    mode: str
    roam_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.roam_index, bool) or not isinstance(self.roam_index, int) or self.roam_index < 0:
            raise DeviceRestError("roam_index negative")

@dataclass(frozen=True)
class RadioStateFields29:
    mode: str
    paging_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.paging_index, bool) or not isinstance(self.paging_index, int) or self.paging_index < 0:
            raise DeviceRestError("paging_index negative")

@dataclass(frozen=True)
class AudioStateFields28:
    mode: str
    sink_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.sink_index, bool) or not isinstance(self.sink_index, int) or self.sink_index < 0:
            raise DeviceRestError("sink_index negative")

@dataclass(frozen=True)
class GnssStateFields29:
    mode: str
    ephemeris_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ephemeris_index, bool) or not isinstance(self.ephemeris_index, int) or self.ephemeris_index < 0:
            raise DeviceRestError("ephemeris_index negative")

@dataclass(frozen=True)
class FingerprintStateFields27:
    mode: str
    enroll_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.enroll_index, bool) or not isinstance(self.enroll_index, int) or self.enroll_index < 0:
            raise DeviceRestError("enroll_index negative")

@dataclass(frozen=True)
class WifiStateFields30:
    mode: str
    bss_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.bss_index, bool) or not isinstance(self.bss_index, int) or self.bss_index < 0:
            raise DeviceRestError("bss_index negative")

@dataclass(frozen=True)
class RadioStateFields30:
    mode: str
    plmn_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.plmn_index, bool) or not isinstance(self.plmn_index, int) or self.plmn_index < 0:
            raise DeviceRestError("plmn_index negative")

@dataclass(frozen=True)
class AudioStateFields29:
    mode: str
    source_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.source_index, bool) or not isinstance(self.source_index, int) or self.source_index < 0:
            raise DeviceRestError("source_index negative")

@dataclass(frozen=True)
class GnssStateFields30:
    mode: str
    almanac_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.almanac_index, bool) or not isinstance(self.almanac_index, int) or self.almanac_index < 0:
            raise DeviceRestError("almanac_index negative")

@dataclass(frozen=True)
class FingerprintStateFields28:
    mode: str
    verify_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.verify_index, bool) or not isinstance(self.verify_index, int) or self.verify_index < 0:
            raise DeviceRestError("verify_index negative")

@dataclass(frozen=True)
class WifiStateFields31:
    mode: str
    link_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.link_index, bool) or not isinstance(self.link_index, int) or self.link_index < 0:
            raise DeviceRestError("link_index negative")

@dataclass(frozen=True)
class RadioStateFields31:
    mode: str
    neighbor_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.neighbor_index, bool) or not isinstance(self.neighbor_index, int) or self.neighbor_index < 0:
            raise DeviceRestError("neighbor_index negative")

@dataclass(frozen=True)
class AudioStateFields30:
    mode: str
    voice_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.voice_index, bool) or not isinstance(self.voice_index, int) or self.voice_index < 0:
            raise DeviceRestError("voice_index negative")

@dataclass(frozen=True)
class GnssStateFields31:
    mode: str
    orbit_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.orbit_index, bool) or not isinstance(self.orbit_index, int) or self.orbit_index < 0:
            raise DeviceRestError("orbit_index negative")

@dataclass(frozen=True)
class FingerprintStateFields29:
    mode: str
    pattern_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.pattern_index, bool) or not isinstance(self.pattern_index, int) or self.pattern_index < 0:
            raise DeviceRestError("pattern_index negative")

@dataclass(frozen=True)
class WifiStateFields32:
    mode: str
    tx_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.tx_index, bool) or not isinstance(self.tx_index, int) or self.tx_index < 0:
            raise DeviceRestError("tx_index negative")

@dataclass(frozen=True)
class RadioStateFields32:
    mode: str
    handover_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.handover_index, bool) or not isinstance(self.handover_index, int) or self.handover_index < 0:
            raise DeviceRestError("handover_index negative")

@dataclass(frozen=True)
class AudioStateFields31:
    mode: str
    sample_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.sample_index, bool) or not isinstance(self.sample_index, int) or self.sample_index < 0:
            raise DeviceRestError("sample_index negative")

@dataclass(frozen=True)
class GnssStateFields32:
    mode: str
    navigation_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.navigation_index, bool) or not isinstance(self.navigation_index, int) or self.navigation_index < 0:
            raise DeviceRestError("navigation_index negative")

@dataclass(frozen=True)
class FingerprintStateFields30:
    mode: str
    prompt_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.prompt_index, bool) or not isinstance(self.prompt_index, int) or self.prompt_index < 0:
            raise DeviceRestError("prompt_index negative")

@dataclass(frozen=True)
class WifiStateFields33:
    mode: str
    association_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.association_index, bool) or not isinstance(self.association_index, int) or self.association_index < 0:
            raise DeviceRestError("association_index negative")

@dataclass(frozen=True)
class RadioStateFields33:
    mode: str
    emergency_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.emergency_index, bool) or not isinstance(self.emergency_index, int) or self.emergency_index < 0:
            raise DeviceRestError("emergency_index negative")

@dataclass(frozen=True)
class AudioStateFields32:
    mode: str
    playback_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.playback_index, bool) or not isinstance(self.playback_index, int) or self.playback_index < 0:
            raise DeviceRestError("playback_index negative")

@dataclass(frozen=True)
class GnssStateFields33:
    mode: str
    doppler_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.doppler_index, bool) or not isinstance(self.doppler_index, int) or self.doppler_index < 0:
            raise DeviceRestError("doppler_index negative")

@dataclass(frozen=True)
class FingerprintStateFields31:
    mode: str
    biometric_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.biometric_index, bool) or not isinstance(self.biometric_index, int) or self.biometric_index < 0:
            raise DeviceRestError("biometric_index negative")

@dataclass(frozen=True)
class WifiStateFields34:
    mode: str
    authentication_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.authentication_index, bool) or not isinstance(self.authentication_index, int) or self.authentication_index < 0:
            raise DeviceRestError("authentication_index negative")

@dataclass(frozen=True)
class RadioStateFields34:
    mode: str
    registration_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.registration_index, bool) or not isinstance(self.registration_index, int) or self.registration_index < 0:
            raise DeviceRestError("registration_index negative")

@dataclass(frozen=True)
class AudioStateFields33:
    mode: str
    recording_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.recording_index, bool) or not isinstance(self.recording_index, int) or self.recording_index < 0:
            raise DeviceRestError("recording_index negative")

@dataclass(frozen=True)
class GnssStateFields34:
    mode: str
    position_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.position_index, bool) or not isinstance(self.position_index, int) or self.position_index < 0:
            raise DeviceRestError("position_index negative")

@dataclass(frozen=True)
class FingerprintStateFields32:
    mode: str
    liveness_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.liveness_index, bool) or not isinstance(self.liveness_index, int) or self.liveness_index < 0:
            raise DeviceRestError("liveness_index negative")

@dataclass(frozen=True)
class WifiStateFields35:
    mode: str
    scan_result_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.scan_result_index, bool) or not isinstance(self.scan_result_index, int) or self.scan_result_index < 0:
            raise DeviceRestError("scan_result_index negative")

@dataclass(frozen=True)
class RadioStateFields35:
    mode: str
    roaming_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.roaming_index, bool) or not isinstance(self.roaming_index, int) or self.roaming_index < 0:
            raise DeviceRestError("roaming_index negative")

@dataclass(frozen=True)
class AudioStateFields34:
    mode: str
    mixer_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.mixer_index, bool) or not isinstance(self.mixer_index, int) or self.mixer_index < 0:
            raise DeviceRestError("mixer_index negative")

@dataclass(frozen=True)
class GnssStateFields35:
    mode: str
    antenna_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.antenna_index, bool) or not isinstance(self.antenna_index, int) or self.antenna_index < 0:
            raise DeviceRestError("antenna_index negative")

@dataclass(frozen=True)
class FingerprintStateFields33:
    mode: str
    presence_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.presence_index, bool) or not isinstance(self.presence_index, int) or self.presence_index < 0:
            raise DeviceRestError("presence_index negative")

@dataclass(frozen=True)
class WifiStateFields36:
    mode: str
    channel_width_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.channel_width_index, bool) or not isinstance(self.channel_width_index, int) or self.channel_width_index < 0:
            raise DeviceRestError("channel_width_index negative")

@dataclass(frozen=True)
class RadioStateFields36:
    mode: str
    quality_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.quality_index, bool) or not isinstance(self.quality_index, int) or self.quality_index < 0:
            raise DeviceRestError("quality_index negative")

@dataclass(frozen=True)
class AudioStateFields35:
    mode: str
    gain_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.gain_index, bool) or not isinstance(self.gain_index, int) or self.gain_index < 0:
            raise DeviceRestError("gain_index negative")

@dataclass(frozen=True)
class GnssStateFields36:
    mode: str
    elevation_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.elevation_index, bool) or not isinstance(self.elevation_index, int) or self.elevation_index < 0:
            raise DeviceRestError("elevation_index negative")

@dataclass(frozen=True)
class FingerprintStateFields34:
    mode: str
    spoof_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.spoof_index, bool) or not isinstance(self.spoof_index, int) or self.spoof_index < 0:
            raise DeviceRestError("spoof_index negative")

@dataclass(frozen=True)
class WifiStateFields37:
    mode: str
    mimo_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.mimo_index, bool) or not isinstance(self.mimo_index, int) or self.mimo_index < 0:
            raise DeviceRestError("mimo_index negative")

@dataclass(frozen=True)
class RadioStateFields37:
    mode: str
    bandwidth_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.bandwidth_index, bool) or not isinstance(self.bandwidth_index, int) or self.bandwidth_index < 0:
            raise DeviceRestError("bandwidth_index negative")

@dataclass(frozen=True)
class AudioStateFields36:
    mode: str
    eq_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.eq_index, bool) or not isinstance(self.eq_index, int) or self.eq_index < 0:
            raise DeviceRestError("eq_index negative")

@dataclass(frozen=True)
class GnssStateFields37:
    mode: str
    azimuth_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.azimuth_index, bool) or not isinstance(self.azimuth_index, int) or self.azimuth_index < 0:
            raise DeviceRestError("azimuth_index negative")

@dataclass(frozen=True)
class FingerprintStateFields35:
    mode: str
    frame_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.frame_index, bool) or not isinstance(self.frame_index, int) or self.frame_index < 0:
            raise DeviceRestError("frame_index negative")

@dataclass(frozen=True)
class WifiStateFields38:
    mode: str
    beacon_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.beacon_index, bool) or not isinstance(self.beacon_index, int) or self.beacon_index < 0:
            raise DeviceRestError("beacon_index negative")

@dataclass(frozen=True)
class RadioStateFields38:
    mode: str
    tower_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.tower_index, bool) or not isinstance(self.tower_index, int) or self.tower_index < 0:
            raise DeviceRestError("tower_index negative")

@dataclass(frozen=True)
class AudioStateFields37:
    mode: str
    tone_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.tone_index, bool) or not isinstance(self.tone_index, int) or self.tone_index < 0:
            raise DeviceRestError("tone_index negative")

@dataclass(frozen=True)
class GnssStateFields38:
    mode: str
    satellite_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.satellite_index, bool) or not isinstance(self.satellite_index, int) or self.satellite_index < 0:
            raise DeviceRestError("satellite_index negative")

@dataclass(frozen=True)
class FingerprintStateFields36:
    mode: str
    image_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.image_index, bool) or not isinstance(self.image_index, int) or self.image_index < 0:
            raise DeviceRestError("image_index negative")

@dataclass(frozen=True)
class WifiStateFields39:
    mode: str
    beam_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.beam_index, bool) or not isinstance(self.beam_index, int) or self.beam_index < 0:
            raise DeviceRestError("beam_index negative")

@dataclass(frozen=True)
class RadioStateFields39:
    mode: str
    uplink_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.uplink_index, bool) or not isinstance(self.uplink_index, int) or self.uplink_index < 0:
            raise DeviceRestError("uplink_index negative")

@dataclass(frozen=True)
class AudioStateFields38:
    mode: str
    pitch_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.pitch_index, bool) or not isinstance(self.pitch_index, int) or self.pitch_index < 0:
            raise DeviceRestError("pitch_index negative")

@dataclass(frozen=True)
class GnssStateFields39:
    mode: str
    track_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.track_index, bool) or not isinstance(self.track_index, int) or self.track_index < 0:
            raise DeviceRestError("track_index negative")

@dataclass(frozen=True)
class FingerprintStateFields37:
    mode: str
    ridge_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.ridge_index, bool) or not isinstance(self.ridge_index, int) or self.ridge_index < 0:
            raise DeviceRestError("ridge_index negative")

@dataclass(frozen=True)
class WifiStateFields40:
    mode: str
    ssid_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.ssid_index, bool) or not isinstance(self.ssid_index, int) or self.ssid_index < 0:
            raise DeviceRestError("ssid_index negative")

@dataclass(frozen=True)
class RadioStateFields40:
    mode: str
    downlink_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.downlink_index, bool) or not isinstance(self.downlink_index, int) or self.downlink_index < 0:
            raise DeviceRestError("downlink_index negative")

@dataclass(frozen=True)
class AudioStateFields39:
    mode: str
    tempo_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.tempo_index, bool) or not isinstance(self.tempo_index, int) or self.tempo_index < 0:
            raise DeviceRestError("tempo_index negative")

@dataclass(frozen=True)
class GnssStateFields40:
    mode: str
    epoch_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.epoch_index, bool) or not isinstance(self.epoch_index, int) or self.epoch_index < 0:
            raise DeviceRestError("epoch_index negative")

@dataclass(frozen=True)
class FingerprintStateFields38:
    mode: str
    minutia_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.minutia_index, bool) or not isinstance(self.minutia_index, int) or self.minutia_index < 0:
            raise DeviceRestError("minutia_index negative")

@dataclass(frozen=True)
class WifiStateFields41:
    mode: str
    bssid_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.bssid_index, bool) or not isinstance(self.bssid_index, int) or self.bssid_index < 0:
            raise DeviceRestError("bssid_index negative")

@dataclass(frozen=True)
class RadioStateFields41:
    mode: str
    sector_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.sector_index, bool) or not isinstance(self.sector_index, int) or self.sector_index < 0:
            raise DeviceRestError("sector_index negative")

@dataclass(frozen=True)
class AudioStateFields40:
    mode: str
    volume_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.volume_index, bool) or not isinstance(self.volume_index, int) or self.volume_index < 0:
            raise DeviceRestError("volume_index negative")

@dataclass(frozen=True)
class GnssStateFields41:
    mode: str
    velocity_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.velocity_index, bool) or not isinstance(self.velocity_index, int) or self.velocity_index < 0:
            raise DeviceRestError("velocity_index negative")

@dataclass(frozen=True)
class FingerprintStateFields39:
    mode: str
    core_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.core_index, bool) or not isinstance(self.core_index, int) or self.core_index < 0:
            raise DeviceRestError("core_index negative")

@dataclass(frozen=True)
class WifiStateFields42:
    mode: str
    tx_power_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.tx_power_index, bool) or not isinstance(self.tx_power_index, int) or self.tx_power_index < 0:
            raise DeviceRestError("tx_power_index negative")

@dataclass(frozen=True)
class RadioStateFields42:
    mode: str
    band_channel_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.band_channel_index, bool) or not isinstance(self.band_channel_index, int) or self.band_channel_index < 0:
            raise DeviceRestError("band_channel_index negative")

@dataclass(frozen=True)
class AudioStateFields41:
    mode: str
    balance_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.balance_index, bool) or not isinstance(self.balance_index, int) or self.balance_index < 0:
            raise DeviceRestError("balance_index negative")

@dataclass(frozen=True)
class GnssStateFields42:
    mode: str
    fix_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.fix_index, bool) or not isinstance(self.fix_index, int) or self.fix_index < 0:
            raise DeviceRestError("fix_index negative")

@dataclass(frozen=True)
class FingerprintStateFields40:
    mode: str
    match_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.match_index, bool) or not isinstance(self.match_index, int) or self.match_index < 0:
            raise DeviceRestError("match_index negative")

@dataclass(frozen=True)
class WifiStateFields43:
    mode: str
    roam_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.roam_threshold_index, bool) or not isinstance(self.roam_threshold_index, int) or self.roam_threshold_index < 0:
            raise DeviceRestError("roam_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields43:
    mode: str
    handover_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.handover_threshold_index, bool) or not isinstance(self.handover_threshold_index, int) or self.handover_threshold_index < 0:
            raise DeviceRestError("handover_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields42:
    mode: str
    fade_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.fade_index, bool) or not isinstance(self.fade_index, int) or self.fade_index < 0:
            raise DeviceRestError("fade_index negative")

@dataclass(frozen=True)
class GnssStateFields43:
    mode: str
    correction_age_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.correction_age_index, bool) or not isinstance(self.correction_age_index, int) or self.correction_age_index < 0:
            raise DeviceRestError("correction_age_index negative")

@dataclass(frozen=True)
class FingerprintStateFields41:
    mode: str
    quality_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.quality_threshold_index, bool) or not isinstance(self.quality_threshold_index, int) or self.quality_threshold_index < 0:
            raise DeviceRestError("quality_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields44:
    mode: str
    scan_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.scan_threshold_index, bool) or not isinstance(self.scan_threshold_index, int) or self.scan_threshold_index < 0:
            raise DeviceRestError("scan_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields44:
    mode: str
    signal_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.signal_threshold_index, bool) or not isinstance(self.signal_threshold_index, int) or self.signal_threshold_index < 0:
            raise DeviceRestError("signal_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields43:
    mode: str
    latency_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.latency_threshold_index, bool) or not isinstance(self.latency_threshold_index, int) or self.latency_threshold_index < 0:
            raise DeviceRestError("latency_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields44:
    mode: str
    fix_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.fix_threshold_index, bool) or not isinstance(self.fix_threshold_index, int) or self.fix_threshold_index < 0:
            raise DeviceRestError("fix_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields42:
    mode: str
    match_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.match_threshold_index, bool) or not isinstance(self.match_threshold_index, int) or self.match_threshold_index < 0:
            raise DeviceRestError("match_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields45:
    mode: str
    link_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.link_threshold_index, bool) or not isinstance(self.link_threshold_index, int) or self.link_threshold_index < 0:
            raise DeviceRestError("link_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields45:
    mode: str
    paging_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.paging_threshold_index, bool) or not isinstance(self.paging_threshold_index, int) or self.paging_threshold_index < 0:
            raise DeviceRestError("paging_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields44:
    mode: str
    gain_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.gain_threshold_index, bool) or not isinstance(self.gain_threshold_index, int) or self.gain_threshold_index < 0:
            raise DeviceRestError("gain_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields45:
    mode: str
    velocity_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.velocity_threshold_index, bool) or not isinstance(self.velocity_threshold_index, int) or self.velocity_threshold_index < 0:
            raise DeviceRestError("velocity_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields43:
    mode: str
    spoof_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.spoof_threshold_index, bool) or not isinstance(self.spoof_threshold_index, int) or self.spoof_threshold_index < 0:
            raise DeviceRestError("spoof_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields46:
    mode: str
    mimo_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.mimo_threshold_index, bool) or not isinstance(self.mimo_threshold_index, int) or self.mimo_threshold_index < 0:
            raise DeviceRestError("mimo_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields46:
    mode: str
    bandwidth_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.bandwidth_threshold_index, bool) or not isinstance(self.bandwidth_threshold_index, int) or self.bandwidth_threshold_index < 0:
            raise DeviceRestError("bandwidth_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields45:
    mode: str
    eq_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.eq_threshold_index, bool) or not isinstance(self.eq_threshold_index, int) or self.eq_threshold_index < 0:
            raise DeviceRestError("eq_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields46:
    mode: str
    azimuth_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.azimuth_threshold_index, bool) or not isinstance(self.azimuth_threshold_index, int) or self.azimuth_threshold_index < 0:
            raise DeviceRestError("azimuth_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields44:
    mode: str
    image_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.image_threshold_index, bool) or not isinstance(self.image_threshold_index, int) or self.image_threshold_index < 0:
            raise DeviceRestError("image_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields47:
    mode: str
    beam_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.beam_threshold_index, bool) or not isinstance(self.beam_threshold_index, int) or self.beam_threshold_index < 0:
            raise DeviceRestError("beam_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields47:
    mode: str
    uplink_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.uplink_threshold_index, bool) or not isinstance(self.uplink_threshold_index, int) or self.uplink_threshold_index < 0:
            raise DeviceRestError("uplink_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields46:
    mode: str
    tone_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.tone_threshold_index, bool) or not isinstance(self.tone_threshold_index, int) or self.tone_threshold_index < 0:
            raise DeviceRestError("tone_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields47:
    mode: str
    satellite_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.satellite_threshold_index, bool) or not isinstance(self.satellite_threshold_index, int) or self.satellite_threshold_index < 0:
            raise DeviceRestError("satellite_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields45:
    mode: str
    frame_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.frame_threshold_index, bool) or not isinstance(self.frame_threshold_index, int) or self.frame_threshold_index < 0:
            raise DeviceRestError("frame_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields48:
    mode: str
    beacon_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.beacon_threshold_index, bool) or not isinstance(self.beacon_threshold_index, int) or self.beacon_threshold_index < 0:
            raise DeviceRestError("beacon_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields48:
    mode: str
    tower_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.tower_threshold_index, bool) or not isinstance(self.tower_threshold_index, int) or self.tower_threshold_index < 0:
            raise DeviceRestError("tower_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields47:
    mode: str
    pitch_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.pitch_threshold_index, bool) or not isinstance(self.pitch_threshold_index, int) or self.pitch_threshold_index < 0:
            raise DeviceRestError("pitch_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields48:
    mode: str
    track_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.track_threshold_index, bool) or not isinstance(self.track_threshold_index, int) or self.track_threshold_index < 0:
            raise DeviceRestError("track_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields46:
    mode: str
    ridge_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.ridge_threshold_index, bool) or not isinstance(self.ridge_threshold_index, int) or self.ridge_threshold_index < 0:
            raise DeviceRestError("ridge_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields49:
    mode: str
    ssid_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.ssid_threshold_index, bool) or not isinstance(self.ssid_threshold_index, int) or self.ssid_threshold_index < 0:
            raise DeviceRestError("ssid_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields49:
    mode: str
    downlink_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.downlink_threshold_index, bool) or not isinstance(self.downlink_threshold_index, int) or self.downlink_threshold_index < 0:
            raise DeviceRestError("downlink_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields48:
    mode: str
    tempo_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.tempo_threshold_index, bool) or not isinstance(self.tempo_threshold_index, int) or self.tempo_threshold_index < 0:
            raise DeviceRestError("tempo_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields49:
    mode: str
    epoch_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.epoch_threshold_index, bool) or not isinstance(self.epoch_threshold_index, int) or self.epoch_threshold_index < 0:
            raise DeviceRestError("epoch_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields47:
    mode: str
    minutia_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.minutia_threshold_index, bool) or not isinstance(self.minutia_threshold_index, int) or self.minutia_threshold_index < 0:
            raise DeviceRestError("minutia_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields50:
    mode: str
    bssid_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.bssid_threshold_index, bool) or not isinstance(self.bssid_threshold_index, int) or self.bssid_threshold_index < 0:
            raise DeviceRestError("bssid_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields50:
    mode: str
    sector_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.sector_threshold_index, bool) or not isinstance(self.sector_threshold_index, int) or self.sector_threshold_index < 0:
            raise DeviceRestError("sector_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields49:
    mode: str
    volume_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.volume_threshold_index, bool) or not isinstance(self.volume_threshold_index, int) or self.volume_threshold_index < 0:
            raise DeviceRestError("volume_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields50:
    mode: str
    correction_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.correction_threshold_index, bool) or not isinstance(self.correction_threshold_index, int) or self.correction_threshold_index < 0:
            raise DeviceRestError("correction_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields48:
    mode: str
    core_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.core_threshold_index, bool) or not isinstance(self.core_threshold_index, int) or self.core_threshold_index < 0:
            raise DeviceRestError("core_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields51:
    mode: str
    tx_power_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.tx_power_threshold_index, bool) or not isinstance(self.tx_power_threshold_index, int) or self.tx_power_threshold_index < 0:
            raise DeviceRestError("tx_power_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields51:
    mode: str
    band_channel_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.band_channel_threshold_index, bool) or not isinstance(self.band_channel_threshold_index, int) or self.band_channel_threshold_index < 0:
            raise DeviceRestError("band_channel_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields50:
    mode: str
    balance_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.balance_threshold_index, bool) or not isinstance(self.balance_threshold_index, int) or self.balance_threshold_index < 0:
            raise DeviceRestError("balance_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields51:
    mode: str
    doppler_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.doppler_threshold_index, bool) or not isinstance(self.doppler_threshold_index, int) or self.doppler_threshold_index < 0:
            raise DeviceRestError("doppler_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields49:
    mode: str
    pattern_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.pattern_threshold_index, bool) or not isinstance(self.pattern_threshold_index, int) or self.pattern_threshold_index < 0:
            raise DeviceRestError("pattern_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields52:
    mode: str
    association_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.association_threshold_index, bool) or not isinstance(self.association_threshold_index, int) or self.association_threshold_index < 0:
            raise DeviceRestError("association_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields52:
    mode: str
    emergency_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.emergency_threshold_index, bool) or not isinstance(self.emergency_threshold_index, int) or self.emergency_threshold_index < 0:
            raise DeviceRestError("emergency_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields51:
    mode: str
    playback_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.playback_threshold_index, bool) or not isinstance(self.playback_threshold_index, int) or self.playback_threshold_index < 0:
            raise DeviceRestError("playback_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields52:
    mode: str
    navigation_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.navigation_threshold_index, bool) or not isinstance(self.navigation_threshold_index, int) or self.navigation_threshold_index < 0:
            raise DeviceRestError("navigation_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields50:
    mode: str
    prompt_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.prompt_threshold_index, bool) or not isinstance(self.prompt_threshold_index, int) or self.prompt_threshold_index < 0:
            raise DeviceRestError("prompt_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields53:
    mode: str
    authentication_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.authentication_threshold_index, bool) or not isinstance(self.authentication_threshold_index, int) or self.authentication_threshold_index < 0:
            raise DeviceRestError("authentication_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields53:
    mode: str
    registration_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.registration_threshold_index, bool) or not isinstance(self.registration_threshold_index, int) or self.registration_threshold_index < 0:
            raise DeviceRestError("registration_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields52:
    mode: str
    recording_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.recording_threshold_index, bool) or not isinstance(self.recording_threshold_index, int) or self.recording_threshold_index < 0:
            raise DeviceRestError("recording_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields53:
    mode: str
    position_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.position_threshold_index, bool) or not isinstance(self.position_threshold_index, int) or self.position_threshold_index < 0:
            raise DeviceRestError("position_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields51:
    mode: str
    liveness_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.liveness_threshold_index, bool) or not isinstance(self.liveness_threshold_index, int) or self.liveness_threshold_index < 0:
            raise DeviceRestError("liveness_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields54:
    mode: str
    scan_result_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.scan_result_threshold_index, bool) or not isinstance(self.scan_result_threshold_index, int) or self.scan_result_threshold_index < 0:
            raise DeviceRestError("scan_result_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields54:
    mode: str
    roaming_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.roaming_threshold_index, bool) or not isinstance(self.roaming_threshold_index, int) or self.roaming_threshold_index < 0:
            raise DeviceRestError("roaming_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields53:
    mode: str
    mixer_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.mixer_threshold_index, bool) or not isinstance(self.mixer_threshold_index, int) or self.mixer_threshold_index < 0:
            raise DeviceRestError("mixer_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields54:
    mode: str
    altitude_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.altitude_threshold_index, bool) or not isinstance(self.altitude_threshold_index, int) or self.altitude_threshold_index < 0:
            raise DeviceRestError("altitude_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields52:
    mode: str
    template_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.template_threshold_index, bool) or not isinstance(self.template_threshold_index, int) or self.template_threshold_index < 0:
            raise DeviceRestError("template_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields55:
    mode: str
    link_quality_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.link_quality_threshold_index, bool) or not isinstance(self.link_quality_threshold_index, int) or self.link_quality_threshold_index < 0:
            raise DeviceRestError("link_quality_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields55:
    mode: str
    signal_strength_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.signal_strength_threshold_index, bool) or not isinstance(self.signal_strength_threshold_index, int) or self.signal_strength_threshold_index < 0:
            raise DeviceRestError("signal_strength_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields54:
    mode: str
    echo_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.echo_threshold_index, bool) or not isinstance(self.echo_threshold_index, int) or self.echo_threshold_index < 0:
            raise DeviceRestError("echo_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields55:
    mode: str
    constellation_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.constellation_threshold_index, bool) or not isinstance(self.constellation_threshold_index, int) or self.constellation_threshold_index < 0:
            raise DeviceRestError("constellation_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields53:
    mode: str
    enrollment_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.enrollment_threshold_index, bool) or not isinstance(self.enrollment_threshold_index, int) or self.enrollment_threshold_index < 0:
            raise DeviceRestError("enrollment_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields56:
    mode: str
    channel_width_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.channel_width_threshold_index, bool) or not isinstance(self.channel_width_threshold_index, int) or self.channel_width_threshold_index < 0:
            raise DeviceRestError("channel_width_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields56:
    mode: str
    cell_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.cell_threshold_index, bool) or not isinstance(self.cell_threshold_index, int) or self.cell_threshold_index < 0:
            raise DeviceRestError("cell_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields55:
    mode: str
    noise_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.noise_threshold_index, bool) or not isinstance(self.noise_threshold_index, int) or self.noise_threshold_index < 0:
            raise DeviceRestError("noise_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields56:
    mode: str
    ephemeris_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ephemeris_threshold_index, bool) or not isinstance(self.ephemeris_threshold_index, int) or self.ephemeris_threshold_index < 0:
            raise DeviceRestError("ephemeris_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields54:
    mode: str
    sensor_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.sensor_threshold_index, bool) or not isinstance(self.sensor_threshold_index, int) or self.sensor_threshold_index < 0:
            raise DeviceRestError("sensor_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields57:
    mode: str
    peer_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.peer_threshold_index, bool) or not isinstance(self.peer_threshold_index, int) or self.peer_threshold_index < 0:
            raise DeviceRestError("peer_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields57:
    mode: str
    bearer_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.bearer_threshold_index, bool) or not isinstance(self.bearer_threshold_index, int) or self.bearer_threshold_index < 0:
            raise DeviceRestError("bearer_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields56:
    mode: str
    underrun_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.underrun_threshold_index, bool) or not isinstance(self.underrun_threshold_index, int) or self.underrun_threshold_index < 0:
            raise DeviceRestError("underrun_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields57:
    mode: str
    almanac_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.almanac_threshold_index, bool) or not isinstance(self.almanac_threshold_index, int) or self.almanac_threshold_index < 0:
            raise DeviceRestError("almanac_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields55:
    mode: str
    retry_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.retry_threshold_index, bool) or not isinstance(self.retry_threshold_index, int) or self.retry_threshold_index < 0:
            raise DeviceRestError("retry_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields58:
    mode: str
    retransmit_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.retransmit_threshold_index, bool) or not isinstance(self.retransmit_threshold_index, int) or self.retransmit_threshold_index < 0:
            raise DeviceRestError("retransmit_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields58:
    mode: str
    link_budget_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.link_budget_threshold_index, bool) or not isinstance(self.link_budget_threshold_index, int) or self.link_budget_threshold_index < 0:
            raise DeviceRestError("link_budget_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields57:
    mode: str
    jitter_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.jitter_threshold_index, bool) or not isinstance(self.jitter_threshold_index, int) or self.jitter_threshold_index < 0:
            raise DeviceRestError("jitter_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields58:
    mode: str
    multipath_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.multipath_threshold_index, bool) or not isinstance(self.multipath_threshold_index, int) or self.multipath_threshold_index < 0:
            raise DeviceRestError("multipath_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields56:
    mode: str
    illumination_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.illumination_threshold_index, bool) or not isinstance(self.illumination_threshold_index, int) or self.illumination_threshold_index < 0:
            raise DeviceRestError("illumination_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields59:
    mode: str
    queue_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.queue_threshold_index, bool) or not isinstance(self.queue_threshold_index, int) or self.queue_threshold_index < 0:
            raise DeviceRestError("queue_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields59:
    mode: str
    tac_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.tac_threshold_index, bool) or not isinstance(self.tac_threshold_index, int) or self.tac_threshold_index < 0:
            raise DeviceRestError("tac_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields58:
    mode: str
    buffer_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.buffer_threshold_index, bool) or not isinstance(self.buffer_threshold_index, int) or self.buffer_threshold_index < 0:
            raise DeviceRestError("buffer_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields59:
    mode: str
    carrier_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.carrier_threshold_index, bool) or not isinstance(self.carrier_threshold_index, int) or self.carrier_threshold_index < 0:
            raise DeviceRestError("carrier_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields57:
    mode: str
    valley_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.valley_threshold_index, bool) or not isinstance(self.valley_threshold_index, int) or self.valley_threshold_index < 0:
            raise DeviceRestError("valley_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields60:
    mode: str
    mesh_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.mesh_threshold_index, bool) or not isinstance(self.mesh_threshold_index, int) or self.mesh_threshold_index < 0:
            raise DeviceRestError("mesh_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields60:
    mode: str
    band_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.band_threshold_index, bool) or not isinstance(self.band_threshold_index, int) or self.band_threshold_index < 0:
            raise DeviceRestError("band_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields59:
    mode: str
    codec_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.codec_threshold_index, bool) or not isinstance(self.codec_threshold_index, int) or self.codec_threshold_index < 0:
            raise DeviceRestError("codec_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields60:
    mode: str
    orbit_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.orbit_threshold_index, bool) or not isinstance(self.orbit_threshold_index, int) or self.orbit_threshold_index < 0:
            raise DeviceRestError("orbit_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields58:
    mode: str
    contrast_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.contrast_threshold_index, bool) or not isinstance(self.contrast_threshold_index, int) or self.contrast_threshold_index < 0:
            raise DeviceRestError("contrast_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields61:
    mode: str
    spectrum_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.spectrum_threshold_index, bool) or not isinstance(self.spectrum_threshold_index, int) or self.spectrum_threshold_index < 0:
            raise DeviceRestError("spectrum_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields61:
    mode: str
    sidelink_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.sidelink_threshold_index, bool) or not isinstance(self.sidelink_threshold_index, int) or self.sidelink_threshold_index < 0:
            raise DeviceRestError("sidelink_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields60:
    mode: str
    sample_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.sample_threshold_index, bool) or not isinstance(self.sample_threshold_index, int) or self.sample_threshold_index < 0:
            raise DeviceRestError("sample_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields61:
    mode: str
    elevation_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.elevation_threshold_index, bool) or not isinstance(self.elevation_threshold_index, int) or self.elevation_threshold_index < 0:
            raise DeviceRestError("elevation_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields59:
    mode: str
    texture_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.texture_threshold_index, bool) or not isinstance(self.texture_threshold_index, int) or self.texture_threshold_index < 0:
            raise DeviceRestError("texture_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields62:
    mode: str
    roaming2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.roaming2_threshold_index, bool) or not isinstance(self.roaming2_threshold_index, int) or self.roaming2_threshold_index < 0:
            raise DeviceRestError("roaming2_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields62:
    mode: str
    backhaul_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.backhaul_threshold_index, bool) or not isinstance(self.backhaul_threshold_index, int) or self.backhaul_threshold_index < 0:
            raise DeviceRestError("backhaul_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields61:
    mode: str
    latency2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.latency2_threshold_index, bool) or not isinstance(self.latency2_threshold_index, int) or self.latency2_threshold_index < 0:
            raise DeviceRestError("latency2_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields62:
    mode: str
    ionosphere_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ionosphere_threshold_index, bool) or not isinstance(self.ionosphere_threshold_index, int) or self.ionosphere_threshold_index < 0:
            raise DeviceRestError("ionosphere_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields60:
    mode: str
    quality2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.quality2_threshold_index, bool) or not isinstance(self.quality2_threshold_index, int) or self.quality2_threshold_index < 0:
            raise DeviceRestError("quality2_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields63:
    mode: str
    fronthaul_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.fronthaul_threshold_index, bool) or not isinstance(self.fronthaul_threshold_index, int) or self.fronthaul_threshold_index < 0:
            raise DeviceRestError("fronthaul_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields63:
    mode: str
    mmwave_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.mmwave_threshold_index, bool) or not isinstance(self.mmwave_threshold_index, int) or self.mmwave_threshold_index < 0:
            raise DeviceRestError("mmwave_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields62:
    mode: str
    buffer2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.buffer2_threshold_index, bool) or not isinstance(self.buffer2_threshold_index, int) or self.buffer2_threshold_index < 0:
            raise DeviceRestError("buffer2_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields63:
    mode: str
    troposphere_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.troposphere_threshold_index, bool) or not isinstance(self.troposphere_threshold_index, int) or self.troposphere_threshold_index < 0:
            raise DeviceRestError("troposphere_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields61:
    mode: str
    ridge2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.ridge2_threshold_index, bool) or not isinstance(self.ridge2_threshold_index, int) or self.ridge2_threshold_index < 0:
            raise DeviceRestError("ridge2_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields64:
    mode: str
    beam2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.beam2_threshold_index, bool) or not isinstance(self.beam2_threshold_index, int) or self.beam2_threshold_index < 0:
            raise DeviceRestError("beam2_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields64:
    mode: str
    sub6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.sub6_threshold_index, bool) or not isinstance(self.sub6_threshold_index, int) or self.sub6_threshold_index < 0:
            raise DeviceRestError("sub6_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields63:
    mode: str
    echo2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.echo2_threshold_index, bool) or not isinstance(self.echo2_threshold_index, int) or self.echo2_threshold_index < 0:
            raise DeviceRestError("echo2_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields64:
    mode: str
    stratosphere_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.stratosphere_threshold_index, bool) or not isinstance(self.stratosphere_threshold_index, int) or self.stratosphere_threshold_index < 0:
            raise DeviceRestError("stratosphere_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields62:
    mode: str
    valley2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.valley2_threshold_index, bool) or not isinstance(self.valley2_threshold_index, int) or self.valley2_threshold_index < 0:
            raise DeviceRestError("valley2_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields65:
    mode: str
    sector2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.sector2_threshold_index, bool) or not isinstance(self.sector2_threshold_index, int) or self.sector2_threshold_index < 0:
            raise DeviceRestError("sector2_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields65:
    mode: str
    cell2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.cell2_threshold_index, bool) or not isinstance(self.cell2_threshold_index, int) or self.cell2_threshold_index < 0:
            raise DeviceRestError("cell2_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields64:
    mode: str
    port2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.port2_threshold_index, bool) or not isinstance(self.port2_threshold_index, int) or self.port2_threshold_index < 0:
            raise DeviceRestError("port2_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields65:
    mode: str
    constellation2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.constellation2_threshold_index, bool) or not isinstance(self.constellation2_threshold_index, int) or self.constellation2_threshold_index < 0:
            raise DeviceRestError("constellation2_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields63:
    mode: str
    minutia2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.minutia2_threshold_index, bool) or not isinstance(self.minutia2_threshold_index, int) or self.minutia2_threshold_index < 0:
            raise DeviceRestError("minutia2_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields66:
    mode: str
    roaming3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.roaming3_threshold_index, bool) or not isinstance(self.roaming3_threshold_index, int) or self.roaming3_threshold_index < 0:
            raise DeviceRestError("roaming3_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields66:
    mode: str
    handover2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.handover2_threshold_index, bool) or not isinstance(self.handover2_threshold_index, int) or self.handover2_threshold_index < 0:
            raise DeviceRestError("handover2_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields65:
    mode: str
    codec2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.codec2_threshold_index, bool) or not isinstance(self.codec2_threshold_index, int) or self.codec2_threshold_index < 0:
            raise DeviceRestError("codec2_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields66:
    mode: str
    ephemeris2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ephemeris2_threshold_index, bool) or not isinstance(self.ephemeris2_threshold_index, int) or self.ephemeris2_threshold_index < 0:
            raise DeviceRestError("ephemeris2_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields64:
    mode: str
    sensor2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.sensor2_threshold_index, bool) or not isinstance(self.sensor2_threshold_index, int) or self.sensor2_threshold_index < 0:
            raise DeviceRestError("sensor2_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields67:
    mode: str
    network2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.network2_threshold_index, bool) or not isinstance(self.network2_threshold_index, int) or self.network2_threshold_index < 0:
            raise DeviceRestError("network2_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields67:
    mode: str
    operator2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.operator2_threshold_index, bool) or not isinstance(self.operator2_threshold_index, int) or self.operator2_threshold_index < 0:
            raise DeviceRestError("operator2_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields66:
    mode: str
    amp2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.amp2_threshold_index, bool) or not isinstance(self.amp2_threshold_index, int) or self.amp2_threshold_index < 0:
            raise DeviceRestError("amp2_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields67:
    mode: str
    orbit2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.orbit2_threshold_index, bool) or not isinstance(self.orbit2_threshold_index, int) or self.orbit2_threshold_index < 0:
            raise DeviceRestError("orbit2_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields65:
    mode: str
    contrast2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.contrast2_threshold_index, bool) or not isinstance(self.contrast2_threshold_index, int) or self.contrast2_threshold_index < 0:
            raise DeviceRestError("contrast2_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields68:
    mode: str
    mesh2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.mesh2_threshold_index, bool) or not isinstance(self.mesh2_threshold_index, int) or self.mesh2_threshold_index < 0:
            raise DeviceRestError("mesh2_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields68:
    mode: str
    sidelink2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.sidelink2_threshold_index, bool) or not isinstance(self.sidelink2_threshold_index, int) or self.sidelink2_threshold_index < 0:
            raise DeviceRestError("sidelink2_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields67:
    mode: str
    dac2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.dac2_threshold_index, bool) or not isinstance(self.dac2_threshold_index, int) or self.dac2_threshold_index < 0:
            raise DeviceRestError("dac2_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields68:
    mode: str
    troposphere2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.troposphere2_threshold_index, bool) or not isinstance(self.troposphere2_threshold_index, int) or self.troposphere2_threshold_index < 0:
            raise DeviceRestError("troposphere2_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields66:
    mode: str
    ridge3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.ridge3_threshold_index, bool) or not isinstance(self.ridge3_threshold_index, int) or self.ridge3_threshold_index < 0:
            raise DeviceRestError("ridge3_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields69:
    mode: str
    beam3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.beam3_threshold_index, bool) or not isinstance(self.beam3_threshold_index, int) or self.beam3_threshold_index < 0:
            raise DeviceRestError("beam3_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields69:
    mode: str
    mmwave2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.mmwave2_threshold_index, bool) or not isinstance(self.mmwave2_threshold_index, int) or self.mmwave2_threshold_index < 0:
            raise DeviceRestError("mmwave2_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields68:
    mode: str
    buffer3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.buffer3_threshold_index, bool) or not isinstance(self.buffer3_threshold_index, int) or self.buffer3_threshold_index < 0:
            raise DeviceRestError("buffer3_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields69:
    mode: str
    ionosphere2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ionosphere2_threshold_index, bool) or not isinstance(self.ionosphere2_threshold_index, int) or self.ionosphere2_threshold_index < 0:
            raise DeviceRestError("ionosphere2_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields67:
    mode: str
    quality3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.quality3_threshold_index, bool) or not isinstance(self.quality3_threshold_index, int) or self.quality3_threshold_index < 0:
            raise DeviceRestError("quality3_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields70:
    mode: str
    roaming4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.roaming4_threshold_index, bool) or not isinstance(self.roaming4_threshold_index, int) or self.roaming4_threshold_index < 0:
            raise DeviceRestError("roaming4_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields70:
    mode: str
    backhaul2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.backhaul2_threshold_index, bool) or not isinstance(self.backhaul2_threshold_index, int) or self.backhaul2_threshold_index < 0:
            raise DeviceRestError("backhaul2_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields69:
    mode: str
    latency3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.latency3_threshold_index, bool) or not isinstance(self.latency3_threshold_index, int) or self.latency3_threshold_index < 0:
            raise DeviceRestError("latency3_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields70:
    mode: str
    stratosphere2_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.stratosphere2_threshold_index, bool) or not isinstance(self.stratosphere2_threshold_index, int) or self.stratosphere2_threshold_index < 0:
            raise DeviceRestError("stratosphere2_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields68:
    mode: str
    valley3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.valley3_threshold_index, bool) or not isinstance(self.valley3_threshold_index, int) or self.valley3_threshold_index < 0:
            raise DeviceRestError("valley3_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields71:
    mode: str
    sector3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.sector3_threshold_index, bool) or not isinstance(self.sector3_threshold_index, int) or self.sector3_threshold_index < 0:
            raise DeviceRestError("sector3_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields71:
    mode: str
    cell3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.cell3_threshold_index, bool) or not isinstance(self.cell3_threshold_index, int) or self.cell3_threshold_index < 0:
            raise DeviceRestError("cell3_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields70:
    mode: str
    echo3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.echo3_threshold_index, bool) or not isinstance(self.echo3_threshold_index, int) or self.echo3_threshold_index < 0:
            raise DeviceRestError("echo3_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields71:
    mode: str
    constellation3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.constellation3_threshold_index, bool) or not isinstance(self.constellation3_threshold_index, int) or self.constellation3_threshold_index < 0:
            raise DeviceRestError("constellation3_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields69:
    mode: str
    minutia3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.minutia3_threshold_index, bool) or not isinstance(self.minutia3_threshold_index, int) or self.minutia3_threshold_index < 0:
            raise DeviceRestError("minutia3_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields72:
    mode: str
    network3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.network3_threshold_index, bool) or not isinstance(self.network3_threshold_index, int) or self.network3_threshold_index < 0:
            raise DeviceRestError("network3_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields72:
    mode: str
    operator3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.operator3_threshold_index, bool) or not isinstance(self.operator3_threshold_index, int) or self.operator3_threshold_index < 0:
            raise DeviceRestError("operator3_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields71:
    mode: str
    codec3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.codec3_threshold_index, bool) or not isinstance(self.codec3_threshold_index, int) or self.codec3_threshold_index < 0:
            raise DeviceRestError("codec3_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields72:
    mode: str
    ephemeris3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ephemeris3_threshold_index, bool) or not isinstance(self.ephemeris3_threshold_index, int) or self.ephemeris3_threshold_index < 0:
            raise DeviceRestError("ephemeris3_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields70:
    mode: str
    sensor3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.sensor3_threshold_index, bool) or not isinstance(self.sensor3_threshold_index, int) or self.sensor3_threshold_index < 0:
            raise DeviceRestError("sensor3_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields73:
    mode: str
    mesh3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.mesh3_threshold_index, bool) or not isinstance(self.mesh3_threshold_index, int) or self.mesh3_threshold_index < 0:
            raise DeviceRestError("mesh3_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields73:
    mode: str
    sidelink3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.sidelink3_threshold_index, bool) or not isinstance(self.sidelink3_threshold_index, int) or self.sidelink3_threshold_index < 0:
            raise DeviceRestError("sidelink3_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields72:
    mode: str
    dac3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.dac3_threshold_index, bool) or not isinstance(self.dac3_threshold_index, int) or self.dac3_threshold_index < 0:
            raise DeviceRestError("dac3_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields73:
    mode: str
    troposphere3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.troposphere3_threshold_index, bool) or not isinstance(self.troposphere3_threshold_index, int) or self.troposphere3_threshold_index < 0:
            raise DeviceRestError("troposphere3_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields71:
    mode: str
    ridge4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.ridge4_threshold_index, bool) or not isinstance(self.ridge4_threshold_index, int) or self.ridge4_threshold_index < 0:
            raise DeviceRestError("ridge4_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields74:
    mode: str
    beam4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.beam4_threshold_index, bool) or not isinstance(self.beam4_threshold_index, int) or self.beam4_threshold_index < 0:
            raise DeviceRestError("beam4_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields74:
    mode: str
    mmwave3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.mmwave3_threshold_index, bool) or not isinstance(self.mmwave3_threshold_index, int) or self.mmwave3_threshold_index < 0:
            raise DeviceRestError("mmwave3_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields73:
    mode: str
    buffer4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.buffer4_threshold_index, bool) or not isinstance(self.buffer4_threshold_index, int) or self.buffer4_threshold_index < 0:
            raise DeviceRestError("buffer4_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields74:
    mode: str
    ionosphere3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ionosphere3_threshold_index, bool) or not isinstance(self.ionosphere3_threshold_index, int) or self.ionosphere3_threshold_index < 0:
            raise DeviceRestError("ionosphere3_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields72:
    mode: str
    quality4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.quality4_threshold_index, bool) or not isinstance(self.quality4_threshold_index, int) or self.quality4_threshold_index < 0:
            raise DeviceRestError("quality4_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields75:
    mode: str
    roaming5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.roaming5_threshold_index, bool) or not isinstance(self.roaming5_threshold_index, int) or self.roaming5_threshold_index < 0:
            raise DeviceRestError("roaming5_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields75:
    mode: str
    backhaul3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.backhaul3_threshold_index, bool) or not isinstance(self.backhaul3_threshold_index, int) or self.backhaul3_threshold_index < 0:
            raise DeviceRestError("backhaul3_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields74:
    mode: str
    latency4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.latency4_threshold_index, bool) or not isinstance(self.latency4_threshold_index, int) or self.latency4_threshold_index < 0:
            raise DeviceRestError("latency4_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields75:
    mode: str
    stratosphere3_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.stratosphere3_threshold_index, bool) or not isinstance(self.stratosphere3_threshold_index, int) or self.stratosphere3_threshold_index < 0:
            raise DeviceRestError("stratosphere3_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields73:
    mode: str
    valley4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.valley4_threshold_index, bool) or not isinstance(self.valley4_threshold_index, int) or self.valley4_threshold_index < 0:
            raise DeviceRestError("valley4_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields76:
    mode: str
    sector4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.sector4_threshold_index, bool) or not isinstance(self.sector4_threshold_index, int) or self.sector4_threshold_index < 0:
            raise DeviceRestError("sector4_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields76:
    mode: str
    cell4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.cell4_threshold_index, bool) or not isinstance(self.cell4_threshold_index, int) or self.cell4_threshold_index < 0:
            raise DeviceRestError("cell4_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields75:
    mode: str
    echo4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.echo4_threshold_index, bool) or not isinstance(self.echo4_threshold_index, int) or self.echo4_threshold_index < 0:
            raise DeviceRestError("echo4_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields76:
    mode: str
    constellation4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.constellation4_threshold_index, bool) or not isinstance(self.constellation4_threshold_index, int) or self.constellation4_threshold_index < 0:
            raise DeviceRestError("constellation4_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields74:
    mode: str
    minutia4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.minutia4_threshold_index, bool) or not isinstance(self.minutia4_threshold_index, int) or self.minutia4_threshold_index < 0:
            raise DeviceRestError("minutia4_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields77:
    mode: str
    network4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.network4_threshold_index, bool) or not isinstance(self.network4_threshold_index, int) or self.network4_threshold_index < 0:
            raise DeviceRestError("network4_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields77:
    mode: str
    operator4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.operator4_threshold_index, bool) or not isinstance(self.operator4_threshold_index, int) or self.operator4_threshold_index < 0:
            raise DeviceRestError("operator4_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields76:
    mode: str
    codec4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.codec4_threshold_index, bool) or not isinstance(self.codec4_threshold_index, int) or self.codec4_threshold_index < 0:
            raise DeviceRestError("codec4_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields77:
    mode: str
    ephemeris4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ephemeris4_threshold_index, bool) or not isinstance(self.ephemeris4_threshold_index, int) or self.ephemeris4_threshold_index < 0:
            raise DeviceRestError("ephemeris4_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields75:
    mode: str
    sensor4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.sensor4_threshold_index, bool) or not isinstance(self.sensor4_threshold_index, int) or self.sensor4_threshold_index < 0:
            raise DeviceRestError("sensor4_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields78:
    mode: str
    mesh4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.mesh4_threshold_index, bool) or not isinstance(self.mesh4_threshold_index, int) or self.mesh4_threshold_index < 0:
            raise DeviceRestError("mesh4_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields78:
    mode: str
    sidelink4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.sidelink4_threshold_index, bool) or not isinstance(self.sidelink4_threshold_index, int) or self.sidelink4_threshold_index < 0:
            raise DeviceRestError("sidelink4_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields77:
    mode: str
    dac4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.dac4_threshold_index, bool) or not isinstance(self.dac4_threshold_index, int) or self.dac4_threshold_index < 0:
            raise DeviceRestError("dac4_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields78:
    mode: str
    troposphere4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.troposphere4_threshold_index, bool) or not isinstance(self.troposphere4_threshold_index, int) or self.troposphere4_threshold_index < 0:
            raise DeviceRestError("troposphere4_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields76:
    mode: str
    ridge5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.ridge5_threshold_index, bool) or not isinstance(self.ridge5_threshold_index, int) or self.ridge5_threshold_index < 0:
            raise DeviceRestError("ridge5_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields79:
    mode: str
    beam5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.beam5_threshold_index, bool) or not isinstance(self.beam5_threshold_index, int) or self.beam5_threshold_index < 0:
            raise DeviceRestError("beam5_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields79:
    mode: str
    mmwave4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.mmwave4_threshold_index, bool) or not isinstance(self.mmwave4_threshold_index, int) or self.mmwave4_threshold_index < 0:
            raise DeviceRestError("mmwave4_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields78:
    mode: str
    buffer5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.buffer5_threshold_index, bool) or not isinstance(self.buffer5_threshold_index, int) or self.buffer5_threshold_index < 0:
            raise DeviceRestError("buffer5_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields79:
    mode: str
    ionosphere4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ionosphere4_threshold_index, bool) or not isinstance(self.ionosphere4_threshold_index, int) or self.ionosphere4_threshold_index < 0:
            raise DeviceRestError("ionosphere4_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields77:
    mode: str
    quality5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.quality5_threshold_index, bool) or not isinstance(self.quality5_threshold_index, int) or self.quality5_threshold_index < 0:
            raise DeviceRestError("quality5_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields80:
    mode: str
    roaming6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.roaming6_threshold_index, bool) or not isinstance(self.roaming6_threshold_index, int) or self.roaming6_threshold_index < 0:
            raise DeviceRestError("roaming6_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields80:
    mode: str
    backhaul4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.backhaul4_threshold_index, bool) or not isinstance(self.backhaul4_threshold_index, int) or self.backhaul4_threshold_index < 0:
            raise DeviceRestError("backhaul4_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields79:
    mode: str
    latency5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.latency5_threshold_index, bool) or not isinstance(self.latency5_threshold_index, int) or self.latency5_threshold_index < 0:
            raise DeviceRestError("latency5_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields80:
    mode: str
    stratosphere4_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.stratosphere4_threshold_index, bool) or not isinstance(self.stratosphere4_threshold_index, int) or self.stratosphere4_threshold_index < 0:
            raise DeviceRestError("stratosphere4_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields78:
    mode: str
    valley5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.valley5_threshold_index, bool) or not isinstance(self.valley5_threshold_index, int) or self.valley5_threshold_index < 0:
            raise DeviceRestError("valley5_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields81:
    mode: str
    sector5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.sector5_threshold_index, bool) or not isinstance(self.sector5_threshold_index, int) or self.sector5_threshold_index < 0:
            raise DeviceRestError("sector5_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields81:
    mode: str
    cell5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.cell5_threshold_index, bool) or not isinstance(self.cell5_threshold_index, int) or self.cell5_threshold_index < 0:
            raise DeviceRestError("cell5_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields80:
    mode: str
    echo5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.echo5_threshold_index, bool) or not isinstance(self.echo5_threshold_index, int) or self.echo5_threshold_index < 0:
            raise DeviceRestError("echo5_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields81:
    mode: str
    constellation5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.constellation5_threshold_index, bool) or not isinstance(self.constellation5_threshold_index, int) or self.constellation5_threshold_index < 0:
            raise DeviceRestError("constellation5_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields79:
    mode: str
    minutia5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.minutia5_threshold_index, bool) or not isinstance(self.minutia5_threshold_index, int) or self.minutia5_threshold_index < 0:
            raise DeviceRestError("minutia5_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields82:
    mode: str
    network5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.network5_threshold_index, bool) or not isinstance(self.network5_threshold_index, int) or self.network5_threshold_index < 0:
            raise DeviceRestError("network5_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields82:
    mode: str
    operator5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.operator5_threshold_index, bool) or not isinstance(self.operator5_threshold_index, int) or self.operator5_threshold_index < 0:
            raise DeviceRestError("operator5_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields81:
    mode: str
    codec5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.codec5_threshold_index, bool) or not isinstance(self.codec5_threshold_index, int) or self.codec5_threshold_index < 0:
            raise DeviceRestError("codec5_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields82:
    mode: str
    ephemeris5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ephemeris5_threshold_index, bool) or not isinstance(self.ephemeris5_threshold_index, int) or self.ephemeris5_threshold_index < 0:
            raise DeviceRestError("ephemeris5_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields80:
    mode: str
    sensor5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.sensor5_threshold_index, bool) or not isinstance(self.sensor5_threshold_index, int) or self.sensor5_threshold_index < 0:
            raise DeviceRestError("sensor5_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields83:
    mode: str
    mesh5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.mesh5_threshold_index, bool) or not isinstance(self.mesh5_threshold_index, int) or self.mesh5_threshold_index < 0:
            raise DeviceRestError("mesh5_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields83:
    mode: str
    sidelink5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.sidelink5_threshold_index, bool) or not isinstance(self.sidelink5_threshold_index, int) or self.sidelink5_threshold_index < 0:
            raise DeviceRestError("sidelink5_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields82:
    mode: str
    dac5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.dac5_threshold_index, bool) or not isinstance(self.dac5_threshold_index, int) or self.dac5_threshold_index < 0:
            raise DeviceRestError("dac5_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields83:
    mode: str
    troposphere5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.troposphere5_threshold_index, bool) or not isinstance(self.troposphere5_threshold_index, int) or self.troposphere5_threshold_index < 0:
            raise DeviceRestError("troposphere5_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields81:
    mode: str
    ridge6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.ridge6_threshold_index, bool) or not isinstance(self.ridge6_threshold_index, int) or self.ridge6_threshold_index < 0:
            raise DeviceRestError("ridge6_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields84:
    mode: str
    beam6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.beam6_threshold_index, bool) or not isinstance(self.beam6_threshold_index, int) or self.beam6_threshold_index < 0:
            raise DeviceRestError("beam6_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields84:
    mode: str
    mmwave5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.mmwave5_threshold_index, bool) or not isinstance(self.mmwave5_threshold_index, int) or self.mmwave5_threshold_index < 0:
            raise DeviceRestError("mmwave5_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields83:
    mode: str
    buffer6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.buffer6_threshold_index, bool) or not isinstance(self.buffer6_threshold_index, int) or self.buffer6_threshold_index < 0:
            raise DeviceRestError("buffer6_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields84:
    mode: str
    ionosphere5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if self.ionosphere5_threshold_index < 0:
            raise DeviceRestError("ionosphere5_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields82:
    mode: str
    quality6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if self.quality6_threshold_index < 0:
            raise DeviceRestError("quality6_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields85:
    mode: str
    roaming7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.roaming7_threshold_index, bool) or not isinstance(self.roaming7_threshold_index, int) or self.roaming7_threshold_index < 0:
            raise DeviceRestError("roaming7_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields85:
    mode: str
    backhaul5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.backhaul5_threshold_index, bool) or not isinstance(self.backhaul5_threshold_index, int) or self.backhaul5_threshold_index < 0:
            raise DeviceRestError("backhaul5_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields84:
    mode: str
    latency6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.latency6_threshold_index, bool) or not isinstance(self.latency6_threshold_index, int) or self.latency6_threshold_index < 0:
            raise DeviceRestError("latency6_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields85:
    mode: str
    stratosphere5_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.stratosphere5_threshold_index, bool) or not isinstance(self.stratosphere5_threshold_index, int) or self.stratosphere5_threshold_index < 0:
            raise DeviceRestError("stratosphere5_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields83:
    mode: str
    valley6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.valley6_threshold_index, bool) or not isinstance(self.valley6_threshold_index, int) or self.valley6_threshold_index < 0:
            raise DeviceRestError("valley6_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields86:
    mode: str
    sector6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.sector6_threshold_index, bool) or not isinstance(self.sector6_threshold_index, int) or self.sector6_threshold_index < 0:
            raise DeviceRestError("sector6_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields86:
    mode: str
    cell6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.cell6_threshold_index, bool) or not isinstance(self.cell6_threshold_index, int) or self.cell6_threshold_index < 0:
            raise DeviceRestError("cell6_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields85:
    mode: str
    echo6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.echo6_threshold_index, bool) or not isinstance(self.echo6_threshold_index, int) or self.echo6_threshold_index < 0:
            raise DeviceRestError("echo6_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields86:
    mode: str
    constellation6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.constellation6_threshold_index, bool) or not isinstance(self.constellation6_threshold_index, int) or self.constellation6_threshold_index < 0:
            raise DeviceRestError("constellation6_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields84:
    mode: str
    minutia6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.minutia6_threshold_index, bool) or not isinstance(self.minutia6_threshold_index, int) or self.minutia6_threshold_index < 0:
            raise DeviceRestError("minutia6_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields87:
    mode: str
    network6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.network6_threshold_index, bool) or not isinstance(self.network6_threshold_index, int) or self.network6_threshold_index < 0:
            raise DeviceRestError("network6_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields87:
    mode: str
    operator6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.operator6_threshold_index, bool) or not isinstance(self.operator6_threshold_index, int) or self.operator6_threshold_index < 0:
            raise DeviceRestError("operator6_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields86:
    mode: str
    codec6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.codec6_threshold_index, bool) or not isinstance(self.codec6_threshold_index, int) or self.codec6_threshold_index < 0:
            raise DeviceRestError("codec6_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields87:
    mode: str
    ephemeris6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ephemeris6_threshold_index, bool) or not isinstance(self.ephemeris6_threshold_index, int) or self.ephemeris6_threshold_index < 0:
            raise DeviceRestError("ephemeris6_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields85:
    mode: str
    sensor6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.sensor6_threshold_index, bool) or not isinstance(self.sensor6_threshold_index, int) or self.sensor6_threshold_index < 0:
            raise DeviceRestError("sensor6_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields88:
    mode: str
    mesh6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.mesh6_threshold_index, bool) or not isinstance(self.mesh6_threshold_index, int) or self.mesh6_threshold_index < 0:
            raise DeviceRestError("mesh6_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields88:
    mode: str
    sidelink6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.sidelink6_threshold_index, bool) or not isinstance(self.sidelink6_threshold_index, int) or self.sidelink6_threshold_index < 0:
            raise DeviceRestError("sidelink6_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields87:
    mode: str
    dac6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.dac6_threshold_index, bool) or not isinstance(self.dac6_threshold_index, int) or self.dac6_threshold_index < 0:
            raise DeviceRestError("dac6_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields88:
    mode: str
    troposphere6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.troposphere6_threshold_index, bool) or not isinstance(self.troposphere6_threshold_index, int) or self.troposphere6_threshold_index < 0:
            raise DeviceRestError("troposphere6_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields86:
    mode: str
    ridge7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.ridge7_threshold_index, bool) or not isinstance(self.ridge7_threshold_index, int) or self.ridge7_threshold_index < 0:
            raise DeviceRestError("ridge7_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields89:
    mode: str
    beam7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.beam7_threshold_index, bool) or not isinstance(self.beam7_threshold_index, int) or self.beam7_threshold_index < 0:
            raise DeviceRestError("beam7_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields89:
    mode: str
    mmwave6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.mmwave6_threshold_index, bool) or not isinstance(self.mmwave6_threshold_index, int) or self.mmwave6_threshold_index < 0:
            raise DeviceRestError("mmwave6_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields88:
    mode: str
    buffer7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.buffer7_threshold_index, bool) or not isinstance(self.buffer7_threshold_index, int) or self.buffer7_threshold_index < 0:
            raise DeviceRestError("buffer7_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields89:
    mode: str
    ionosphere6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ionosphere6_threshold_index, bool) or not isinstance(self.ionosphere6_threshold_index, int) or self.ionosphere6_threshold_index < 0:
            raise DeviceRestError("ionosphere6_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields87:
    mode: str
    quality7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.quality7_threshold_index, bool) or not isinstance(self.quality7_threshold_index, int) or self.quality7_threshold_index < 0:
            raise DeviceRestError("quality7_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields90:
    mode: str
    roaming8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.roaming8_threshold_index, bool) or not isinstance(self.roaming8_threshold_index, int) or self.roaming8_threshold_index < 0:
            raise DeviceRestError("roaming8_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields90:
    mode: str
    backhaul6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.backhaul6_threshold_index, bool) or not isinstance(self.backhaul6_threshold_index, int) or self.backhaul6_threshold_index < 0:
            raise DeviceRestError("backhaul6_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields89:
    mode: str
    latency7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.latency7_threshold_index, bool) or not isinstance(self.latency7_threshold_index, int) or self.latency7_threshold_index < 0:
            raise DeviceRestError("latency7_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields90:
    mode: str
    stratosphere6_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.stratosphere6_threshold_index, bool) or not isinstance(self.stratosphere6_threshold_index, int) or self.stratosphere6_threshold_index < 0:
            raise DeviceRestError("stratosphere6_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields88:
    mode: str
    valley7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.valley7_threshold_index, bool) or not isinstance(self.valley7_threshold_index, int) or self.valley7_threshold_index < 0:
            raise DeviceRestError("valley7_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields91:
    mode: str
    sector7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.sector7_threshold_index, bool) or not isinstance(self.sector7_threshold_index, int) or self.sector7_threshold_index < 0:
            raise DeviceRestError("sector7_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields91:
    mode: str
    cell7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.cell7_threshold_index, bool) or not isinstance(self.cell7_threshold_index, int) or self.cell7_threshold_index < 0:
            raise DeviceRestError("cell7_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields90:
    mode: str
    echo7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.echo7_threshold_index, bool) or not isinstance(self.echo7_threshold_index, int) or self.echo7_threshold_index < 0:
            raise DeviceRestError("echo7_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields91:
    mode: str
    constellation7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.constellation7_threshold_index, bool) or not isinstance(self.constellation7_threshold_index, int) or self.constellation7_threshold_index < 0:
            raise DeviceRestError("constellation7_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields89:
    mode: str
    minutia7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.minutia7_threshold_index, bool) or not isinstance(self.minutia7_threshold_index, int) or self.minutia7_threshold_index < 0:
            raise DeviceRestError("minutia7_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields92:
    mode: str
    network7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.network7_threshold_index, bool) or not isinstance(self.network7_threshold_index, int) or self.network7_threshold_index < 0:
            raise DeviceRestError("network7_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields92:
    mode: str
    operator7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.operator7_threshold_index, bool) or not isinstance(self.operator7_threshold_index, int) or self.operator7_threshold_index < 0:
            raise DeviceRestError("operator7_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields91:
    mode: str
    codec7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.codec7_threshold_index, bool) or not isinstance(self.codec7_threshold_index, int) or self.codec7_threshold_index < 0:
            raise DeviceRestError("codec7_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields92:
    mode: str
    ephemeris7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ephemeris7_threshold_index, bool) or not isinstance(self.ephemeris7_threshold_index, int) or self.ephemeris7_threshold_index < 0:
            raise DeviceRestError("ephemeris7_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields90:
    mode: str
    sensor7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.sensor7_threshold_index, bool) or not isinstance(self.sensor7_threshold_index, int) or self.sensor7_threshold_index < 0:
            raise DeviceRestError("sensor7_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields93:
    mode: str
    mesh7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.mesh7_threshold_index, bool) or not isinstance(self.mesh7_threshold_index, int) or self.mesh7_threshold_index < 0:
            raise DeviceRestError("mesh7_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields93:
    mode: str
    sidelink7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.sidelink7_threshold_index, bool) or not isinstance(self.sidelink7_threshold_index, int) or self.sidelink7_threshold_index < 0:
            raise DeviceRestError("sidelink7_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields92:
    mode: str
    dac7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.dac7_threshold_index, bool) or not isinstance(self.dac7_threshold_index, int) or self.dac7_threshold_index < 0:
            raise DeviceRestError("dac7_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields93:
    mode: str
    troposphere7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.troposphere7_threshold_index, bool) or not isinstance(self.troposphere7_threshold_index, int) or self.troposphere7_threshold_index < 0:
            raise DeviceRestError("troposphere7_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields91:
    mode: str
    ridge8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.ridge8_threshold_index, bool) or not isinstance(self.ridge8_threshold_index, int) or self.ridge8_threshold_index < 0:
            raise DeviceRestError("ridge8_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields94:
    mode: str
    beam8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.beam8_threshold_index, bool) or not isinstance(self.beam8_threshold_index, int) or self.beam8_threshold_index < 0:
            raise DeviceRestError("beam8_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields94:
    mode: str
    mmwave7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.mmwave7_threshold_index, bool) or not isinstance(self.mmwave7_threshold_index, int) or self.mmwave7_threshold_index < 0:
            raise DeviceRestError("mmwave7_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields93:
    mode: str
    buffer8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.buffer8_threshold_index, bool) or not isinstance(self.buffer8_threshold_index, int) or self.buffer8_threshold_index < 0:
            raise DeviceRestError("buffer8_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields94:
    mode: str
    ionosphere7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ionosphere7_threshold_index, bool) or not isinstance(self.ionosphere7_threshold_index, int) or self.ionosphere7_threshold_index < 0:
            raise DeviceRestError("ionosphere7_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields92:
    mode: str
    quality8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.quality8_threshold_index, bool) or not isinstance(self.quality8_threshold_index, int) or self.quality8_threshold_index < 0:
            raise DeviceRestError("quality8_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields95:
    mode: str
    roaming9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.roaming9_threshold_index, bool) or not isinstance(self.roaming9_threshold_index, int) or self.roaming9_threshold_index < 0:
            raise DeviceRestError("roaming9_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields95:
    mode: str
    backhaul7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.backhaul7_threshold_index, bool) or not isinstance(self.backhaul7_threshold_index, int) or self.backhaul7_threshold_index < 0:
            raise DeviceRestError("backhaul7_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields94:
    mode: str
    latency8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.latency8_threshold_index, bool) or not isinstance(self.latency8_threshold_index, int) or self.latency8_threshold_index < 0:
            raise DeviceRestError("latency8_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields95:
    mode: str
    stratosphere7_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.stratosphere7_threshold_index, bool) or not isinstance(self.stratosphere7_threshold_index, int) or self.stratosphere7_threshold_index < 0:
            raise DeviceRestError("stratosphere7_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields93:
    mode: str
    valley8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.valley8_threshold_index, bool) or not isinstance(self.valley8_threshold_index, int) or self.valley8_threshold_index < 0:
            raise DeviceRestError("valley8_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields96:
    mode: str
    sector8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.sector8_threshold_index, bool) or not isinstance(self.sector8_threshold_index, int) or self.sector8_threshold_index < 0:
            raise DeviceRestError("sector8_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields96:
    mode: str
    cell8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.cell8_threshold_index, bool) or not isinstance(self.cell8_threshold_index, int) or self.cell8_threshold_index < 0:
            raise DeviceRestError("cell8_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields95:
    mode: str
    echo8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.echo8_threshold_index, bool) or not isinstance(self.echo8_threshold_index, int) or self.echo8_threshold_index < 0:
            raise DeviceRestError("echo8_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields96:
    mode: str
    constellation8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.constellation8_threshold_index, bool) or not isinstance(self.constellation8_threshold_index, int) or self.constellation8_threshold_index < 0:
            raise DeviceRestError("constellation8_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields94:
    mode: str
    minutia8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.minutia8_threshold_index, bool) or not isinstance(self.minutia8_threshold_index, int) or self.minutia8_threshold_index < 0:
            raise DeviceRestError("minutia8_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields97:
    mode: str
    network8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.network8_threshold_index, bool) or not isinstance(self.network8_threshold_index, int) or self.network8_threshold_index < 0:
            raise DeviceRestError("network8_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields97:
    mode: str
    operator8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.operator8_threshold_index, bool) or not isinstance(self.operator8_threshold_index, int) or self.operator8_threshold_index < 0:
            raise DeviceRestError("operator8_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields96:
    mode: str
    codec8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.codec8_threshold_index, bool) or not isinstance(self.codec8_threshold_index, int) or self.codec8_threshold_index < 0:
            raise DeviceRestError("codec8_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields97:
    mode: str
    ephemeris8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ephemeris8_threshold_index, bool) or not isinstance(self.ephemeris8_threshold_index, int) or self.ephemeris8_threshold_index < 0:
            raise DeviceRestError("ephemeris8_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields95:
    mode: str
    sensor8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.sensor8_threshold_index, bool) or not isinstance(self.sensor8_threshold_index, int) or self.sensor8_threshold_index < 0:
            raise DeviceRestError("sensor8_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields98:
    mode: str
    mesh8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.mesh8_threshold_index, bool) or not isinstance(self.mesh8_threshold_index, int) or self.mesh8_threshold_index < 0:
            raise DeviceRestError("mesh8_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields98:
    mode: str
    sidelink8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.sidelink8_threshold_index, bool) or not isinstance(self.sidelink8_threshold_index, int) or self.sidelink8_threshold_index < 0:
            raise DeviceRestError("sidelink8_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields97:
    mode: str
    dac8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.dac8_threshold_index, bool) or not isinstance(self.dac8_threshold_index, int) or self.dac8_threshold_index < 0:
            raise DeviceRestError("dac8_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields98:
    mode: str
    troposphere8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.troposphere8_threshold_index, bool) or not isinstance(self.troposphere8_threshold_index, int) or self.troposphere8_threshold_index < 0:
            raise DeviceRestError("troposphere8_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields96:
    mode: str
    ridge9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.ridge9_threshold_index, bool) or not isinstance(self.ridge9_threshold_index, int) or self.ridge9_threshold_index < 0:
            raise DeviceRestError("ridge9_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields99:
    mode: str
    beam9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.beam9_threshold_index, bool) or not isinstance(self.beam9_threshold_index, int) or self.beam9_threshold_index < 0:
            raise DeviceRestError("beam9_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields99:
    mode: str
    mmwave8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.mmwave8_threshold_index, bool) or not isinstance(self.mmwave8_threshold_index, int) or self.mmwave8_threshold_index < 0:
            raise DeviceRestError("mmwave8_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields98:
    mode: str
    buffer9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.buffer9_threshold_index, bool) or not isinstance(self.buffer9_threshold_index, int) or self.buffer9_threshold_index < 0:
            raise DeviceRestError("buffer9_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields99:
    mode: str
    ionosphere8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ionosphere8_threshold_index, bool) or not isinstance(self.ionosphere8_threshold_index, int) or self.ionosphere8_threshold_index < 0:
            raise DeviceRestError("ionosphere8_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields97:
    mode: str
    quality9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.quality9_threshold_index, bool) or not isinstance(self.quality9_threshold_index, int) or self.quality9_threshold_index < 0:
            raise DeviceRestError("quality9_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields100:
    mode: str
    roaming10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.roaming10_threshold_index, bool) or not isinstance(self.roaming10_threshold_index, int) or self.roaming10_threshold_index < 0:
            raise DeviceRestError("roaming10_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields100:
    mode: str
    backhaul8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.backhaul8_threshold_index, bool) or not isinstance(self.backhaul8_threshold_index, int) or self.backhaul8_threshold_index < 0:
            raise DeviceRestError("backhaul8_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields99:
    mode: str
    latency9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.latency9_threshold_index, bool) or not isinstance(self.latency9_threshold_index, int) or self.latency9_threshold_index < 0:
            raise DeviceRestError("latency9_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields100:
    mode: str
    stratosphere8_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.stratosphere8_threshold_index, bool) or not isinstance(self.stratosphere8_threshold_index, int) or self.stratosphere8_threshold_index < 0:
            raise DeviceRestError("stratosphere8_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields98:
    mode: str
    valley9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.valley9_threshold_index, bool) or not isinstance(self.valley9_threshold_index, int) or self.valley9_threshold_index < 0:
            raise DeviceRestError("valley9_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields101:
    mode: str
    sector9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.sector9_threshold_index, bool) or not isinstance(self.sector9_threshold_index, int) or self.sector9_threshold_index < 0:
            raise DeviceRestError("sector9_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields101:
    mode: str
    cell9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.cell9_threshold_index, bool) or not isinstance(self.cell9_threshold_index, int) or self.cell9_threshold_index < 0:
            raise DeviceRestError("cell9_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields100:
    mode: str
    echo9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.echo9_threshold_index, bool) or not isinstance(self.echo9_threshold_index, int) or self.echo9_threshold_index < 0:
            raise DeviceRestError("echo9_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields101:
    mode: str
    constellation9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.constellation9_threshold_index, bool) or not isinstance(self.constellation9_threshold_index, int) or self.constellation9_threshold_index < 0:
            raise DeviceRestError("constellation9_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields99:
    mode: str
    minutia9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.minutia9_threshold_index, bool) or not isinstance(self.minutia9_threshold_index, int) or self.minutia9_threshold_index < 0:
            raise DeviceRestError("minutia9_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields102:
    mode: str
    network9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.network9_threshold_index, bool) or not isinstance(self.network9_threshold_index, int) or self.network9_threshold_index < 0:
            raise DeviceRestError("network9_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields102:
    mode: str
    operator9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.operator9_threshold_index, bool) or not isinstance(self.operator9_threshold_index, int) or self.operator9_threshold_index < 0:
            raise DeviceRestError("operator9_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields101:
    mode: str
    codec9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.codec9_threshold_index, bool) or not isinstance(self.codec9_threshold_index, int) or self.codec9_threshold_index < 0:
            raise DeviceRestError("codec9_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields102:
    mode: str
    ephemeris9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ephemeris9_threshold_index, bool) or not isinstance(self.ephemeris9_threshold_index, int) or self.ephemeris9_threshold_index < 0:
            raise DeviceRestError("ephemeris9_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields100:
    mode: str
    sensor9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.sensor9_threshold_index, bool) or not isinstance(self.sensor9_threshold_index, int) or self.sensor9_threshold_index < 0:
            raise DeviceRestError("sensor9_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields103:
    mode: str
    mesh9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.mesh9_threshold_index, bool) or not isinstance(self.mesh9_threshold_index, int) or self.mesh9_threshold_index < 0:
            raise DeviceRestError("mesh9_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields103:
    mode: str
    sidelink9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.sidelink9_threshold_index, bool) or not isinstance(self.sidelink9_threshold_index, int) or self.sidelink9_threshold_index < 0:
            raise DeviceRestError("sidelink9_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields102:
    mode: str
    dac9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.dac9_threshold_index, bool) or not isinstance(self.dac9_threshold_index, int) or self.dac9_threshold_index < 0:
            raise DeviceRestError("dac9_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields103:
    mode: str
    troposphere9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.troposphere9_threshold_index, bool) or not isinstance(self.troposphere9_threshold_index, int) or self.troposphere9_threshold_index < 0:
            raise DeviceRestError("troposphere9_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields101:
    mode: str
    ridge10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.ridge10_threshold_index, bool) or not isinstance(self.ridge10_threshold_index, int) or self.ridge10_threshold_index < 0:
            raise DeviceRestError("ridge10_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields104:
    mode: str
    beam10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.beam10_threshold_index, bool) or not isinstance(self.beam10_threshold_index, int) or self.beam10_threshold_index < 0:
            raise DeviceRestError("beam10_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields104:
    mode: str
    mmwave9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.mmwave9_threshold_index, bool) or not isinstance(self.mmwave9_threshold_index, int) or self.mmwave9_threshold_index < 0:
            raise DeviceRestError("mmwave9_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields103:
    mode: str
    buffer10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.buffer10_threshold_index, bool) or not isinstance(self.buffer10_threshold_index, int) or self.buffer10_threshold_index < 0:
            raise DeviceRestError("buffer10_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields104:
    mode: str
    ionosphere9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ionosphere9_threshold_index, bool) or not isinstance(self.ionosphere9_threshold_index, int) or self.ionosphere9_threshold_index < 0:
            raise DeviceRestError("ionosphere9_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields102:
    mode: str
    quality10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.quality10_threshold_index, bool) or not isinstance(self.quality10_threshold_index, int) or self.quality10_threshold_index < 0:
            raise DeviceRestError("quality10_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields105:
    mode: str
    roaming11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.roaming11_threshold_index, bool) or not isinstance(self.roaming11_threshold_index, int) or self.roaming11_threshold_index < 0:
            raise DeviceRestError("roaming11_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields105:
    mode: str
    backhaul9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.backhaul9_threshold_index, bool) or not isinstance(self.backhaul9_threshold_index, int) or self.backhaul9_threshold_index < 0:
            raise DeviceRestError("backhaul9_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields104:
    mode: str
    latency10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.latency10_threshold_index, bool) or not isinstance(self.latency10_threshold_index, int) or self.latency10_threshold_index < 0:
            raise DeviceRestError("latency10_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields105:
    mode: str
    stratosphere9_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.stratosphere9_threshold_index, bool) or not isinstance(self.stratosphere9_threshold_index, int) or self.stratosphere9_threshold_index < 0:
            raise DeviceRestError("stratosphere9_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields103:
    mode: str
    valley10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.valley10_threshold_index, bool) or not isinstance(self.valley10_threshold_index, int) or self.valley10_threshold_index < 0:
            raise DeviceRestError("valley10_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields106:
    mode: str
    sector10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.sector10_threshold_index, bool) or not isinstance(self.sector10_threshold_index, int) or self.sector10_threshold_index < 0:
            raise DeviceRestError("sector10_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields106:
    mode: str
    cell10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.cell10_threshold_index, bool) or not isinstance(self.cell10_threshold_index, int) or self.cell10_threshold_index < 0:
            raise DeviceRestError("cell10_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields105:
    mode: str
    echo10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.echo10_threshold_index, bool) or not isinstance(self.echo10_threshold_index, int) or self.echo10_threshold_index < 0:
            raise DeviceRestError("echo10_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields106:
    mode: str
    constellation10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.constellation10_threshold_index, bool) or not isinstance(self.constellation10_threshold_index, int) or self.constellation10_threshold_index < 0:
            raise DeviceRestError("constellation10_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields104:
    mode: str
    minutia10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.minutia10_threshold_index, bool) or not isinstance(self.minutia10_threshold_index, int) or self.minutia10_threshold_index < 0:
            raise DeviceRestError("minutia10_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields107:
    mode: str
    network10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.network10_threshold_index, bool) or not isinstance(self.network10_threshold_index, int) or self.network10_threshold_index < 0:
            raise DeviceRestError("network10_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields107:
    mode: str
    operator10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.operator10_threshold_index, bool) or not isinstance(self.operator10_threshold_index, int) or self.operator10_threshold_index < 0:
            raise DeviceRestError("operator10_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields106:
    mode: str
    codec10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.codec10_threshold_index, bool) or not isinstance(self.codec10_threshold_index, int) or self.codec10_threshold_index < 0:
            raise DeviceRestError("codec10_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields107:
    mode: str
    ephemeris10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ephemeris10_threshold_index, bool) or not isinstance(self.ephemeris10_threshold_index, int) or self.ephemeris10_threshold_index < 0:
            raise DeviceRestError("ephemeris10_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields105:
    mode: str
    sensor10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.sensor10_threshold_index, bool) or not isinstance(self.sensor10_threshold_index, int) or self.sensor10_threshold_index < 0:
            raise DeviceRestError("sensor10_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields108:
    mode: str
    mesh10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.mesh10_threshold_index, bool) or not isinstance(self.mesh10_threshold_index, int) or self.mesh10_threshold_index < 0:
            raise DeviceRestError("mesh10_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields108:
    mode: str
    sidelink10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.sidelink10_threshold_index, bool) or not isinstance(self.sidelink10_threshold_index, int) or self.sidelink10_threshold_index < 0:
            raise DeviceRestError("sidelink10_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields107:
    mode: str
    dac10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.dac10_threshold_index, bool) or not isinstance(self.dac10_threshold_index, int) or self.dac10_threshold_index < 0:
            raise DeviceRestError("dac10_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields108:
    mode: str
    troposphere10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.troposphere10_threshold_index, bool) or not isinstance(self.troposphere10_threshold_index, int) or self.troposphere10_threshold_index < 0:
            raise DeviceRestError("troposphere10_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields106:
    mode: str
    ridge11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.ridge11_threshold_index, bool) or not isinstance(self.ridge11_threshold_index, int) or self.ridge11_threshold_index < 0:
            raise DeviceRestError("ridge11_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields109:
    mode: str
    beam11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.beam11_threshold_index, bool) or not isinstance(self.beam11_threshold_index, int) or self.beam11_threshold_index < 0:
            raise DeviceRestError("beam11_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields109:
    mode: str
    mmwave10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.mmwave10_threshold_index, bool) or not isinstance(self.mmwave10_threshold_index, int) or self.mmwave10_threshold_index < 0:
            raise DeviceRestError("mmwave10_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields108:
    mode: str
    buffer11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.buffer11_threshold_index, bool) or not isinstance(self.buffer11_threshold_index, int) or self.buffer11_threshold_index < 0:
            raise DeviceRestError("buffer11_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields109:
    mode: str
    ionosphere10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ionosphere10_threshold_index, bool) or not isinstance(self.ionosphere10_threshold_index, int) or self.ionosphere10_threshold_index < 0:
            raise DeviceRestError("ionosphere10_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields107:
    mode: str
    quality11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.quality11_threshold_index, bool) or not isinstance(self.quality11_threshold_index, int) or self.quality11_threshold_index < 0:
            raise DeviceRestError("quality11_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields110:
    mode: str
    roaming12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.roaming12_threshold_index, bool) or not isinstance(self.roaming12_threshold_index, int) or self.roaming12_threshold_index < 0:
            raise DeviceRestError("roaming12_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields110:
    mode: str
    backhaul10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.backhaul10_threshold_index, bool) or not isinstance(self.backhaul10_threshold_index, int) or self.backhaul10_threshold_index < 0:
            raise DeviceRestError("backhaul10_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields109:
    mode: str
    latency11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.latency11_threshold_index, bool) or not isinstance(self.latency11_threshold_index, int) or self.latency11_threshold_index < 0:
            raise DeviceRestError("latency11_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields110:
    mode: str
    stratosphere10_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.stratosphere10_threshold_index, bool) or not isinstance(self.stratosphere10_threshold_index, int) or self.stratosphere10_threshold_index < 0:
            raise DeviceRestError("stratosphere10_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields108:
    mode: str
    valley11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.valley11_threshold_index, bool) or not isinstance(self.valley11_threshold_index, int) or self.valley11_threshold_index < 0:
            raise DeviceRestError("valley11_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields111:
    mode: str
    sector11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.sector11_threshold_index, bool) or not isinstance(self.sector11_threshold_index, int) or self.sector11_threshold_index < 0:
            raise DeviceRestError("sector11_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields111:
    mode: str
    cell11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.cell11_threshold_index, bool) or not isinstance(self.cell11_threshold_index, int) or self.cell11_threshold_index < 0:
            raise DeviceRestError("cell11_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields110:
    mode: str
    echo11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.echo11_threshold_index, bool) or not isinstance(self.echo11_threshold_index, int) or self.echo11_threshold_index < 0:
            raise DeviceRestError("echo11_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields111:
    mode: str
    constellation11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.constellation11_threshold_index, bool) or not isinstance(self.constellation11_threshold_index, int) or self.constellation11_threshold_index < 0:
            raise DeviceRestError("constellation11_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields109:
    mode: str
    minutia11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.minutia11_threshold_index, bool) or not isinstance(self.minutia11_threshold_index, int) or self.minutia11_threshold_index < 0:
            raise DeviceRestError("minutia11_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields112:
    mode: str
    network11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.network11_threshold_index, bool) or not isinstance(self.network11_threshold_index, int) or self.network11_threshold_index < 0:
            raise DeviceRestError("network11_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields112:
    mode: str
    operator11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.operator11_threshold_index, bool) or not isinstance(self.operator11_threshold_index, int) or self.operator11_threshold_index < 0:
            raise DeviceRestError("operator11_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields111:
    mode: str
    codec11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.codec11_threshold_index, bool) or not isinstance(self.codec11_threshold_index, int) or self.codec11_threshold_index < 0:
            raise DeviceRestError("codec11_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields112:
    mode: str
    ephemeris11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ephemeris11_threshold_index, bool) or not isinstance(self.ephemeris11_threshold_index, int) or self.ephemeris11_threshold_index < 0:
            raise DeviceRestError("ephemeris11_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields110:
    mode: str
    sensor11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.sensor11_threshold_index, bool) or not isinstance(self.sensor11_threshold_index, int) or self.sensor11_threshold_index < 0:
            raise DeviceRestError("sensor11_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields113:
    mode: str
    mesh11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.mesh11_threshold_index, bool) or not isinstance(self.mesh11_threshold_index, int) or self.mesh11_threshold_index < 0:
            raise DeviceRestError("mesh11_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields113:
    mode: str
    sidelink11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.sidelink11_threshold_index, bool) or not isinstance(self.sidelink11_threshold_index, int) or self.sidelink11_threshold_index < 0:
            raise DeviceRestError("sidelink11_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields112:
    mode: str
    dac11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.dac11_threshold_index, bool) or not isinstance(self.dac11_threshold_index, int) or self.dac11_threshold_index < 0:
            raise DeviceRestError("dac11_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields113:
    mode: str
    troposphere11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.troposphere11_threshold_index, bool) or not isinstance(self.troposphere11_threshold_index, int) or self.troposphere11_threshold_index < 0:
            raise DeviceRestError("troposphere11_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields111:
    mode: str
    spoof11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.spoof11_threshold_index, bool) or not isinstance(self.spoof11_threshold_index, int) or self.spoof11_threshold_index < 0:
            raise DeviceRestError("spoof11_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields114:
    mode: str
    channel11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.channel11_threshold_index, bool) or not isinstance(self.channel11_threshold_index, int) or self.channel11_threshold_index < 0:
            raise DeviceRestError("channel11_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields114:
    mode: str
    mmwave11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.mmwave11_threshold_index, bool) or not isinstance(self.mmwave11_threshold_index, int) or self.mmwave11_threshold_index < 0:
            raise DeviceRestError("mmwave11_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields113:
    mode: str
    gain11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.gain11_threshold_index, bool) or not isinstance(self.gain11_threshold_index, int) or self.gain11_threshold_index < 0:
            raise DeviceRestError("gain11_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields114:
    mode: str
    ionosphere11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ionosphere11_threshold_index, bool) or not isinstance(self.ionosphere11_threshold_index, int) or self.ionosphere11_threshold_index < 0:
            raise DeviceRestError("ionosphere11_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields112:
    mode: str
    texture11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.texture11_threshold_index, bool) or not isinstance(self.texture11_threshold_index, int) or self.texture11_threshold_index < 0:
            raise DeviceRestError("texture11_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields115:
    mode: str
    mimo11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.mimo11_threshold_index, bool) or not isinstance(self.mimo11_threshold_index, int) or self.mimo11_threshold_index < 0:
            raise DeviceRestError("mimo11_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields115:
    mode: str
    backhaul11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.backhaul11_threshold_index, bool) or not isinstance(self.backhaul11_threshold_index, int) or self.backhaul11_threshold_index < 0:
            raise DeviceRestError("backhaul11_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields114:
    mode: str
    latency12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.latency12_threshold_index, bool) or not isinstance(self.latency12_threshold_index, int) or self.latency12_threshold_index < 0:
            raise DeviceRestError("latency12_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields115:
    mode: str
    stratosphere11_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.stratosphere11_threshold_index, bool) or not isinstance(self.stratosphere11_threshold_index, int) or self.stratosphere11_threshold_index < 0:
            raise DeviceRestError("stratosphere11_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields113:
    mode: str
    quality12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.quality12_threshold_index, bool) or not isinstance(self.quality12_threshold_index, int) or self.quality12_threshold_index < 0:
            raise DeviceRestError("quality12_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields116:
    mode: str
    sector12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.sector12_threshold_index, bool) or not isinstance(self.sector12_threshold_index, int) or self.sector12_threshold_index < 0:
            raise DeviceRestError("sector12_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields116:
    mode: str
    cell12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.cell12_threshold_index, bool) or not isinstance(self.cell12_threshold_index, int) or self.cell12_threshold_index < 0:
            raise DeviceRestError("cell12_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields115:
    mode: str
    echo12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.echo12_threshold_index, bool) or not isinstance(self.echo12_threshold_index, int) or self.echo12_threshold_index < 0:
            raise DeviceRestError("echo12_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields116:
    mode: str
    constellation12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.constellation12_threshold_index, bool) or not isinstance(self.constellation12_threshold_index, int) or self.constellation12_threshold_index < 0:
            raise DeviceRestError("constellation12_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields114:
    mode: str
    minutia12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.minutia12_threshold_index, bool) or not isinstance(self.minutia12_threshold_index, int) or self.minutia12_threshold_index < 0:
            raise DeviceRestError("minutia12_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields117:
    mode: str
    network12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.network12_threshold_index, bool) or not isinstance(self.network12_threshold_index, int) or self.network12_threshold_index < 0:
            raise DeviceRestError("network12_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields117:
    mode: str
    operator12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.operator12_threshold_index, bool) or not isinstance(self.operator12_threshold_index, int) or self.operator12_threshold_index < 0:
            raise DeviceRestError("operator12_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields116:
    mode: str
    codec12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.codec12_threshold_index, bool) or not isinstance(self.codec12_threshold_index, int) or self.codec12_threshold_index < 0:
            raise DeviceRestError("codec12_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields117:
    mode: str
    ephemeris12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ephemeris12_threshold_index, bool) or not isinstance(self.ephemeris12_threshold_index, int) or self.ephemeris12_threshold_index < 0:
            raise DeviceRestError("ephemeris12_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields115:
    mode: str
    sensor12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.sensor12_threshold_index, bool) or not isinstance(self.sensor12_threshold_index, int) or self.sensor12_threshold_index < 0:
            raise DeviceRestError("sensor12_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields118:
    mode: str
    mesh12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.mesh12_threshold_index, bool) or not isinstance(self.mesh12_threshold_index, int) or self.mesh12_threshold_index < 0:
            raise DeviceRestError("mesh12_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields118:
    mode: str
    sidelink12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.sidelink12_threshold_index, bool) or not isinstance(self.sidelink12_threshold_index, int) or self.sidelink12_threshold_index < 0:
            raise DeviceRestError("sidelink12_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields117:
    mode: str
    dac12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.dac12_threshold_index, bool) or not isinstance(self.dac12_threshold_index, int) or self.dac12_threshold_index < 0:
            raise DeviceRestError("dac12_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields118:
    mode: str
    troposphere12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.troposphere12_threshold_index, bool) or not isinstance(self.troposphere12_threshold_index, int) or self.troposphere12_threshold_index < 0:
            raise DeviceRestError("troposphere12_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields116:
    mode: str
    ridge12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.ridge12_threshold_index, bool) or not isinstance(self.ridge12_threshold_index, int) or self.ridge12_threshold_index < 0:
            raise DeviceRestError("ridge12_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields119:
    mode: str
    beam12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.beam12_threshold_index, bool) or not isinstance(self.beam12_threshold_index, int) or self.beam12_threshold_index < 0:
            raise DeviceRestError("beam12_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields119:
    mode: str
    mmwave12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.mmwave12_threshold_index, bool) or not isinstance(self.mmwave12_threshold_index, int) or self.mmwave12_threshold_index < 0:
            raise DeviceRestError("mmwave12_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields118:
    mode: str
    buffer12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.buffer12_threshold_index, bool) or not isinstance(self.buffer12_threshold_index, int) or self.buffer12_threshold_index < 0:
            raise DeviceRestError("buffer12_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields119:
    mode: str
    ionosphere12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ionosphere12_threshold_index, bool) or not isinstance(self.ionosphere12_threshold_index, int) or self.ionosphere12_threshold_index < 0:
            raise DeviceRestError("ionosphere12_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields117:
    mode: str
    valley12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.valley12_threshold_index, bool) or not isinstance(self.valley12_threshold_index, int) or self.valley12_threshold_index < 0:
            raise DeviceRestError("valley12_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields120:
    mode: str
    roaming13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.roaming13_threshold_index, bool) or not isinstance(self.roaming13_threshold_index, int) or self.roaming13_threshold_index < 0:
            raise DeviceRestError("roaming13_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields120:
    mode: str
    backhaul12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.backhaul12_threshold_index, bool) or not isinstance(self.backhaul12_threshold_index, int) or self.backhaul12_threshold_index < 0:
            raise DeviceRestError("backhaul12_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields119:
    mode: str
    latency13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.latency13_threshold_index, bool) or not isinstance(self.latency13_threshold_index, int) or self.latency13_threshold_index < 0:
            raise DeviceRestError("latency13_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields120:
    mode: str
    stratosphere12_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.stratosphere12_threshold_index, bool) or not isinstance(self.stratosphere12_threshold_index, int) or self.stratosphere12_threshold_index < 0:
            raise DeviceRestError("stratosphere12_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields118:
    mode: str
    quality13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.quality13_threshold_index, bool) or not isinstance(self.quality13_threshold_index, int) or self.quality13_threshold_index < 0:
            raise DeviceRestError("quality13_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields121:
    mode: str
    sector13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.sector13_threshold_index, bool) or not isinstance(self.sector13_threshold_index, int) or self.sector13_threshold_index < 0:
            raise DeviceRestError("sector13_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields121:
    mode: str
    cell13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.cell13_threshold_index, bool) or not isinstance(self.cell13_threshold_index, int) or self.cell13_threshold_index < 0:
            raise DeviceRestError("cell13_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields120:
    mode: str
    echo13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.echo13_threshold_index, bool) or not isinstance(self.echo13_threshold_index, int) or self.echo13_threshold_index < 0:
            raise DeviceRestError("echo13_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields121:
    mode: str
    constellation13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.constellation13_threshold_index, bool) or not isinstance(self.constellation13_threshold_index, int) or self.constellation13_threshold_index < 0:
            raise DeviceRestError("constellation13_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields119:
    mode: str
    minutia13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.minutia13_threshold_index, bool) or not isinstance(self.minutia13_threshold_index, int) or self.minutia13_threshold_index < 0:
            raise DeviceRestError("minutia13_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields122:
    mode: str
    network13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.network13_threshold_index, bool) or not isinstance(self.network13_threshold_index, int) or self.network13_threshold_index < 0:
            raise DeviceRestError("network13_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields122:
    mode: str
    operator13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.operator13_threshold_index, bool) or not isinstance(self.operator13_threshold_index, int) or self.operator13_threshold_index < 0:
            raise DeviceRestError("operator13_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields121:
    mode: str
    codec13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.codec13_threshold_index, bool) or not isinstance(self.codec13_threshold_index, int) or self.codec13_threshold_index < 0:
            raise DeviceRestError("codec13_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields122:
    mode: str
    ephemeris13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ephemeris13_threshold_index, bool) or not isinstance(self.ephemeris13_threshold_index, int) or self.ephemeris13_threshold_index < 0:
            raise DeviceRestError("ephemeris13_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields120:
    mode: str
    sensor13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.sensor13_threshold_index, bool) or not isinstance(self.sensor13_threshold_index, int) or self.sensor13_threshold_index < 0:
            raise DeviceRestError("sensor13_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields123:
    mode: str
    mesh13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.mesh13_threshold_index, bool) or not isinstance(self.mesh13_threshold_index, int) or self.mesh13_threshold_index < 0:
            raise DeviceRestError("mesh13_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields123:
    mode: str
    sidelink13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.sidelink13_threshold_index, bool) or not isinstance(self.sidelink13_threshold_index, int) or self.sidelink13_threshold_index < 0:
            raise DeviceRestError("sidelink13_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields122:
    mode: str
    dac13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.dac13_threshold_index, bool) or not isinstance(self.dac13_threshold_index, int) or self.dac13_threshold_index < 0:
            raise DeviceRestError("dac13_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields123:
    mode: str
    troposphere13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.troposphere13_threshold_index, bool) or not isinstance(self.troposphere13_threshold_index, int) or self.troposphere13_threshold_index < 0:
            raise DeviceRestError("troposphere13_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields121:
    mode: str
    ridge13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.ridge13_threshold_index, bool) or not isinstance(self.ridge13_threshold_index, int) or self.ridge13_threshold_index < 0:
            raise DeviceRestError("ridge13_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields124:
    mode: str
    beam13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.beam13_threshold_index, bool) or not isinstance(self.beam13_threshold_index, int) or self.beam13_threshold_index < 0:
            raise DeviceRestError("beam13_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields124:
    mode: str
    mmwave13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.mmwave13_threshold_index, bool) or not isinstance(self.mmwave13_threshold_index, int) or self.mmwave13_threshold_index < 0:
            raise DeviceRestError("mmwave13_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields123:
    mode: str
    gain13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.gain13_threshold_index, bool) or not isinstance(self.gain13_threshold_index, int) or self.gain13_threshold_index < 0:
            raise DeviceRestError("gain13_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields124:
    mode: str
    ionosphere13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.ionosphere13_threshold_index, bool) or not isinstance(self.ionosphere13_threshold_index, int) or self.ionosphere13_threshold_index < 0:
            raise DeviceRestError("ionosphere13_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields122:
    mode: str
    texture13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.texture13_threshold_index, bool) or not isinstance(self.texture13_threshold_index, int) or self.texture13_threshold_index < 0:
            raise DeviceRestError("texture13_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields125:
    mode: str
    mimo13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.mimo13_threshold_index, bool) or not isinstance(self.mimo13_threshold_index, int) or self.mimo13_threshold_index < 0:
            raise DeviceRestError("mimo13_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields125:
    mode: str
    backhaul13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.backhaul13_threshold_index, bool) or not isinstance(self.backhaul13_threshold_index, int) or self.backhaul13_threshold_index < 0:
            raise DeviceRestError("backhaul13_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields124:
    mode: str
    buffer13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.buffer13_threshold_index, bool) or not isinstance(self.buffer13_threshold_index, int) or self.buffer13_threshold_index < 0:
            raise DeviceRestError("buffer13_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields125:
    mode: str
    stratosphere13_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.stratosphere13_threshold_index, bool) or not isinstance(self.stratosphere13_threshold_index, int) or self.stratosphere13_threshold_index < 0:
            raise DeviceRestError("stratosphere13_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields123:
    mode: str
    quality14_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.quality14_threshold_index, bool) or not isinstance(self.quality14_threshold_index, int) or self.quality14_threshold_index < 0:
            raise DeviceRestError("quality14_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields126:
    mode: str
    sector14_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.sector14_threshold_index, bool) or not isinstance(self.sector14_threshold_index, int) or self.sector14_threshold_index < 0:
            raise DeviceRestError("sector14_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields126:
    mode: str
    cell14_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.cell14_threshold_index, bool) or not isinstance(self.cell14_threshold_index, int) or self.cell14_threshold_index < 0:
            raise DeviceRestError("cell14_threshold_index negative")

@dataclass(frozen=True)
class AudioStateFields125:
    mode: str
    echo14_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported audio mode")
        if isinstance(self.echo14_threshold_index, bool) or not isinstance(self.echo14_threshold_index, int) or self.echo14_threshold_index < 0:
            raise DeviceRestError("echo14_threshold_index negative")

@dataclass(frozen=True)
class GnssStateFields126:
    mode: str
    constellation14_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported gnss mode")
        if isinstance(self.constellation14_threshold_index, bool) or not isinstance(self.constellation14_threshold_index, int) or self.constellation14_threshold_index < 0:
            raise DeviceRestError("constellation14_threshold_index negative")

@dataclass(frozen=True)
class FingerprintStateFields124:
    mode: str
    minutia14_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported fingerprint mode")
        if isinstance(self.minutia14_threshold_index, bool) or not isinstance(self.minutia14_threshold_index, int) or self.minutia14_threshold_index < 0:
            raise DeviceRestError("minutia14_threshold_index negative")

@dataclass(frozen=True)
class WifiStateFields127:
    mode: str
    network14_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if isinstance(self.network14_threshold_index, bool) or not isinstance(self.network14_threshold_index, int) or self.network14_threshold_index < 0:
            raise DeviceRestError("network14_threshold_index negative")

@dataclass(frozen=True)
class RadioStateFields127:
    mode: str
    operator14_threshold_index: int = 0
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported radio mode")
        if isinstance(self.operator14_threshold_index, bool) or not isinstance(self.operator14_threshold_index, int) or self.operator14_threshold_index < 0:
            raise DeviceRestError("operator14_threshold_index negative")

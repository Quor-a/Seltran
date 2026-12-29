# SPDX-License-Identifier: GPL-3.0-or-later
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
        if isinstance(self.sensor_id, bool) or not isinstance(self.sensor_id, int) or self.sensor_id < 0:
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
        if not 1 <= self.channel <= 196:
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
        if not (0 <= self.satellites <= 64):
            raise DeviceRestError("satellites out of range")

@dataclass(frozen=True)
class WifiStateFields6:
    mode: str
    frequency_mhz: int = 2412
    def __post_init__(self):
        if self.mode not in ("virtual", "real"):
            raise DeviceRestError("unreported wifi mode")
        if not (2400 <= self.frequency_mhz <= 7125):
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
        if not (0.0 <= self.volume <= 1.0):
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
        if not (0 <= self.enrolled <= 10):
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
        if not (0.0 <= self.speed_mps <= 1000.0):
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
        if not (0.0 <= self.bearing_deg <= 360.0):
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
        if not (0.0 <= self.heading_deg <= 360.0):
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
        if isinstance(self.band, bool) or not isinstance(self.band, (int, float)) or not math.isfinite(self.band) or self.band < 0:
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
        if not (0 <= self.quality <= 100):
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
        if isinstance(self.cn0_dbhz, bool) or not isinstance(self.cn0_dbhz, (int, float)) or not (0.0 <= self.cn0_dbhz <= 63.0):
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
        if isinstance(self.bit_depth, bool) or not isinstance(self.bit_depth, int) or self.bit_depth not in (8, 16, 24, 32):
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
        if isinstance(self.vertical_accuracy_m, bool) or not isinstance(self.vertical_accuracy_m, (int, float)) or not 0.0 <= self.vertical_accuracy_m < float("inf"):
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
        if isinstance(self.hdop, bool) or not isinstance(self.hdop, (int, float)) or not 0.0 <= self.hdop < float("inf"):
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
        if isinstance(self.pdop, bool) or not isinstance(self.pdop, (int, float)) or not 0.0 <= self.pdop < float("inf"):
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
        if isinstance(self.vdop, bool) or not isinstance(self.vdop, (int, float)) or not 0.0 <= self.vdop < float("inf"):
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

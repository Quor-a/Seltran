# SPDX-License-Identifier: GPL-3.0-or-later
# android-ukernel guest WiFi method surface.
# Original clean-room implementation. Shapes align with the
# measured wifi interface surface (batches 229/244/251).
# Virtual and real are an either-or single switch; scan
# results are never fabricated and permission revocation
# degrades deterministically without fallback values.
# Second round (batch 272): delivered results band-checked,
# connection pinned to a BSSID, rssi range-checked.
# Third round (batch 288, review-fixed): a delivery with a
# duplicate BSSID is rejected whole, rssi is -100..0 dBm,
# and connection info is pinned (copied) at connect time
# so a scan replacement cannot make it vanish; disconnect/
# disable/mode-switch clear the pin. Results are copied in
# and out (no mutable aliasing), empty ssid/bssid are
# rejected, and supported_bands is validated same-source
# on construction and on every use (no band injection).

from dataclasses import dataclass, field, replace
from types import MappingProxyType


class WifiError(ValueError):
    pass


# Frequency ranges (MHz, inclusive) per reported band. A
# delivered result whose frequency falls outside every
# reported band contradicts the capability report.
BAND_RANGES_MHZ = MappingProxyType(
    {"2.4GHz": (2400, 2500),
     "5GHz": (5150, 5895),
     "6GHz": (5925, 7125)})
RSSI_MIN_DBM, RSSI_MAX_DBM = -100, 0


def band_of_frequency(mhz):
    for band, (lo, hi) in BAND_RANGES_MHZ.items():
        if lo <= mhz <= hi:
            return band
    return None


@dataclass
class ScanResult:
    ssid: str
    bssid: str
    frequency_mhz: int
    rssi_dbm: int
    capabilities: str = ""


@dataclass
class GuestWifi:
    mode: str = "virtual"  # "virtual" or "real", single switch
    enabled: bool = False
    scanning: bool = False
    connected_ssid: str = ""
    connected_bssid: str = ""
    scan_results: list = field(default_factory=list)
    supported_bands: tuple = ("2.4GHz", "5GHz")
    callback: object = None
    _connected_result: object = None

    def __post_init__(self):
        # Copy in as a tuple: a caller's list must not alias
        # the reported band set.
        self.supported_bands = tuple(self.supported_bands)
        self.scan_results = [replace(r) for r in self.scan_results]
        self._validate_bands()

    def _validate_bands(self):
        """Same-source band validation on construction and
        every use: unknown/empty/duplicate bands, injected
        at construction or mutated in afterwards, raise
        instead of being reported or checked against."""
        bands = tuple(self.supported_bands)
        if not bands or len(set(bands)) != len(bands):
            raise WifiError("invalid reported bands")
        for band in bands:
            if band not in BAND_RANGES_MHZ:
                raise WifiError("unknown reported band: %s" % band)
        self.supported_bands = bands
        return bands

    def _emit(self, name, *args):
        if self.callback is not None:
            method = getattr(self.callback, name, None)
            if method is not None:
                method(*args)

    def set_mode(self, mode):
        if mode not in ("virtual", "real"):
            raise WifiError("invalid mode: %s" % mode)
        if mode != self.mode:
            self.enabled = False
            self.scanning = False
            self.connected_ssid = ""
            self.connected_bssid = ""
            self._connected_result = None
            self.scan_results = []
            self.mode = mode
        return self.mode

    def get_supported_bands(self):
        return list(self._validate_bands())

    def set_enabled(self, enabled):
        self.enabled = bool(enabled)
        if not self.enabled:
            self.scanning = False
            self.connected_ssid = ""
            self.connected_bssid = ""
            self._connected_result = None
            self.scan_results = []
        self._emit("on_enabled_changed", self.enabled)
        return self.enabled

    def start_scan(self, bands=None):
        if not self.enabled:
            raise WifiError("wifi disabled")
        self._validate_bands()
        if bands:
            for band in bands:
                if band not in self.supported_bands:
                    raise WifiError("unreported band: %s" % band)
        self.scanning = True
        self._emit("on_scan_started")
        return True

    def _check_frequency(self, frequency_mhz):
        self._validate_bands()
        band = band_of_frequency(frequency_mhz)
        if band not in self.supported_bands:
            raise WifiError(
                "frequency %s MHz outside reported bands %s"
                % (frequency_mhz, list(self.supported_bands)))
        return band

    def deliver_scan_results(self, results):
        """Host/virtual source delivers; nothing is invented.

        Every result needs a non-empty ssid and bssid, a
        frequency in a reported band, and rssi in
        [-100, 0] dBm; a duplicate BSSID anywhere in the
        delivery rejects it whole (prior results kept,
        scanning stays on). Delivered results are copied,
        so later caller mutation cannot rewrite state.
        A scan replacement does not clear a pinned
        connection (batch 288).
        """
        if not self.scanning:
            raise WifiError("scan not running")
        self._validate_bands()
        seen_bssids = set()
        copied = []
        for result in results:
            if not result.ssid or not str(result.ssid).strip():
                raise WifiError("empty ssid")
            if not result.bssid or not str(result.bssid).strip():
                raise WifiError("empty bssid")
            self._check_frequency(result.frequency_mhz)
            if not (RSSI_MIN_DBM <= result.rssi_dbm
                    <= RSSI_MAX_DBM):
                raise WifiError(
                    "rssi_dbm out of range: %s" % result.rssi_dbm)
            if result.bssid in seen_bssids:
                raise WifiError(
                    "duplicate bssid delivered: %s" % result.bssid)
            seen_bssids.add(result.bssid)
            copied.append(replace(result))
        self.scan_results = copied
        self.scanning = False
        self._emit("on_scan_results",
                   [replace(r) for r in self.scan_results])
        return len(self.scan_results)

    def abort_scan(self):
        if self.scanning:
            self.scanning = False
            self._emit("on_scan_aborted")

    def connect(self, ssid, bssid=None):
        if not self.enabled:
            raise WifiError("wifi disabled")
        if not ssid or not str(ssid).strip():
            raise WifiError("empty ssid")
        if bssid is not None and not str(bssid).strip():
            raise WifiError("empty bssid")
        matches = [r for r in self.scan_results if r.ssid == ssid]
        if not matches:
            raise WifiError("ssid not in scan results: %s" % ssid)
        if bssid is not None:
            matches = [r for r in matches if r.bssid == bssid]
            if not matches:
                raise WifiError(
                    "bssid not in scan results: %s" % bssid)
        elif len(matches) > 1:
            raise WifiError(
                "ambiguous ssid, bssid required: %s" % ssid)
        chosen = matches[0]
        self.connected_ssid = ssid
        self.connected_bssid = chosen.bssid
        # Pin a copy at connect time: scan replacement or
        # caller mutation cannot make the info vanish/drift.
        self._connected_result = replace(chosen)
        self._emit("on_connected", ssid)
        return ssid

    def disconnect(self):
        if self.connected_ssid:
            ssid = self.connected_ssid
            self.connected_ssid = ""
            self.connected_bssid = ""
            self._connected_result = None
            self._emit("on_disconnected", ssid)

    def get_connection_info(self):
        """Pinned copy from connect time, never a guess.

        Returns a copy so caller mutation cannot rewrite
        the pinned connection info.
        """
        if not self.connected_ssid or self._connected_result is None:
            return None
        return replace(self._connected_result)

    def permission_revoked(self):
        self.set_enabled(False)
        self._emit("on_permission_revoked")

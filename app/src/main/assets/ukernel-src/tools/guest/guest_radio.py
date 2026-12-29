# SPDX-License-Identifier: GPL-3.0-or-later
# android-ukernel guest radio method surface.
# Original clean-room implementation. Shapes align with the
# measured radio sim/network/data surface (batches 221/222/238).
# Virtual and real are an either-or single switch; serial and
# operator values are guest-consistent only, never fabricated
# for outward deception, and revocation degrades
# deterministically without fallback values.
# Second round (batch 274): SIM ready only from delivery
# while powered, signal range-checked, empty APN fails via
# callback; power-off resets SIM/service/data, data setup
# requires SIM ready, empty operator never in_service.
# Third round (batch 291) reviewed: those semantics were
# already present in stronger form (SIM delivery while off
# rejected outright, SIM loss drops registration, power
# cycle resets consistently) and are kept; review fixes
# add supported_rats same-source validation (no RAT
# injection/drift), initial-state consistency, and
# whitespace-only APN rejection.

from dataclasses import dataclass, field


class RadioError(ValueError):
    pass


SERVICE_STATES = ("in_service", "out_of_service",
                  "emergency_only", "power_off")
SIM_STATES = ("absent", "pin_required", "puk_required",
              "ready", "not_ready")
DATA_STATES = ("disconnected", "connecting", "connected",
               "suspended")
# Only RATs this guest surface reports; injecting another
# RAT (e.g. GSM) is rejected, never reported as-is.
KNOWN_RATS = ("LTE", "NR")


@dataclass
class GuestRadio:
    mode: str = "virtual"  # "virtual" or "real", single switch
    radio_on: bool = False
    sim_state: str = "not_ready"
    service_state: str = "power_off"
    data_state: str = "disconnected"
    operator_name: str = ""
    signal_dbm: int = 0
    supported_rats: tuple = ("LTE", "NR")
    callback: object = None
    _serial: int = 0

    def __post_init__(self):
        self.supported_rats = tuple(self.supported_rats)
        self._validate_rats()
        if self.mode not in ("virtual", "real"):
            raise RadioError("invalid mode: %s" % self.mode)
        if self.sim_state not in SIM_STATES \
                or self.service_state not in SERVICE_STATES \
                or self.data_state not in DATA_STATES:
            raise RadioError("invalid initial radio state")
        if not self.radio_on and (
                self.sim_state == "ready"
                or self.service_state == "in_service"
                or self.data_state == "connected"):
            raise RadioError(
                "inconsistent initial state while radio off")

    def _validate_rats(self):
        values = tuple(self.supported_rats)
        if not values or len(set(values)) != len(values):
            raise RadioError("invalid reported RATs")
        for rat in values:
            if rat not in KNOWN_RATS:
                raise RadioError("unknown reported RAT: %s" % rat)
        self.supported_rats = values
        return values

    def _emit(self, name, *args):
        if self.callback is not None:
            method = getattr(self.callback, name, None)
            if method is not None:
                method(*args)

    def _next_serial(self):
        self._serial += 1
        return self._serial

    def set_mode(self, mode):
        if mode not in ("virtual", "real"):
            raise RadioError("invalid mode: %s" % mode)
        if mode != self.mode:
            self.set_radio_power(False)
            self.mode = mode
        return self.mode

    def set_radio_power(self, on):
        self.radio_on = bool(on)
        # Power alone never makes the SIM ready: sim_state only
        # advances via deliver_sim_state() from the source, and
        # a power cycle drops it back to not_ready.
        self.sim_state = "not_ready"
        self.data_state = "disconnected"
        self.operator_name = ""
        self.signal_dbm = 0
        self.service_state = ("out_of_service" if self.radio_on
                              else "power_off")
        self._emit("on_radio_state_changed", self.radio_on)
        return self.radio_on

    def deliver_sim_state(self, state):
        """Host/virtual source delivers SIM state; power does not."""
        if not self.radio_on:
            raise RadioError("radio off")
        if state not in SIM_STATES:
            raise RadioError("unknown SIM state: %s" % state)
        self.sim_state = state
        if state != "ready" and \
                self.service_state == "in_service":
            # Losing SIM readiness drops registration/data too.
            self.service_state = "out_of_service"
            self.data_state = "disconnected"
            self.operator_name = ""
            self.signal_dbm = 0
        self._emit("on_sim_state_changed", self.sim_state)
        return self.sim_state

    def deliver_registration(self, operator_name, rat, signal_dbm):
        """Host/virtual source delivers; nothing is invented."""
        if not self.radio_on:
            raise RadioError("radio off")
        if rat not in self._validate_rats():
            raise RadioError("unreported RAT: %s" % rat)
        if self.sim_state != "ready":
            raise RadioError("SIM not ready: %s" % self.sim_state)
        if not operator_name or not str(operator_name).strip():
            raise RadioError("empty operator")
        if not (-140 <= signal_dbm <= -30):
            raise RadioError("signal_dbm out of range: %s"
                             % signal_dbm)
        self.operator_name = operator_name
        self.signal_dbm = signal_dbm
        self.service_state = "in_service"
        self._emit("on_service_state_changed", self.service_state)
        return self.service_state

    def get_service_state(self):
        return {"state": self.service_state,
                "operator": self.operator_name,
                "signal_dbm": self.signal_dbm}

    def get_sim_state(self):
        return self.sim_state

    def setup_data_call(self, apn):
        serial = self._next_serial()
        if not self.radio_on or self.sim_state != "ready" \
                or self.service_state != "in_service":
            self._emit("on_data_call_failed", serial)
            raise RadioError("no service for data call")
        if not apn or not str(apn).strip():
            # Same failure callback as the no-service path.
            self._emit("on_data_call_failed", serial)
            raise RadioError("empty APN")
        self.data_state = "connected"
        self._emit("on_data_call_list_changed", serial, apn)
        return serial

    def deactivate_data_call(self):
        if self.data_state == "connected":
            self.data_state = "disconnected"
            self._emit("on_data_call_list_changed",
                       self._next_serial(), "")

    def get_data_state(self):
        return self.data_state

    def permission_revoked(self):
        self.set_radio_power(False)
        self.sim_state = "not_ready"
        self._emit("on_permission_revoked")

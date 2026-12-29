# SPDX-License-Identifier: GPL-3.0-or-later
# android-ukernel guest virtual fingerprint method surface.
# Original clean-room implementation. Parameter shapes align
# with the measured aidl surface (batches 239/247); no real
# biometric data is collected and no authentication strength
# is claimed. Tokens are guest-local only.
# Second round (batch 269): pending-operation model so
# cancellation is effective for enroll/authenticate/detect,
# enrollment cap same-source with SensorProps.
# Third round (batch 286, review-fixed): pending is never
# silently overwritten or covered -- a new operation while
# one is pending raises and the old operation is preserved,
# and that pending check runs before the full/lockout/
# no-enrollment terminal returns, so those paths cannot
# bypass it. close() cancels and clears pending; deliver_*
# after close() raises. SensorProps are copied in and out
# so callers cannot mutate the reported cap by reference.

import copy
from dataclasses import dataclass, field, replace


class FingerprintError(ValueError):
    pass


@dataclass
class CancellationSignal:
    cancelled: bool = False

    def cancel(self):
        self.cancelled = True


@dataclass
class SensorProps:
    sensor_id: int
    sensor_strength: str = "guest_virtual"
    max_enrollments_per_user: int = 5
    component_info: tuple = ()


@dataclass
class Session:
    sensor_id: int
    user_id: int
    callback: object
    enrollments: list = field(default_factory=list)
    challenge: int = 0
    authenticator_id: int = 1
    lockout_until_ms: int = 0
    lockout_permanent: bool = False
    closed: bool = False
    ignore_display_touches: bool = False
    # Same-source cap: copied from SensorProps at create_session,
    # never a second hard-coded limit in enroll().
    max_enrollments_per_user: int = 5
    _pending: object = None  # (kind, signal, payload)
    _next_challenge: int = 1
    _next_enrollment: int = 1

    def _require_open(self):
        if self.closed:
            raise FingerprintError("session closed")

    def _emit(self, name, *args):
        if not self.closed and self.callback is not None:
            method = getattr(self.callback, name, None)
            if method is not None:
                method(*args)

    def generate_challenge(self):
        self._require_open()
        self.challenge = self._next_challenge
        self._next_challenge += 1
        self._emit("on_challenge_generated", self.challenge)
        return self.challenge

    def revoke_challenge(self, challenge):
        self._require_open()
        if challenge == self.challenge:
            self.challenge = 0
            self._emit("on_challenge_revoked", challenge)

    def _require_no_pending(self):
        if self._pending is not None:
            raise FingerprintError(
                "operation already pending: %s" % self._pending[0])

    def _begin_pending(self, kind, signal, payload):
        self._require_no_pending()
        self._pending = (kind, signal, payload)
        return signal

    def _take_pending(self, kind):
        self._require_open()  # deliver after close() raises
        if self._pending is None or self._pending[0] != kind:
            raise FingerprintError("no pending %s" % kind)
        _, signal, payload = self._pending
        self._pending = None
        return signal, payload

    def enroll(self, hat, context=None):
        self._require_open()
        # Pending check first: the full-cap terminal return
        # must not bypass it or disturb the pending op.
        self._require_no_pending()
        signal = CancellationSignal()
        if len(self.enrollments) >= self.max_enrollments_per_user:
            self._emit("on_error", "ERROR_NO_SPACE", 0)
            return signal
        return self._begin_pending("enroll", signal, None)

    def deliver_enrollment(self):
        signal, _ = self._take_pending("enroll")
        if signal.cancelled:
            self._emit("on_error", "ERROR_CANCELED", 0)
            return None
        if len(self.enrollments) >= self.max_enrollments_per_user:
            self._emit("on_error", "ERROR_NO_SPACE", 0)
            return None
        enrollment_id = self._next_enrollment
        self._next_enrollment += 1
        self.enrollments.append(enrollment_id)
        self._emit("on_enrollment_progress", enrollment_id, 0)
        return enrollment_id

    def authenticate(self, operation_id, context=None, now_ms=0):
        """Register pending; outcome arrives via deliver_*.

        Lockout / no-enrollment are terminal immediately and
        establish no pending operation (batch 269).
        """
        self._require_open()
        # Pending check first: lockout / no-enrollment
        # terminal returns must not bypass it.
        self._require_no_pending()
        if now_ms < 0:
            raise FingerprintError("negative now_ms")
        signal = CancellationSignal()
        if self.lockout_permanent:
            self._emit("on_lockout_permanent")
            return signal
        if now_ms < self.lockout_until_ms:
            self._emit("on_lockout_timed",
                       self.lockout_until_ms - now_ms)
            return signal
        if not self.enrollments:
            self._emit("on_authentication_failed")
            return signal
        return self._begin_pending(
            "authenticate", signal, operation_id)

    def deliver_authentication(self, matched=True):
        signal, operation_id = self._take_pending("authenticate")
        if signal.cancelled:
            self._emit("on_error", "ERROR_CANCELED", 0)
            return None
        if not matched or not self.enrollments:
            self._emit("on_authentication_failed")
            return None
        token = {"challenge": self.challenge,
                 "operation_id": operation_id,
                 "guest_local": True}
        self._emit("on_authentication_succeeded",
                   self.enrollments[0], token)
        return token

    def pump_callbacks(self):
        """Compat: deliver a pending authentication, if any."""
        if self.closed or self._pending is None \
                or self._pending[0] != "authenticate":
            return 0
        self.deliver_authentication()
        return 1

    def detect_interaction(self, context=None):
        self._require_open()
        return self._begin_pending(
            "detect", CancellationSignal(), None)

    def deliver_interaction(self):
        signal, _ = self._take_pending("detect")
        if signal.cancelled:
            self._emit("on_error", "ERROR_CANCELED", 0)
            return False
        self._emit("on_interaction_detected")
        return True

    def enumerate_enrollments(self):
        self._require_open()
        self._emit("on_enrollments_enumerated",
                   list(self.enrollments))
        return list(self.enrollments)

    def remove_enrollments(self, enrollment_ids):
        self._require_open()
        enrollment_ids = list(enrollment_ids)  # copy in (batch 333)
        removed = [e for e in enrollment_ids if e in self.enrollments]
        self.enrollments = [e for e in self.enrollments
                             if e not in removed]
        self._emit("on_enrollments_removed", removed)
        return removed

    def get_authenticator_id(self):
        self._require_open()
        self._emit("on_authenticator_id_retrieved",
                   self.authenticator_id)
        return self.authenticator_id

    def invalidate_authenticator_id(self):
        self._require_open()
        self.authenticator_id += 1
        self._emit("on_authenticator_id_invalidated",
                   self.authenticator_id)
        return self.authenticator_id

    def reset_lockout(self, hat):
        self._require_open()
        self.lockout_until_ms = 0
        self.lockout_permanent = False
        self._emit("on_lockout_cleared")

    def set_lockout(self, duration_ms, now_ms=0, permanent=False):
        self._require_open()
        if duration_ms < 0 or now_ms < 0:
            raise FingerprintError("negative lockout time")
        if permanent:
            self.lockout_permanent = True
            self._emit("on_lockout_permanent")
        else:
            self.lockout_until_ms = now_ms + duration_ms
            self._emit("on_lockout_timed", duration_ms)

    def on_pointer_down(self, pointer_id, x, y, minor, major,
                        context=None):
        self._require_open()
        return (pointer_id, x, y, minor, major)

    def on_pointer_up(self, pointer_id, context=None):
        self._require_open()
        return pointer_id

    def on_pointer_cancel(self, context=None):
        self._require_open()

    def on_ui_ready(self):
        self._require_open()

    def on_context_changed(self, context):
        self._require_open()
        return context

    def set_ignore_display_touches(self, should_ignore):
        self._require_open()
        self.ignore_display_touches = bool(should_ignore)

    def close(self):
        if not self.closed:
            # Pending is cancelled and cleared; deliver_*
            # checks closed and raises instead of emitting
            # (or enrolling / issuing a token) after close.
            if self._pending is not None:
                self._pending[1].cancel()
                self._pending = None
            self._emit("on_session_closed")
            self.closed = True


class GuestFingerprint:
    """IFingerprint-shaped entry: props plus session factory."""

    def __init__(self, sensors=None):
        # Copy in: later mutation of the caller's list or
        # SensorProps objects must not change reported props.
        source = sensors if sensors else [SensorProps(sensor_id=0)]
        self.sensors = [self._copy_props(s) for s in source]
        ids = [s.sensor_id for s in self.sensors]
        if len(set(ids)) != len(ids):
            raise FingerprintError("duplicate sensorId")

    @staticmethod
    def _copy_props(props):
        return replace(
            props,
            component_info=copy.deepcopy(
                tuple(props.component_info)))

    def get_sensor_props(self):
        # Copy out: mutating a returned SensorProps must
        # not change the cap a later session is created with.
        return [self._copy_props(s) for s in self.sensors]

    def create_session(self, sensor_id, user_id, callback):
        props = next((s for s in self.sensors
                      if s.sensor_id == sensor_id), None)
        if props is None:
            raise FingerprintError("unknown sensorId: %s" % sensor_id)
        if props.max_enrollments_per_user < 0:
            raise FingerprintError(
                "negative max_enrollments_per_user: %s"
                % props.max_enrollments_per_user)
        return Session(
            sensor_id=sensor_id, user_id=user_id, callback=callback,
            max_enrollments_per_user=props.max_enrollments_per_user)

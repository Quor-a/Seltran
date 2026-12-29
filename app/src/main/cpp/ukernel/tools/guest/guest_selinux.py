# SPDX-License-Identifier: GPL-3.0-or-later
# android-ukernel guest SELinux policy surface.
# Original clean-room implementation for this project.
# Semantics (owner定版): allow-only. The policy records
# allow entries and contexts; it never produces a denial.
# neverallow entries are build-time validation only and
# never participate in runtime decisions.

from dataclasses import dataclass, field


class PolicyBuildError(ValueError):
    """Raised at policy build time for invalid policy data."""


@dataclass(frozen=True)
class AllowRecord:
    source: str
    target: str
    klass: str
    permissions: frozenset


@dataclass(frozen=True)
class NeverAllow:
    source: str
    target: str
    klass: str
    permissions: frozenset


@dataclass(frozen=True)
class ContextRule:
    path_prefix: str
    context: str


@dataclass
class GuestPolicy:
    """Three same-source tables: types, allow records, contexts."""

    types: set = field(default_factory=set)
    attributes: dict = field(default_factory=dict)
    allow_records: list = field(default_factory=list)
    neverallow_rules: list = field(default_factory=list)
    context_rules: list = field(default_factory=list)
    default_context: str = "u:object_r:guest_default:s0"

    def add_type(self, name, attributes=()):
        if not name:
            raise PolicyBuildError("empty type name")
        self.types.add(name)
        for attr in attributes:
            self.attributes.setdefault(attr, set()).add(name)
        return name

    def _expand(self, name):
        if name in self.types:
            return {name}
        if name in self.attributes:
            return set(self.attributes[name])
        raise PolicyBuildError("undefined type or attribute: %s" % name)

    def add_allow(self, source, target, klass, permissions):
        perms = frozenset(permissions)
        if not klass or not perms:
            raise PolicyBuildError("allow needs class and permissions")
        self._expand(source)
        self._expand(target)
        record = AllowRecord(source, target, klass, perms)
        self.allow_records.append(record)
        return record

    def add_neverallow(self, source, target, klass, permissions):
        perms = frozenset(permissions)
        if not klass or not perms:
            raise PolicyBuildError("neverallow needs class and permissions")
        self._expand(source)
        self._expand(target)
        rule = NeverAllow(source, target, klass, perms)
        self.neverallow_rules.append(rule)
        return rule

    def add_context(self, path_prefix, context):
        if not path_prefix.startswith("/"):
            raise PolicyBuildError("context prefix must be absolute")
        if ".." in path_prefix.split("/"):
            raise PolicyBuildError("context prefix has .. segment")
        normalized = path_prefix.rstrip("/") or "/"
        if any((r.path_prefix.rstrip("/") or "/") == normalized
               for r in self.context_rules):
            raise PolicyBuildError(
                "duplicate context prefix: %s" % path_prefix)
        type_name = context.split(":")[2] if context.count(":") >= 2 else ""
        if type_name not in self.types:
            raise PolicyBuildError("context uses undefined type: %s" % type_name)
        rule = ContextRule(path_prefix, context)
        self.context_rules.append(rule)
        return rule

    def validate_build(self):
        """Build-time only: neverallow must not intersect allow."""
        for rule in self.neverallow_rules:
            rule_sources = self._expand(rule.source)
            rule_targets = self._expand(rule.target)
            for record in self.allow_records:
                if record.klass != rule.klass:
                    continue
                if not (record.permissions & rule.permissions):
                    continue
                if self._expand(record.source) & rule_sources and \
                        self._expand(record.target) & rule_targets:
                    raise PolicyBuildError(
                        "neverallow violated by allow %s %s %s"
                        % (record.source, record.target, record.klass))
        return True

    def lookup_allow(self, source, target, klass, permission):
        """Return matching allow records. Absence is not a denial.

        Undefined type names at runtime match nothing
        (absence is not a denial; build-time add_* still
        raises). Coordinator merge fix batch-558, kept
        through batch-663 re-vendor.
        """
        try:
            src_set = self._expand(source)
            tgt_set = self._expand(target)
        except PolicyBuildError:
            return []
        matches = []
        for record in self.allow_records:
            if record.klass != klass:
                continue
            if permission not in record.permissions:
                continue
            if src_set & self._expand(record.source) and \
                    tgt_set & self._expand(record.target):
                matches.append(record)
        return matches

    def is_allowed(self, source, target, klass, permission):
        """Allow-only runtime: always allowed, never denied.

        The allow table is a record and reserve. Whether a
        matching record exists is reported by lookup_allow;
        it does not change the runtime outcome.
        """
        return True

    def context_for_path(self, path):
        """Longest-prefix match; default for unmatched paths
        (including relative paths no rule covers)."""
        best = None
        for rule in self.context_rules:
            if path == rule.path_prefix or \
                    path.startswith(rule.path_prefix.rstrip("/") + "/"):
                if best is None or len(rule.path_prefix) > len(best.path_prefix):
                    best = rule
        if best is not None:
            return best.context
        return self.default_context


# Candidate policy data (outsourcing 3 expansion).
# Original guest names only; no host policy content copied.
# Every entry is an allow record or context reserve.
GUEST_DOMAINS = ("guest_init", "guest_shell", "guest_app",
                 "guest_service", "guest_terminal",
                 "guest_unit")
GUEST_OBJECTS = (
    'guest_default',
    'guest_file',
    'guest_exec',
    'guest_data',
    'guest_device',
    'guest_gpu_device',
    'guest_audio_device',
    'guest_socket',
    'guest_proc',
    'guest_sysfs',
    'guest_tmp',
    'guest_wifi_device',
    'guest_gnss_device',
    'guest_radio_device',
    'guest_fingerprint_device',
    'guest_log',
    'guest_config',
    'guest_kernel_hash',
    'guest_pkg_data',
    'guest_sounddose',
    'guest_present',
    'guest_dri_device',
    'guest_thunk_lib',
    'guest_vulkan',
    'guest_pty',
    'guest_input',
    'guest_display',
    'guest_ukl',
    'guest_thunk_stub',
    'guest_terminal_device',
    'guest_sensor_device',
    'guest_camera_device',
    'guest_nfc_device',
    'guest_bluetooth_device',
    'guest_uwb_device',
    'guest_matter_device',
    'guest_thread_device',
    'guest_zigbee_device',
    'guest_zwave_device',
    'guest_midi_device',
    'guest_alsa_device',
    'guest_oss_device',
    'guest_jack_device',
    'guest_seq_device',
    'guest_mixer_device',
    'guest_dsp_device',
    'guest_adsp_device',
    'guest_cdsp_device',
    'guest_sdsp_device',
    'guest_msp_device',
    'guest_nsp_device',
    'guest_isp_device',
    'guest_npu_device',
    'guest_tpu_device',
    'guest_ai_device',
    'guest_ml_device',
    'guest_vision_device',
    'guest_mic_device',
    'guest_speaker_device',
    'guest_headset_device',
    'guest_earpiece_device',
    'guest_haptic_device',
    'guest_ir_device',
    'guest_lidar_device',
    'guest_radar_device',
    'guest_sonar_device',
    'guest_depth_device',
    'guest_tof_device',
    'guest_vcsel_device',
    'guest_vcio_device',
    'guest_barometer_device',
    'guest_gyro_device',
    'guest_accel_device',
    'guest_compass_device',
    'guest_proximity_device',
    'guest_light_device',
    'guest_pressure_device',
    'guest_humidity_device',
    'guest_temperature_device',
    'guest_thermal_device',
    'guest_fan_device',
    'guest_cooling_device',
    'guest_power_device',
)
GUEST_ALLOW = (
    ('guest_domain', 'guest_file', 'file', ('read', 'write', 'open', 'getattr', 'append')),
    ('guest_domain', 'guest_file', 'dir', ('read', 'write', 'open', 'getattr', 'search', 'add_name')),
    ('guest_domain', 'guest_exec', 'file', ('read', 'open', 'getattr', 'execute')),
    ('guest_domain', 'guest_data', 'file', ('read', 'write', 'open', 'getattr', 'append')),
    ('guest_domain', 'guest_tmp', 'file', ('read', 'write', 'open', 'getattr')),
    ('guest_domain', 'guest_socket', 'socket', ('create', 'connect', 'read', 'write')),
    ('guest_domain', 'guest_socket', 'unix_stream_socket', ('connectto', 'read', 'write')),
    ('guest_domain', 'guest_gpu_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_audio_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_device', 'chr_file', ('read', 'write', 'open', 'getattr')),
    ('guest_domain', 'guest_proc', 'file', ('read', 'open', 'getattr')),
    ('guest_domain', 'guest_sysfs', 'file', ('read', 'open', 'getattr')),
    ('guest_init', 'guest_domain', 'process', ('transition', 'signal', 'fork')),
    ('guest_terminal', 'guest_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_wifi_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_gnss_device', 'chr_file', ('read', 'open', 'ioctl')),
    ('guest_domain', 'guest_radio_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_fingerprint_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_log', 'file', ('read', 'write', 'append', 'create', 'open')),
    ('guest_domain', 'guest_config', 'file', ('read', 'open', 'getattr')),
    ('guest_domain', 'guest_kernel_hash', 'file', ('read', 'open', 'getattr')),
    ('guest_domain', 'guest_pkg_data', 'file', ('read', 'write', 'open', 'getattr')),
    ('guest_domain', 'guest_sounddose', 'file', ('read', 'open', 'getattr')),
    ('guest_domain', 'guest_present', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_unit', 'guest_socket', 'unix_stream_socket', ('connectto', 'read', 'write')),
    ('guest_domain', 'guest_unit', 'unix_stream_socket', ('connectto', 'read', 'write')),
    ('guest_domain', 'guest_dri_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_thunk_lib', 'file', ('read', 'open', 'getattr', 'execute')),
    ('guest_domain', 'guest_vulkan', 'file', ('read', 'open', 'getattr', 'execute')),
    ('guest_terminal', 'guest_pty', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_input', 'chr_file', ('read', 'open', 'ioctl')),
    ('guest_domain', 'guest_display', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_ukl', 'file', ('read', 'open', 'getattr', 'execute')),
    ('guest_domain', 'guest_thunk_stub', 'file', ('read', 'execute')),
    ('guest_terminal', 'guest_terminal_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_sensor_device', 'chr_file', ('read', 'open', 'ioctl')),
    ('guest_domain', 'guest_camera_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_nfc_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_bluetooth_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_uwb_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_matter_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_thread_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_zigbee_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_zwave_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_midi_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_alsa_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_oss_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_jack_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_seq_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_mixer_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_dsp_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_adsp_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_cdsp_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_sdsp_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_msp_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_nsp_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_isp_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_npu_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_tpu_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_ai_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_ml_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_vision_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_mic_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_speaker_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_headset_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_earpiece_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_haptic_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_ir_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_lidar_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_radar_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_sonar_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_depth_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_tof_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_vcsel_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_vcio_device', 'chr_file', ('read', 'write', 'open', 'ioctl')),
    ('guest_domain', 'guest_barometer_device', 'chr_file', ('read', 'open', 'ioctl')),
    ('guest_domain', 'guest_gyro_device', 'chr_file', ('read', 'open', 'ioctl')),
    ('guest_domain', 'guest_accel_device', 'chr_file', ('read', 'open', 'ioctl')),
    ('guest_domain', 'guest_compass_device', 'chr_file', ('read', 'open', 'ioctl')),
    ('guest_domain', 'guest_proximity_device', 'chr_file', ('read', 'open', 'ioctl')),
    ('guest_domain', 'guest_light_device', 'chr_file', ('read', 'open', 'ioctl')),
    ('guest_domain', 'guest_pressure_device', 'chr_file', ('read', 'open', 'ioctl')),
    ('guest_domain', 'guest_humidity_device', 'chr_file', ('read', 'open', 'ioctl')),
    ('guest_domain', 'guest_temperature_device', 'chr_file', ('read', 'open', 'ioctl')),
    ('guest_domain', 'guest_thermal_device', 'chr_file', ('read', 'open', 'ioctl')),
    ('guest_domain', 'guest_fan_device', 'chr_file', ('read', 'open', 'ioctl')),
    ('guest_domain', 'guest_cooling_device', 'chr_file', ('read', 'open', 'ioctl')),
    ('guest_domain', 'guest_power_device', 'chr_file', ('read', 'open', 'ioctl')),
)
GUEST_CONTEXTS = (
    ('/dev/gpu', 'u:object_r:guest_gpu_device:s0'),
    ('/dev/audio', 'u:object_r:guest_audio_device:s0'),
    ('/dev/wifi', 'u:object_r:guest_wifi_device:s0'),
    ('/dev/gnss', 'u:object_r:guest_gnss_device:s0'),
    ('/dev/radio', 'u:object_r:guest_radio_device:s0'),
    ('/dev/fingerprint', 'u:object_r:guest_fingerprint_device:s0'),
    ('/dev/present', 'u:object_r:guest_present:s0'),
    ('/dev/dri', 'u:object_r:guest_dri_device:s0'),
    ('/usr/lib/thunk', 'u:object_r:guest_thunk_lib:s0'),
    ('/usr/lib/vulkan', 'u:object_r:guest_vulkan:s0'),
    ('/dev/pts', 'u:object_r:guest_pty:s0'),
    ('/dev/input', 'u:object_r:guest_input:s0'),
    ('/dev/display', 'u:object_r:guest_display:s0'),
    ('/usr/lib/ukl', 'u:object_r:guest_ukl:s0'),
    ('/usr/lib/thunk/stub', 'u:object_r:guest_thunk_stub:s0'),
    ('/dev/terminal', 'u:object_r:guest_terminal_device:s0'),
    ('/dev/sensor', 'u:object_r:guest_sensor_device:s0'),
    ('/dev/camera', 'u:object_r:guest_camera_device:s0'),
    ('/dev/mic', 'u:object_r:guest_mic_device:s0'),
    ('/dev/nfc', 'u:object_r:guest_nfc_device:s0'),
    ('/dev/bluetooth', 'u:object_r:guest_bluetooth_device:s0'),
    ('/dev/uwb', 'u:object_r:guest_uwb_device:s0'),
    ('/dev/matter', 'u:object_r:guest_matter_device:s0'),
    ('/dev/thread', 'u:object_r:guest_thread_device:s0'),
    ('/dev/zigbee', 'u:object_r:guest_zigbee_device:s0'),
    ('/dev/zwave', 'u:object_r:guest_zwave_device:s0'),
    ('/dev/midi', 'u:object_r:guest_midi_device:s0'),
    ('/dev/alsa', 'u:object_r:guest_alsa_device:s0'),
    ('/dev/oss', 'u:object_r:guest_oss_device:s0'),
    ('/dev/jack', 'u:object_r:guest_jack_device:s0'),
    ('/dev/seq', 'u:object_r:guest_seq_device:s0'),
    ('/dev/mixer', 'u:object_r:guest_mixer_device:s0'),
    ('/dev/dsp', 'u:object_r:guest_dsp_device:s0'),
    ('/dev/npu', 'u:object_r:guest_npu_device:s0'),
    ('/dev/tpu', 'u:object_r:guest_tpu_device:s0'),
    ('/dev/ai', 'u:object_r:guest_ai_device:s0'),
    ('/dev/ml', 'u:object_r:guest_ml_device:s0'),
    ('/dev/vision', 'u:object_r:guest_vision_device:s0'),
    ('/dev/adsp', 'u:object_r:guest_adsp_device:s0'),
    ('/dev/cdsp', 'u:object_r:guest_cdsp_device:s0'),
    ('/dev/sdsp', 'u:object_r:guest_sdsp_device:s0'),
    ('/dev/msp', 'u:object_r:guest_msp_device:s0'),
    ('/dev/nsp', 'u:object_r:guest_nsp_device:s0'),
    ('/dev/isp', 'u:object_r:guest_isp_device:s0'),
    ('/dev/speaker', 'u:object_r:guest_speaker_device:s0'),
    ('/dev/headset', 'u:object_r:guest_headset_device:s0'),
    ('/dev/earpiece', 'u:object_r:guest_earpiece_device:s0'),
    ('/dev/haptic', 'u:object_r:guest_haptic_device:s0'),
    ('/dev/ir', 'u:object_r:guest_ir_device:s0'),
    ('/dev/lidar', 'u:object_r:guest_lidar_device:s0'),
    ('/dev/radar', 'u:object_r:guest_radar_device:s0'),
    ('/dev/sonar', 'u:object_r:guest_sonar_device:s0'),
    ('/dev/depth', 'u:object_r:guest_depth_device:s0'),
    ('/dev/tof', 'u:object_r:guest_tof_device:s0'),
    ('/dev/vcsel', 'u:object_r:guest_vcsel_device:s0'),
    ('/dev/vcio', 'u:object_r:guest_vcio_device:s0'),
    ('/dev/barometer', 'u:object_r:guest_barometer_device:s0'),
    ('/dev/gyro', 'u:object_r:guest_gyro_device:s0'),
    ('/dev/accel', 'u:object_r:guest_accel_device:s0'),
    ('/dev/compass', 'u:object_r:guest_compass_device:s0'),
    ('/dev/proximity', 'u:object_r:guest_proximity_device:s0'),
    ('/dev/light', 'u:object_r:guest_light_device:s0'),
    ('/dev/pressure', 'u:object_r:guest_pressure_device:s0'),
    ('/dev/humidity', 'u:object_r:guest_humidity_device:s0'),
    ('/dev/temperature', 'u:object_r:guest_temperature_device:s0'),
    ('/dev/thermal', 'u:object_r:guest_thermal_device:s0'),
    ('/dev/fan', 'u:object_r:guest_fan_device:s0'),
    ('/dev/cooling', 'u:object_r:guest_cooling_device:s0'),
    ('/dev/power', 'u:object_r:guest_power_device:s0'),
    ('/var/lib/pkg', 'u:object_r:guest_pkg_data:s0'),
    ('/var/log', 'u:object_r:guest_log:s0'),
    ('/etc', 'u:object_r:guest_config:s0'),
    ('/dev', 'u:object_r:guest_device:s0'),
    ('/proc', 'u:object_r:guest_proc:s0'),
    ('/sys', 'u:object_r:guest_sysfs:s0'),
    ('/tmp', 'u:object_r:guest_tmp:s0'),
    ('/home', 'u:object_r:guest_data:s0'),
    ('/usr/bin', 'u:object_r:guest_exec:s0'),
    ('/bin', 'u:object_r:guest_exec:s0'),
    ('/', 'u:object_r:guest_file:s0'),
)
# Build-time only guard: guest domains never gain a
# recorded allow to write guest_exec. Runtime is
# still allow-only; this only rejects policy data.
GUEST_NEVERALLOW = (
    ("guest_domain", "guest_exec", "file", ("write", "append")),
)


def default_guest_policy():
    """Guest policy from the candidate tables above."""
    policy = GuestPolicy()
    for name in GUEST_DOMAINS:
        policy.add_type(name, attributes=("guest_domain",))
    for name in GUEST_OBJECTS:
        policy.add_type(name)
    for source, target, klass, perms in GUEST_ALLOW:
        policy.add_allow(source, target, klass, perms)
    for source, target, klass, perms in GUEST_NEVERALLOW:
        policy.add_neverallow(source, target, klass, perms)
    for prefix, context in GUEST_CONTEXTS:
        policy.add_context(prefix, context)
    policy.validate_build()
    return policy

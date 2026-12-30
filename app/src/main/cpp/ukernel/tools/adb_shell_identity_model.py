#!/usr/bin/env python3
"""ADB shell identity/authorization model for SeltranShell (clean-room).

Extracts the *capability shape* of ADB shell identity from public protocol
knowledge (AUTH token/signature/publickey, wireless pairing, TLS pinning,
shell uid/groups/caps/SELinux context) into an own implementation.
No AOSP code copied, no authorization bypass: unknown keys must go through
an explicit user prompt, pairing codes are one-time and expiring, revoked
keys/certs are rejected.  SELinux decisions are allow-only registrations.
Write/read/delete/rebuild retained everywhere.
"""
import base64, hashlib, hmac, json, os, secrets, time

class AdbAuthError(Exception):
    def __init__(self, code, msg=""):
        super().__init__(msg or code); self.code = code

def _sha(b): return hashlib.sha256(b).digest()
def _now(clock): return clock() if clock else time.time()

# ---------------------------------------------------------------- RSA keys
def _is_probable_prime(n, rounds=24):
    if n < 2: return False
    small = [2,3,5,7,11,13,17,19,23,29,31,37]
    for p in small:
        if n % p == 0: return n == p
    d, r = n - 1, 0
    while d % 2 == 0: d //= 2; r += 1
    for a in small[:rounds]:
        x = pow(a, d, n)
        if x in (1, n - 1): continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1: break
        else: return False
    return True

def _gen_prime(bits):
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(c): return c

class AdbKey:
    """Client identity key. Model size 1024-bit for gate speed; the
    production parameter is 2048 (same code path)."""
    def __init__(self, n, e, d=None, comment="seltranshell@ukernel"):
        self.n, self.e, self.d, self.comment = n, e, d, comment
    @classmethod
    def generate(cls, bits=1024, comment="seltranshell@ukernel"):
        if bits < 512 or bits % 2: raise AdbAuthError("EINVAL", "bad key size")
        e = 65537
        while True:
            p, q = _gen_prime(bits // 2), _gen_prime(bits // 2)
            if p == q: continue
            phi = (p - 1) * (q - 1)
            if phi % e == 0: continue
            return cls(p * q, e, pow(e, -1, phi), comment)
    def public_blob(self):
        raw = self.n.to_bytes((self.n.bit_length() + 7) // 8, "big")
        return base64.b64encode(b"UKADB1" + self.e.to_bytes(4, "big") + raw).decode()
    @classmethod
    def from_public_blob(cls, blob, comment=""):
        try: raw = base64.b64decode(blob, validate=True)
        except Exception: raise AdbAuthError("EINVAL", "bad public blob")
        if not raw.startswith(b"UKADB1") or len(raw) < 38:
            raise AdbAuthError("EINVAL", "bad public blob")
        e = int.from_bytes(raw[6:10], "big")
        n = int.from_bytes(raw[10:], "big")
        if e < 3 or e % 2 == 0 or n % 2 == 0:
            raise AdbAuthError("EINVAL", "bad public key numbers")
        return cls(n, e, None, comment)
    def fingerprint_md5(self):
        h = hashlib.md5(base64.b64decode(self.public_blob())).hexdigest()
        return ":".join(h[i:i+2] for i in range(0, len(h), 2))
    def fingerprint_sha256(self):
        return "SHA256:" + base64.b64encode(
            _sha(base64.b64decode(self.public_blob()))).decode().rstrip("=")
    def sign_token(self, token):
        if self.d is None: raise AdbAuthError("EPERM", "no private key")
        if not isinstance(token, (bytes, bytearray)) or not token:
            raise AdbAuthError("EINVAL", "empty AUTH token")
        m = int.from_bytes(_sha(b"uk-adb-auth\x00" + bytes(token)), "big")
        return pow(m, self.d, self.n).to_bytes((self.n.bit_length() + 7) // 8, "big")
    def verify_token(self, token, sig):
        try: s = int.from_bytes(sig, "big")
        except Exception: return False
        if s >= self.n: return False
        m = int.from_bytes(_sha(b"uk-adb-auth\x00" + bytes(token)), "big")
        return pow(s, self.e, self.n) == m
    def to_private_dict(self):
        if self.d is None: raise AdbAuthError("EPERM", "no private key")
        return {"kind": "uk-adb-key", "version": 1, "n": str(self.n),
                "e": self.e, "d": str(self.d), "comment": self.comment}
    @classmethod
    def from_private_dict(cls, obj):
        if not isinstance(obj, dict) or obj.get("kind") != "uk-adb-key":
            raise AdbAuthError("EINVAL", "not a uk-adb-key")
        return cls(int(obj["n"]), int(obj["e"]), int(obj["d"]),
                   obj.get("comment", ""))

# ------------------------------------------------------------ key storage
def _atomic_write(path, data, mode=0o600):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f: f.write(data)
    os.chmod(tmp, mode); os.replace(tmp, path)

def save_key(path, key, passphrase=None):
    """Write private key (0600) + .pub sidecar; optional passphrase wrap."""
    plain = json.dumps(key.to_private_dict()).encode()
    if passphrase:
        salt = secrets.token_bytes(16)
        wrap = hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, 60000, 32)
        stream = b"".join(_sha(wrap + i.to_bytes(4, "big"))
                           for i in range((len(plain) + 31) // 32))
        body = bytes(a ^ b for a, b in zip(plain, stream))
        obj = {"kind": "uk-adb-key-enc", "salt": base64.b64encode(salt).decode(),
               "mac": hmac.new(wrap, body, hashlib.sha256).hexdigest(),
               "body": base64.b64encode(body).decode()}
        data = json.dumps(obj).encode()
    else:
        data = plain
    _atomic_write(path, data, 0o600)
    _atomic_write(path + ".pub",
                  (key.public_blob() + " " + key.comment + "\n").encode(), 0o644)
    return path

def load_key(path, passphrase=None):
    with open(path, "rb") as f: data = f.read()
    obj = json.loads(data)
    if obj.get("kind") == "uk-adb-key-enc":
        if not passphrase: raise AdbAuthError("EACCES", "passphrase required")
        salt = base64.b64decode(obj["salt"]); body = base64.b64decode(obj["body"])
        wrap = hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, 60000, 32)
        if not hmac.compare_digest(
                hmac.new(wrap, body, hashlib.sha256).hexdigest(), obj["mac"]):
            raise AdbAuthError("EACCES", "bad passphrase")
        stream = b"".join(_sha(wrap + i.to_bytes(4, "big"))
                           for i in range((len(body) + 31) // 32))
        obj = json.loads(bytes(a ^ b for a, b in zip(body, stream)))
    return AdbKey.from_private_dict(obj)

def delete_key(path):
    removed = []
    for p in (path, path + ".pub"):
        if os.path.exists(p): os.remove(p); removed.append(p)
    return removed

# ------------------------------------------------------------- trust list
class TrustStore:
    """Server-side trusted client keys (adb_keys equivalent) + revocation."""
    def __init__(self, clock=None):
        self.clock = clock; self.keys = {}; self.revoked = set()
        self.audit = []
    def _log(self, event, fp, detail=""):
        self.audit.append({"t": _now(self.clock), "event": event,
                           "fingerprint": fp, "detail": detail})
    def trust(self, key, label="", expires_in=None):
        fp = key.fingerprint_sha256()
        if fp in self.revoked:
            raise AdbAuthError("EPERM", "revoked key cannot be re-trusted silently")
        self.keys[fp] = {"blob": key.public_blob(), "label": label or key.comment,
                         "added": _now(self.clock),
                         "expires": (_now(self.clock) + expires_in) if expires_in else None,
                         "uses": 0}
        self._log("trust", fp, label); return fp
    def revoke(self, fp):
        self.keys.pop(fp, None); self.revoked.add(fp); self._log("revoke", fp)
    def unrevoke(self, fp):
        self.revoked.discard(fp); self._log("unrevoke", fp)
    def lookup(self, fp):
        if fp in self.revoked: return None
        rec = self.keys.get(fp)
        if rec and rec["expires"] is not None and _now(self.clock) > rec["expires"]:
            self._log("expired", fp); del self.keys[fp]; return None
        return rec
    def list(self):
        return [dict(fp=fp, **{k: v for k, v in r.items() if k != "blob"})
                for fp, r in sorted(self.keys.items())]
    def save(self, path):
        obj = {"keys": self.keys, "revoked": sorted(self.revoked)}
        _atomic_write(path, json.dumps(obj).encode(), 0o600); return path
    @classmethod
    def load(cls, path, clock=None):
        with open(path, "rb") as f: obj = json.loads(f.read())
        s = cls(clock); s.keys = obj.get("keys", {})
        s.revoked = set(obj.get("revoked", [])); return s
    def delete_all(self, path=None):
        self.keys.clear()
        if path and os.path.exists(path): os.remove(path)

# ------------------------------------------------------ AUTH session flow
class AuthSession:
    """CNXN -> AUTH(token) -> signature | publickey+prompt -> authorized.
    Unknown keys never authorize without an explicit prompt decision."""
    def __init__(self, trust, prompt=None, clock=None, max_attempts=3,
                 limiter=None):
        self.trust, self.prompt, self.clock = trust, prompt, clock
        self.state = "new"; self.token = None; self.attempts = 0
        self.max_attempts = max_attempts; self.identity = None
        self.pending_key = None
        self.limiter = limiter; self._cur_fp = None  # phase2
    def connect(self, banner="host::features=shell_v2,cmd"):
        if self.state != "new": raise AdbAuthError("EBUSY", "already connected")
        self.banner = banner; self.state = "auth"
        self.token = secrets.token_bytes(20)
        return {"type": "AUTH", "arg": "token", "token": self.token}
    def _fail(self, why):
        if self.limiter is not None and self._cur_fp:  # phase2
            self.limiter.record_failure(self._cur_fp)
        self.attempts += 1
        if self.attempts >= self.max_attempts:
            self.state = "closed"; raise AdbAuthError("EACCES", "auth lockout: " + why)
        self.token = secrets.token_bytes(20)
        raise AdbAuthError("EACCES", why)
    def answer_signature(self, key, sig):
        if self.state != "auth": raise AdbAuthError("EINVAL", "not in auth")
        fp = key.fingerprint_sha256(); self._cur_fp = fp  # phase2
        if self.limiter is not None and self.limiter.locked(fp):
            raise AdbAuthError("EACCES", "auth rate-limited for key")
        rec = self.trust.lookup(fp)
        if rec is None: self._fail("untrusted key signature")
        if not key.verify_token(self.token, sig): self._fail("bad signature")
        if self.limiter is not None: self.limiter.record_success(fp)
        rec["uses"] += 1; self.state = "authorized"
        self.identity = shell_identity(channel="adb", key_fp=fp)
        self.trust._log("auth-signature", fp)
        return {"type": "CNXN", "identity": self.identity}
    def answer_publickey(self, key):
        """Unknown key: ask the user. prompt(key)->'always'|'once'|'deny'."""
        if self.state != "auth": raise AdbAuthError("EINVAL", "not in auth")
        fp = key.fingerprint_sha256(); self._cur_fp = fp  # phase2
        if self.limiter is not None and self.limiter.locked(fp):
            raise AdbAuthError("EACCES", "auth rate-limited for key")
        if fp in self.trust.revoked: self._fail("revoked key")
        if self.trust.lookup(fp) is not None:
            self.state = "auth"; return {"type": "AUTH", "arg": "token",
                                          "token": self.token}
        decision = self.prompt(key) if self.prompt else "deny"
        if decision == "always":
            self.trust.trust(key)
        elif decision != "once":
            self.trust._log("prompt-deny", fp); self._fail("user denied key")
        self.pending_key = key; self.state = "auth"
        self.token = secrets.token_bytes(20)
        return {"type": "AUTH", "arg": "token", "token": self.token,
                "decision": decision}
    def answer_pending_signature(self, sig):
        if self.pending_key is None: raise AdbAuthError("EINVAL", "no pending key")
        key, self.pending_key = self.pending_key, None
        self._cur_fp = key.fingerprint_sha256()  # phase2
        if not key.verify_token(self.token, sig): self._fail("bad signature")
        fp = key.fingerprint_sha256()
        if self.limiter is not None: self.limiter.record_success(fp)
        rec = self.trust.lookup(fp)
        if rec: rec["uses"] += 1
        self.state = "authorized"
        self.identity = shell_identity(channel="adb", key_fp=fp)
        self.trust._log("auth-publickey", fp)
        return {"type": "CNXN", "identity": self.identity}

# ------------------------------------------------- pairing code / QR / TLS
class Pairing:
    """Wireless-debugging pairing: 6-digit code or QR payload, one-time,
    expiring, attempt-limited. Success exchanges trust both ways."""
    def __init__(self, trust, clock=None, ttl=120, max_attempts=3):
        self.trust, self.clock, self.ttl = trust, clock, ttl
        self.max_attempts = max_attempts; self.attempts = 0
        self.code = "%06d" % secrets.randbelow(1000000)
        self.service = "ukernel-" + secrets.token_hex(3)
        self.expires = _now(clock) + ttl; self.done = False
    def qr_payload(self):
        return "WIFI:T:ADB;S:%s;P:%s;;" % (self.service, self.code)
    @staticmethod
    def parse_qr(payload):
        if not isinstance(payload, str) or not payload.startswith("WIFI:T:ADB;"):
            raise AdbAuthError("EINVAL", "not an ADB pairing QR")
        fields = {}
        for part in payload[len("WIFI:"):].rstrip(";").split(";"):
            if ":" in part:
                k, v = part.split(":", 1); fields[k] = v
        if fields.get("T") != "ADB" or not fields.get("S") or \
                not (fields.get("P", "").isdigit() and len(fields["P"]) == 6):
            raise AdbAuthError("EINVAL", "bad pairing QR fields")
        return fields["S"], fields["P"]
    def attempt(self, code, client_key, service=None):
        if self.done: raise AdbAuthError("EPERM", "pairing code already used")
        if _now(self.clock) > self.expires:
            raise AdbAuthError("ETIMEDOUT", "pairing code expired")
        if service is not None and service != self.service:
            raise AdbAuthError("EINVAL", "pairing service mismatch")
        if not hmac.compare_digest(str(code), self.code):
            self.attempts += 1
            if self.attempts >= self.max_attempts:
                self.done = True
                raise AdbAuthError("EACCES", "pairing locked after bad codes")
            raise AdbAuthError("EACCES", "bad pairing code")
        self.done = True
        fp = self.trust.trust(client_key, label="paired:" + self.service)
        return {"paired": True, "fingerprint": fp, "service": self.service}

class TlsPin:
    """Wireless TLS peer certificate pinning (fingerprint + expiry + revoke)."""
    def __init__(self, clock=None):
        self.clock = clock; self.pins = {}; self.revoked = set()
    @staticmethod
    def cert_fingerprint(cert_der):
        return "SHA256:" + base64.b64encode(_sha(cert_der)).decode().rstrip("=")
    def pin(self, name, cert_der, expires=None):
        fp = self.cert_fingerprint(cert_der)
        if fp in self.revoked: raise AdbAuthError("EPERM", "revoked cert")
        self.pins[name] = {"fp": fp, "expires": expires}; return fp
    def verify(self, name, cert_der):
        rec = self.pins.get(name)
        if rec is None: raise AdbAuthError("EACCES", "no pinned cert for peer")
        fp = self.cert_fingerprint(cert_der)
        if fp in self.revoked: raise AdbAuthError("EACCES", "revoked cert")
        if not hmac.compare_digest(fp, rec["fp"]):
            raise AdbAuthError("EACCES", "TLS fingerprint mismatch")
        if rec["expires"] is not None and _now(self.clock) > rec["expires"]:
            raise AdbAuthError("ETIMEDOUT", "pinned cert expired")
        return True
    def revoke(self, cert_der):
        fp = self.cert_fingerprint(cert_der); self.revoked.add(fp)
        for name in [n for n, r in self.pins.items() if r["fp"] == fp]:
            del self.pins[name]
        return fp

# ---------------------------------------------------------- shell identity
SHELL_GROUPS = [2000, 1004, 1007, 1011, 1015, 1028, 1032, 1065, 1077,
                1078, 1079, 3001, 3002, 3003, 3006, 3009, 3011]
GROUP_NAMES = {2000: "shell", 1004: "input", 1007: "log", 1011: "adb",
               1015: "sdcard_rw", 1028: "sdcard_r", 1032: "sdcard_all",
               1065: "reserved_disk", 1077: "external_storage",
               1078: "ext_data_rw", 1079: "ext_obb_rw", 3001: "net_bt_admin",
               3002: "net_bt", 3003: "inet", 3006: "net_bw_stats",
               3009: "readproc", 3011: "uhid"}
CAP_NAMES = {0: "CHOWN", 1: "DAC_OVERRIDE", 2: "DAC_READ_SEARCH",
             3: "FOWNER", 4: "FSETID", 5: "KILL", 6: "SETGID", 7: "SETUID",
             8: "SETPCAP", 10: "NET_BIND_SERVICE", 13: "NET_RAW",
             18: "SYS_CHROOT", 21: "SYS_ADMIN", 27: "MKNOD",
             31: "AUDIT_CONTROL", 37: "AUDIT_READ"}
SHELL_CAPS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 13, 18, 27, 31, 37]

def shell_identity(channel="adb", key_fp=None, root=False, app_uid=None):
    """The identity a shell session runs as. Host shell != guest root."""
    if root:
        return {"uid": 0, "gid": 0, "groups": [0], "group_names": ["root"],
                "caps_effective": sorted(CAP_NAMES), "caps_permitted": sorted(CAP_NAMES),
                "selinux": "u:r:su:s0", "channel": channel, "key_fp": key_fp,
                "kind": "host-root"}
    if app_uid is not None:
        return {"uid": app_uid, "gid": app_uid, "groups": [app_uid, 3003],
                "group_names": ["app", "inet"], "caps_effective": [],
                "caps_permitted": [], "selinux": "u:r:untrusted_app:s0:c512,c768",
                "channel": channel, "key_fp": key_fp, "kind": "app"}
    return {"uid": 2000, "gid": 2000, "groups": list(SHELL_GROUPS),
            "group_names": [GROUP_NAMES[g] for g in SHELL_GROUPS],
            "caps_effective": list(SHELL_CAPS), "caps_permitted": list(SHELL_CAPS),
            "selinux": "u:r:shell:s0", "channel": channel, "key_fp": key_fp,
            "kind": "shell"}

def guest_root_identity():
    """ukernel guest uid0: inside the guest only, never host root."""
    return {"uid": 0, "gid": 0, "groups": [0], "group_names": ["root"],
            "caps_effective": sorted(CAP_NAMES), "caps_permitted": sorted(CAP_NAMES),
            "selinux": "u:r:su:s0", "channel": "ukernel-guest",
            "key_fp": None, "kind": "guest-root", "host_root": False}

# ------------------------------------------------------- request authorize
# operation -> (min identity kind, prompt class)
OPERATIONS = {
    "shell.exec": ("shell", "session"), "shell.pty": ("shell", "session"),
    "file.push": ("shell", "session"), "file.pull": ("shell", "session"),
    "file.sync-delete": ("shell", "dangerous"),
    "pm.install": ("shell", "dangerous"), "pm.uninstall": ("shell", "dangerous"),
    "pm.grant-development": ("shell", "dangerous"),
    "pm.grant-signature": ("root", "dangerous"),
    "settings.write": ("shell", "dangerous"),
    "input.inject": ("shell", "dangerous"),
    "log.read": ("shell", "session"), "bugreport": ("shell", "dangerous"),
    "forward.tcp": ("shell", "session"), "reverse.tcp": ("shell", "session"),
    "jdwp.attach": ("shell", "dangerous"), "jdwp.attach-debuggable-only": ("app", "session"),
    "reboot": ("shell", "dangerous"), "reboot.bootloader": ("shell", "dangerous"),
    "root.restart-adbd": ("root", "dangerous"),
    "sideload": ("root", "dangerous"), "verity.disable": ("root", "dangerous"),
    # phase3: multi-user + AppOps request surface
    "appops.set": ("shell", "dangerous"),
    "user.switch": ("shell", "dangerous"),
    "user.create": ("shell", "dangerous"),
    "user.remove": ("shell", "dangerous"),
    # phase4: user lock state request surface
    "user.lock": ("shell", "dangerous"),
    "user.unlock": ("shell", "dangerous"),
}
_KIND_RANK = {"app": 0, "shell": 1, "guest-root": 1, "host-root": 2, "root": 2}

class Authorizer:
    """Per-request authorization on top of an authenticated identity.
    Dangerous ops need a prompt decision unless remembered; every decision
    is audited; SELinux registration is allow-only (granted=1)."""
    def __init__(self, prompt=None, clock=None, user_registry=None):
        self.prompt, self.clock = prompt, clock
        self.remembered = {}; self.audit = []
        self.user_registry = user_registry  # phase5: lock-aware authorizer
    def bind_user_registry(self, registry):
        """Phase5: bind (or with None, unbind) the user registry so the
        authorizer itself refuses locked-user identities live, instead
        of only authorize_for_user knowing about the lock."""
        self.user_registry = registry; return True
    def _log(self, identity, op, granted, why):
        self.audit.append({"t": _now(self.clock), "op": op,
                           "kind": identity.get("kind"), "uid": identity.get("uid"),
                           "key_fp": identity.get("key_fp"),
                           "granted": granted, "why": why,
                           "selinux": identity.get("selinux"),
                           "selinux_granted": 1})
    def authorize(self, identity, op, remember_ttl=None):
        if op not in OPERATIONS:
            self._log(identity, op, False, "unknown-op")
            raise AdbAuthError("EINVAL", "unknown operation " + op)
        if identity_expired(identity, self.clock):  # phase2
            self._log(identity, op, False, "elevation-expired")
            raise AdbAuthError("EPERM", "temporary elevation expired")
        if self.user_registry is not None \
                and op not in ("user.switch", "user.unlock"):  # phase5
            # live lock check: locking after issuance takes effect, a
            # remembered dangerous decision never bypasses it, and an
            # identity from an unknown user fails closed.
            own = identity.get("user_id",
                               user_id_of(identity.get("uid", 0)))
            try:
                locked = self.user_registry.is_locked(own)
            except AdbAuthError:
                self._log(identity, op, False, "unknown-user")
                raise AdbAuthError("EACCES", "identity user unknown")
            if locked:
                self._log(identity, op, False, "user-locked")
                raise AdbAuthError(
                    "EACCES", "identity user locked, CE unavailable")
        need, klass = OPERATIONS[op]
        if _KIND_RANK.get(identity.get("kind"), -1) < _KIND_RANK[need]:
            self._log(identity, op, False, "identity-too-weak")
            raise AdbAuthError("EPERM", "%s needs %s identity" % (op, need))
        if identity.get("kind") == "guest-root" and need == "root":
            self._log(identity, op, False, "guest-root-is-not-host-root")
            raise AdbAuthError("EPERM", "guest root is not host root")
        if klass == "dangerous":
            key = (identity.get("key_fp"), op)
            rec = self.remembered.get(key)
            if rec:  # phase2: True (legacy, no expiry) or {"expires": t|None}
                exp = rec.get("expires") if isinstance(rec, dict) else None
                if exp is None or _now(self.clock) <= exp:
                    self._log(identity, op, True, "remembered"); return True
                del self.remembered[key]
            decision = self.prompt(identity, op) if self.prompt else "deny"
            if decision == "always":
                self.remembered[key] = {"expires": (
                    _now(self.clock) + remember_ttl) if remember_ttl else None}
            elif decision != "once":
                self._log(identity, op, False, "prompt-deny")
                raise AdbAuthError("EACCES", "user denied " + op)
        self._log(identity, op, True, klass); return True
    def forget(self, key_fp=None, op=None):
        for k in [k for k in self.remembered
                  if (key_fp is None or k[0] == key_fp) and (op is None or k[1] == op)]:
            del self.remembered[k]

    # ---- phase2: remembered-decision persistence (write/read/delete)
    def save_remembered(self, path):
        rows = [{"key_fp": k[0], "op": k[1],
                 "expires": (v.get("expires") if isinstance(v, dict) else None)}
                for k, v in sorted(self.remembered.items(),
                                   key=lambda kv: (str(kv[0][0]), kv[0][1]))]
        _atomic_write(path, json.dumps({"remembered": rows}).encode(), 0o600)
        return path
    def load_remembered(self, path):
        with open(path, "rb") as f: obj = json.loads(f.read())
        loaded = {}
        for row in obj.get("remembered", []):
            if row.get("op") not in OPERATIONS:
                raise AdbAuthError("EINVAL", "remembered unknown op")
            loaded[(row.get("key_fp"), row["op"])] = {"expires": row.get("expires")}
        self.remembered = loaded; return len(loaded)
    def delete_remembered(self, path=None):
        self.remembered.clear()
        if path and os.path.exists(path): os.remove(path)

# ------------------------------------------------------------ phase2 below
def identity_expired(identity, clock=None):
    """True only for a temporary-elevation identity past its expiry."""
    exp = identity.get("elevation_expires") if isinstance(identity, dict) else None
    return exp is not None and _now(clock) > exp

class AuthRateLimiter:
    """Cross-session failure limiting per key fingerprint: sliding window,
    lockout with exponential backoff, success resets the backoff ladder.
    A locked key is rejected before signature checking (no oracle)."""
    def __init__(self, clock=None, max_failures=3, window=300,
                 base_lockout=30, max_lockout=900):
        self.clock = clock; self.max_failures = max_failures
        self.window = window; self.base_lockout = base_lockout
        self.max_lockout = max_lockout; self.state = {}
    def _rec(self, fp):
        return self.state.setdefault(fp, {"failures": [], "lockouts": 0,
                                          "locked_until": 0})
    def locked(self, fp):
        rec = self.state.get(fp)
        if not rec: return 0
        return max(0, rec["locked_until"] - _now(self.clock))
    def record_failure(self, fp):
        rec = self._rec(fp); now = _now(self.clock)
        rec["failures"] = [t for t in rec["failures"]
                           if now - t <= self.window] + [now]
        if len(rec["failures"]) >= self.max_failures:
            rec["lockouts"] += 1
            span = min(self.max_lockout,
                       self.base_lockout * (2 ** (rec["lockouts"] - 1)))
            rec["locked_until"] = now + span; rec["failures"] = []
            return rec["locked_until"]
        return None
    def record_success(self, fp):
        rec = self.state.get(fp)
        if rec and not self.locked(fp):
            rec["failures"] = []; rec["lockouts"] = 0
    def status(self, fp):
        rec = self.state.get(fp) or {"failures": [], "lockouts": 0,
                                      "locked_until": 0}
        return {"failures": len(rec["failures"]), "lockouts": rec["lockouts"],
                "locked_for": self.locked(fp)}

class SessionRegistry:
    """Scoped, expiring, revocable session credentials issued on top of an
    authenticated identity. Only the token hash is stored/persisted; a
    session can never hold scopes its identity is too weak for, and guest
    root can never hold host-root scopes."""
    def __init__(self, clock=None):
        self.clock = clock; self.sessions = {}
    @staticmethod
    def _hash(token): return hashlib.sha256(str(token).encode()).hexdigest()
    def issue(self, identity, scopes=None, ttl=3600):
        if not isinstance(ttl, (int, float)) or ttl <= 0:
            raise AdbAuthError("EINVAL", "bad session ttl")
        if identity_expired(identity, self.clock):
            raise AdbAuthError("EPERM", "temporary elevation expired")
        if scopes is None:
            scopes = [op for op, (need, _) in OPERATIONS.items()
                      if _KIND_RANK.get(identity.get("kind"), -1) >= _KIND_RANK[need]
                      and not (identity.get("kind") == "guest-root"
                               and need == "root")]
        for op in scopes:
            if op not in OPERATIONS:
                raise AdbAuthError("EINVAL", "unknown scope " + str(op))
            need = OPERATIONS[op][0]
            if _KIND_RANK.get(identity.get("kind"), -1) < _KIND_RANK[need] or \
                    (identity.get("kind") == "guest-root" and need == "root"):
                raise AdbAuthError("EPERM", "scope %s exceeds identity" % op)
        token = secrets.token_urlsafe(32)
        now = _now(self.clock)
        self.sessions[self._hash(token)] = {
            "identity": {k: identity.get(k) for k in
                         ("uid", "gid", "kind", "channel", "key_fp", "selinux")},
            "scopes": sorted(set(scopes)), "issued": now,
            "expires": now + ttl, "revoked": False, "uses": 0}
        return token
    def _lookup(self, token):
        rec = self.sessions.get(self._hash(token))
        if rec is None: raise AdbAuthError("EACCES", "unknown session token")
        if rec["revoked"]: raise AdbAuthError("EACCES", "session revoked")
        if _now(self.clock) > rec["expires"]:
            raise AdbAuthError("ETIMEDOUT", "session expired")
        return rec
    def validate(self, token, op=None):
        rec = self._lookup(token)
        if op is not None:
            if op not in OPERATIONS:
                raise AdbAuthError("EINVAL", "unknown operation " + op)
            if op not in rec["scopes"]:
                raise AdbAuthError("EPERM", "session scope lacks " + op)
        rec["uses"] += 1
        return dict(rec["identity"])
    def renew(self, token, ttl):
        if not isinstance(ttl, (int, float)) or ttl <= 0:
            raise AdbAuthError("EINVAL", "bad session ttl")
        rec = self._lookup(token)  # expired sessions cannot renew
        rec["expires"] = _now(self.clock) + ttl
        return rec["expires"]
    def revoke(self, token):
        rec = self.sessions.get(self._hash(token))
        if rec is None or rec["revoked"]: return False
        rec["revoked"] = True; return True
    def revoke_key(self, key_fp):
        n = 0
        for rec in self.sessions.values():
            if rec["identity"].get("key_fp") == key_fp and not rec["revoked"]:
                rec["revoked"] = True; n += 1
        return n
    def list_sessions(self):
        return [{"id": h[:8], "kind": r["identity"].get("kind"),
                 "uid": r["identity"].get("uid"),
                 "key_fp": r["identity"].get("key_fp"),
                 "scopes": list(r["scopes"]), "expires": r["expires"],
                 "revoked": r["revoked"], "uses": r["uses"]}
                for h, r in sorted(self.sessions.items())]
    def save(self, path):
        _atomic_write(path, json.dumps({"sessions": self.sessions}).encode(),
                      0o600)
        return path
    @classmethod
    def load(cls, path, clock=None):
        with open(path, "rb") as f: obj = json.loads(f.read())
        reg = cls(clock); reg.sessions = obj.get("sessions", {}); return reg
    def delete_all(self, path=None):
        self.sessions.clear()
        if path and os.path.exists(path): os.remove(path)

def rotate_trusted_key(trust, old_fp, new_key, challenge, old_proof, new_proof):
    """Rotate a trusted key: old key authorizes, new key proves possession,
    label/uses/expiry carry over, old fingerprint is revoked (no reuse)."""
    rec = trust.lookup(old_fp)
    if rec is None:
        raise AdbAuthError("EACCES", "old key not trusted")
    new_fp = new_key.fingerprint_sha256()
    if new_fp == old_fp:
        raise AdbAuthError("EINVAL", "rotation to same key")
    if new_fp in trust.revoked:
        raise AdbAuthError("EPERM", "new key is revoked")
    old_pub = AdbKey.from_public_blob(rec["blob"])
    if not old_pub.verify_token(challenge, old_proof):
        raise AdbAuthError("EACCES", "old-key rotation proof invalid")
    if not new_key.verify_token(challenge, new_proof):
        raise AdbAuthError("EACCES", "new-key possession proof invalid")
    remaining = None
    if rec["expires"] is not None:
        remaining = rec["expires"] - _now(trust.clock)
        if remaining <= 0:
            raise AdbAuthError("ETIMEDOUT", "old key already expired")
    label, uses = rec["label"], rec["uses"]
    trust.trust(new_key, label=label, expires_in=remaining)
    trust.keys[new_fp]["uses"] = uses
    trust.revoke(old_fp)
    trust._log("rotate", new_fp, "from " + old_fp)
    return new_fp

def request_elevation(identity, debuggable=False, prompt=None, ttl=300,
                      clock=None):
    """adb root equivalent: shell identity only, debuggable build only,
    explicit prompt, short-lived. Production/app/guest-root reject loudly;
    guest root is never elevated into host root."""
    if identity.get("kind") != "shell":
        raise AdbAuthError("EPERM", "only shell identity may request elevation")
    if not debuggable:
        raise AdbAuthError("EPERM", "elevation requires a debuggable build")
    if not isinstance(ttl, (int, float)) or ttl < 1 or ttl > 3600:
        raise AdbAuthError("EINVAL", "elevation ttl out of range")
    decision = prompt(identity, "root.restart-adbd") if prompt else "deny"
    if decision not in ("once", "always"):
        raise AdbAuthError("EACCES", "user denied elevation")
    root = shell_identity(channel=identity.get("channel", "adb"),
                          key_fp=identity.get("key_fp"), root=True)
    root["elevated_from"] = "shell"; root["debuggable"] = True
    root["elevation_expires"] = _now(clock) + ttl
    return root

def drop_elevation(identity):
    if identity.get("elevated_from") != "shell":
        raise AdbAuthError("EINVAL", "identity is not an elevated shell")
    return shell_identity(channel=identity.get("channel", "adb"),
                          key_fp=identity.get("key_fp"))

# Permission classes: development = shell-grantable (pm grant), signature =
# host-root only in this model, runtime/normal recorded the same way.
PERMISSIONS = {
    "android.permission.WRITE_SECURE_SETTINGS": "development",
    "android.permission.READ_LOGS": "development",
    "android.permission.DUMP": "development",
    "android.permission.SET_ANIMATION_SCALE": "development",
    "android.permission.INSTALL_PACKAGES": "signature",
    "android.permission.GRANT_RUNTIME_PERMISSIONS": "signature",
    "android.permission.MANAGE_USERS": "signature",
    "android.permission.CAMERA": "runtime",
    "android.permission.RECORD_AUDIO": "runtime",
    "android.permission.INTERNET": "normal",
}

class PermissionStore:
    """pm grant/revoke equivalent: grants go through the Authorizer
    (development via pm.grant-development, signature via
    pm.grant-signature), are audited there, persist and truly delete."""
    def __init__(self, clock=None):
        self.clock = clock; self.grants = {}; self.audit = []
        self.user_grants = {}  # phase3: "user:package" -> {perm: rec}
    def grant(self, authorizer, identity, package, perm):
        if perm not in PERMISSIONS:
            raise AdbAuthError("EINVAL", "unknown permission " + str(perm))
        if not package or any(c.isspace() for c in package) or "." not in package:
            raise AdbAuthError("EINVAL", "bad package name")
        op = ("pm.grant-signature" if PERMISSIONS[perm] == "signature"
              else "pm.grant-development")
        authorizer.authorize(identity, op)
        self.grants.setdefault(package, {})[perm] = {
            "class": PERMISSIONS[perm], "granted_by": identity.get("kind"),
            "key_fp": identity.get("key_fp"), "t": _now(self.clock)}
        self.audit.append({"event": "grant", "package": package, "perm": perm,
                           "selinux_granted": 1})
        return True
    def check(self, package, perm):
        return perm in self.grants.get(package, {})
    def revoke(self, package, perm):
        if not self.check(package, perm): return False
        del self.grants[package][perm]
        if not self.grants[package]: del self.grants[package]
        self.audit.append({"event": "revoke", "package": package,
                           "perm": perm, "selinux_granted": 1})
        return True
    def list(self, package=None):
        if package is not None:
            return sorted(self.grants.get(package, {}))
        return {p: sorted(v) for p, v in sorted(self.grants.items())}
    # ---- phase3: per-user grants, isolated from owner-user grants
    def grant_for_user(self, authorizer, identity, package, perm, user=0):
        if not isinstance(user, int) or user < 0:
            raise AdbAuthError("EINVAL", "bad user id")
        if perm not in PERMISSIONS:
            raise AdbAuthError("EINVAL", "unknown permission " + str(perm))
        if not package or any(c.isspace() for c in package) or "." not in package:
            raise AdbAuthError("EINVAL", "bad package name")
        op = ("pm.grant-signature" if PERMISSIONS[perm] == "signature"
              else "pm.grant-development")
        authorizer.authorize(identity, op)
        key = "%d:%s" % (user, package)
        self.user_grants.setdefault(key, {})[perm] = {
            "class": PERMISSIONS[perm], "granted_by": identity.get("kind"),
            "key_fp": identity.get("key_fp"), "t": _now(self.clock),
            "user": user}
        self.audit.append({"event": "grant", "package": package, "perm": perm,
                           "user": user, "selinux_granted": 1})
        return True
    def check_for_user(self, package, perm, user=0):
        return perm in self.user_grants.get("%d:%s" % (user, package), {})
    def revoke_for_user(self, package, perm, user=0):
        key = "%d:%s" % (user, package)
        if perm not in self.user_grants.get(key, {}): return False
        del self.user_grants[key][perm]
        if not self.user_grants[key]: del self.user_grants[key]
        self.audit.append({"event": "revoke", "package": package,
                           "perm": perm, "user": user, "selinux_granted": 1})
        return True
    def save(self, path):
        _atomic_write(path, json.dumps(
            {"grants": self.grants, "user_grants": self.user_grants}).encode(),
            0o600)
        return path
    @classmethod
    def load(cls, path, clock=None):
        with open(path, "rb") as f: obj = json.loads(f.read())
        store = cls(clock); store.grants = obj.get("grants", {})
        store.user_grants = obj.get("user_grants", {}); return store
    def delete_all(self, path=None):
        self.grants.clear(); self.user_grants.clear()
        if path and os.path.exists(path): os.remove(path)

# ------------------------------------------------------------ phase3 below
# Multi-user identity (UserHandle encoding) + AppOps. Clean-room model of
# the public Android shapes: uid = userId * 100000 + appId; AppOps modes
# allow/ignore/deny/default set through the shell authorizer.
PER_USER_RANGE = 100000

def make_uid(user_id, app_id):
    if not isinstance(user_id, int) or user_id < 0 or \
            not isinstance(app_id, int) or not 0 <= app_id < PER_USER_RANGE:
        raise AdbAuthError("EINVAL", "bad user/app id")
    return user_id * PER_USER_RANGE + app_id

def user_id_of(uid):
    if not isinstance(uid, int) or uid < 0:
        raise AdbAuthError("EINVAL", "bad uid")
    return uid // PER_USER_RANGE

def app_id_of(uid):
    if not isinstance(uid, int) or uid < 0:
        raise AdbAuthError("EINVAL", "bad uid")
    return uid % PER_USER_RANGE

PROFILE_TYPES = ("managed", "clone", "private")  # phase4

# phase7: intent flag catalog (public Android Intent flag values, subset).
# URI grant flags never cross a profile boundary in this model.
INTENT_FLAGS = {
    "FLAG_GRANT_READ_URI_PERMISSION": 0x00000001,
    "FLAG_GRANT_WRITE_URI_PERMISSION": 0x00000002,
    "FLAG_GRANT_PERSISTABLE_URI_PERMISSION": 0x00000040,
    "FLAG_GRANT_PREFIX_URI_PERMISSION": 0x00000080,
    "FLAG_ACTIVITY_CLEAR_TOP": 0x04000000,
    "FLAG_ACTIVITY_NEW_TASK": 0x10000000,
    "FLAG_ACTIVITY_SINGLE_TOP": 0x20000000,
    "FLAG_ACTIVITY_CLEAR_TASK": 0x00008000,
    "FLAG_ACTIVITY_NO_HISTORY": 0x40000000,
    "FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS": 0x00800000,
    "FLAG_ACTIVITY_BROUGHT_TO_FRONT": 0x00400000,
}
INTENT_GRANT_FLAGS = frozenset(
    n for n in INTENT_FLAGS if n.startswith("FLAG_GRANT_"))

class UserRegistry:
    """pm create-user/remove-user/switch-user equivalent. User ids are
    never reused within a registry lifetime; owner (0) cannot be removed;
    profiles hang off an existing parent user. Phase4: profile types
    (managed/clone/private; clone/private hang off owner only, at most
    one each per parent) and lock state (new users start locked with
    credential-encrypted storage unavailable until unlock)."""
    def __init__(self, clock=None):
        self.clock = clock; self.current = 0; self.next_id = 10
        self.audit = []  # phase4
        self.data = {}  # phase5: per-user CE data buckets (clone shares)
        self.cross_actions = {}  # phase6: profile -> intent action allowlist
        self.cross_components = {}  # phase7: profile -> component allowlist
        self.users = {0: {"id": 0, "name": "owner", "kind": "owner",
                          "parent": None, "created": _now(clock),
                          "profile_type": None, "locked": False,
                          "failed_unlocks": 0, "unlock_locked_until": 0}}
    def get(self, user_id):
        rec = self.users.get(user_id)
        return dict(rec) if rec else None
    def create(self, name, profile=False, parent=0, profile_type=None):
        if not name or not str(name).strip():
            raise AdbAuthError("EINVAL", "bad user name")
        if profile_type is not None and not profile:
            raise AdbAuthError("EINVAL", "profile_type needs a profile")
        if profile:
            if parent not in self.users:
                raise AdbAuthError("ENOENT", "profile parent user unknown")
            profile_type = profile_type or "managed"
            if profile_type not in PROFILE_TYPES:
                raise AdbAuthError("EINVAL", "bad profile type")
            if profile_type in ("clone", "private"):
                if parent != 0:
                    raise AdbAuthError(
                        "EINVAL", profile_type + " profile hangs off owner")
                if any(u.get("parent") == parent
                       and u.get("profile_type") == profile_type
                       for u in self.users.values()):
                    raise AdbAuthError(
                        "EEXIST", profile_type + " profile already exists")
        uid = self.next_id; self.next_id += 1
        self.users[uid] = {"id": uid, "name": str(name).strip(),
                           "kind": "profile" if profile else "secondary",
                           "parent": parent if profile else None,
                           "created": _now(self.clock),
                           "profile_type": profile_type if profile else None,
                           "locked": True, "failed_unlocks": 0,
                           "unlock_locked_until": 0}  # phase5
        return uid
    def remove(self, user_id):
        if user_id == 0:
            raise AdbAuthError("EPERM", "owner user cannot be removed")
        if user_id not in self.users:
            raise AdbAuthError("ENOENT", "unknown user")
        # phase4: removing a parent cascades to its profiles
        doomed = [user_id] + [u["id"] for u in self.users.values()
                              if u.get("parent") == user_id]
        # phase5: delete own CE buckets, but a clone's shared owner
        # bucket survives clone removal (bucket still owned by survivor)
        doomed_buckets = {self._bucket_of(u) for u in doomed}
        for uid in doomed: del self.users[uid]
        surviving = {self._bucket_of(u) for u in self.users}
        for bucket in doomed_buckets - surviving:
            self.data.pop(str(bucket), None)
        for uid in doomed:  # phase6: allowlists die with their profile
            self.cross_actions.pop(str(uid), None)
            self.cross_components.pop(str(uid), None)  # phase7
        if self.current in doomed: self.current = 0
        return True
    # ---- phase4: lock state / credential-encrypted availability
    def _rec(self, user_id):
        rec = self.users.get(user_id)
        if rec is None:
            raise AdbAuthError("ENOENT", "unknown user")
        return rec
    def is_locked(self, user_id):
        return bool(self._rec(user_id).get("locked"))
    def ce_available(self, user_id):
        return not self.is_locked(user_id)
    def lock(self, user_id):
        rec = self._rec(user_id); rec["locked"] = True
        self.audit.append({"event": "user-lock", "user_id": user_id,
                           "selinux_granted": 1})
        return True
    def unlock_retry_after(self, user_id):  # phase5
        rec = self._rec(user_id)
        return max(0, rec.get("unlock_locked_until", 0) - _now(self.clock))
    def unlock(self, user_id, credential_ok):
        rec = self._rec(user_id)
        # phase5: throttling -- from the 5th failure a cooldown applies
        # (30s doubling, capped 900s); attempts inside it are refused
        # without counting, even with a good credential.
        if self.unlock_retry_after(user_id) > 0:
            self.audit.append({"event": "user-unlock-throttled",
                               "user_id": user_id, "selinux_granted": 1})
            raise AdbAuthError("EACCES", "unlock throttled, retry later")
        if credential_ok is not True:
            rec["failed_unlocks"] = rec.get("failed_unlocks", 0) + 1
            if rec["failed_unlocks"] >= 5:
                span = min(900, 30 * (2 ** (rec["failed_unlocks"] - 5)))
                rec["unlock_locked_until"] = _now(self.clock) + span
            self.audit.append({"event": "user-unlock-failed",
                               "user_id": user_id, "selinux_granted": 1})
            raise AdbAuthError("EACCES", "bad credential for user unlock")
        rec["locked"] = False; rec["failed_unlocks"] = 0
        rec["unlock_locked_until"] = 0
        self.audit.append({"event": "user-unlock", "user_id": user_id,
                           "selinux_granted": 1})
        return True
    # ---- phase5: profile data sharing (clone shares the owner bucket;
    # private/managed/secondary are isolated; locked = CE unavailable)
    def _bucket_of(self, user_id):
        rec = self.users.get(user_id) or {}
        if rec.get("profile_type") == "clone":
            return rec.get("parent", 0)
        return user_id
    def data_sharing(self, user_id):
        rec = self._rec(user_id)
        ptype = rec.get("profile_type")
        if ptype == "clone":
            mode, shared, cross = "shared-owner", rec.get("parent", 0), True
        elif ptype == "managed":
            mode, shared, cross = "managed-isolated", None, True
        elif rec.get("kind") == "owner":
            mode, shared, cross = "owner", None, True
        else:  # private profile / secondary user
            mode, shared, cross = "isolated", None, False
        return {"mode": mode, "shared_with": shared,
                "bucket_user": self._bucket_of(user_id),
                "cross_profile_intents": cross}
    # ---- phase6: cross-profile intent forwarding enforcement. Only
    # parent<->profile pairs whose profile allows cross-profile intents
    # (managed/clone) forward; private/secondary/profile-to-profile
    # refuse. A per-profile action allowlist narrows both directions;
    # a locked endpoint (CE unavailable) refuses.
    def set_cross_profile_actions(self, user_id, actions):
        rec = self._rec(user_id)
        if rec.get("kind") != "profile":
            raise AdbAuthError("EINVAL", "allowlist needs a profile user")
        if actions is None:
            self.cross_actions.pop(str(user_id), None)
            return True
        if not isinstance(actions, (list, tuple)) or any(
                not isinstance(a, str) or not a.strip() for a in actions):
            raise AdbAuthError("EINVAL", "bad cross-profile action list")
        seen = []
        for a in actions:
            if a not in seen: seen.append(a)
        self.cross_actions[str(user_id)] = seen
        self.audit.append({"event": "cross-profile-actions-set",
                           "user_id": user_id, "selinux_granted": 1})
        return True
    def cross_profile_actions(self, user_id):
        self._rec(user_id)
        acts = self.cross_actions.get(str(user_id))
        return list(acts) if acts is not None else None
    # ---- phase7: intent flags/component/categories face. Flags parse
    # from names or a raw int against INTENT_FLAGS (unknown bits/names
    # EINVAL); URI grant flags never cross the profile boundary; an
    # explicit component must be pkg/Class shaped and, when a
    # per-profile component allowlist is set, listed in it (implicit
    # intents stay governed by the action allowlist only).
    @staticmethod
    def _check_component(component):
        if not isinstance(component, str) or component.count("/") != 1:
            raise AdbAuthError("EINVAL", "bad intent component")
        pkg, cls = component.split("/")
        if "." not in pkg or any(c.isspace() for c in component) \
                or not cls.strip("."):
            raise AdbAuthError("EINVAL", "bad intent component")
        return component
    def set_cross_profile_components(self, user_id, components):
        rec = self._rec(user_id)
        if rec.get("kind") != "profile":
            raise AdbAuthError("EINVAL", "allowlist needs a profile user")
        if components is None:
            self.cross_components.pop(str(user_id), None)
            return True
        if not isinstance(components, (list, tuple)):
            raise AdbAuthError("EINVAL", "bad component list")
        seen = []
        for comp in components:
            self._check_component(comp)
            if comp not in seen: seen.append(comp)
        self.cross_components[str(user_id)] = seen
        self.audit.append({"event": "cross-profile-components-set",
                           "user_id": user_id, "selinux_granted": 1})
        return True
    def cross_profile_components(self, user_id):
        self._rec(user_id)
        comps = self.cross_components.get(str(user_id))
        return list(comps) if comps is not None else None
    @staticmethod
    def _parse_intent_flags(flags):
        if isinstance(flags, bool):
            raise AdbAuthError("EINVAL", "bad intent flags")
        if isinstance(flags, int):
            known = 0
            for bit in INTENT_FLAGS.values(): known |= bit
            if flags < 0 or flags & ~known:
                raise AdbAuthError("EINVAL", "unknown intent flag bits")
            return flags
        if isinstance(flags, (list, tuple)):
            value = 0
            for name in flags:
                if name not in INTENT_FLAGS:
                    raise AdbAuthError(
                        "EINVAL", "unknown intent flag " + str(name))
                value |= INTENT_FLAGS[name]
            return value
        raise AdbAuthError("EINVAL", "bad intent flags")
    def forward_intent(self, from_user, to_user, action, flags=0,
                       categories=None, component=None):
        if not isinstance(action, str) or not action.strip():
            raise AdbAuthError("EINVAL", "bad intent action")
        flag_value = self._parse_intent_flags(flags)  # phase7
        flag_names = [n for n, b in INTENT_FLAGS.items()
                      if flag_value & b]
        if categories is None: categories = []
        if not isinstance(categories, (list, tuple)) or any(
                not isinstance(c, str) or not c.strip()
                for c in categories):
            raise AdbAuthError("EINVAL", "bad intent categories")
        cats = []
        for c in categories:
            if c not in cats: cats.append(c)
        if component is not None:
            self._check_component(component)
        src = self._rec(from_user); dst = self._rec(to_user)
        def deny(why):
            self.audit.append({"event": "cross-profile-intent-denied",
                               "from_user": from_user, "to_user": to_user,
                               "action": action, "why": why,
                               "flags": flag_value, "component": component,
                               "selinux_granted": 1})
            raise AdbAuthError("EACCES", why)
        if from_user != to_user:
            if dst.get("kind") == "profile" and dst.get("parent") == from_user:
                profile = to_user
            elif src.get("kind") == "profile" \
                    and src.get("parent") == to_user:
                profile = from_user
            else:
                deny("not a parent/profile pair")
            if not self.data_sharing(profile)["cross_profile_intents"]:
                deny("profile does not allow cross-profile intents")
            if self.is_locked(from_user) or self.is_locked(to_user):
                deny("locked endpoint, CE unavailable")
            acts = self.cross_actions.get(str(profile))
            if acts is not None and action not in acts:
                deny("action not in cross-profile allowlist")
            if any(INTENT_FLAGS[n] & flag_value
                   for n in INTENT_GRANT_FLAGS):  # phase7
                deny("URI grant flags do not cross profile boundary")
            comps = self.cross_components.get(str(profile))  # phase7
            if comps is not None and component is not None \
                    and component not in comps:
                deny("component not in cross-profile allowlist")
        self.audit.append({"event": "cross-profile-intent",
                           "from_user": from_user, "to_user": to_user,
                           "action": action, "flags": flag_value,
                           "component": component,
                           "selinux_granted": 1})
        return {"forwarded": True, "from_user": from_user,
                "to_user": to_user, "action": action,
                "flags": flag_value, "flag_names": flag_names,
                "component": component, "categories": cats}
    def _data_bucket(self, user_id):
        self._rec(user_id)
        if self.is_locked(user_id):
            raise AdbAuthError("EACCES", "user locked, CE data unavailable")
        return self.data.setdefault(str(self._bucket_of(user_id)), {})
    @staticmethod
    def _check_data_key(key):
        if not isinstance(key, str) or not key.strip():
            raise AdbAuthError("EINVAL", "bad data key")
    def write_data(self, user_id, key, value):
        self._check_data_key(key)
        try:
            stored = json.loads(json.dumps(value))
        except (TypeError, ValueError):
            raise AdbAuthError("EINVAL", "data value not JSON-shaped")
        self._data_bucket(user_id)[key] = stored
        self.audit.append({"event": "user-data-write", "user_id": user_id,
                           "key": key, "selinux_granted": 1})
        return True
    def read_data(self, user_id, key, default=None):
        self._check_data_key(key)
        bucket = self._data_bucket(user_id)
        if key not in bucket: return default
        return json.loads(json.dumps(bucket[key]))
    def delete_data(self, user_id, key):
        self._check_data_key(key)
        bucket = self._data_bucket(user_id)
        if key not in bucket: return False
        del bucket[key]
        self.audit.append({"event": "user-data-delete", "user_id": user_id,
                           "key": key, "selinux_granted": 1})
        return True
    def list_data_keys(self, user_id):
        return sorted(self._data_bucket(user_id))
    def profiles_of(self, parent):
        self._rec(parent)
        return [dict(u) for u in sorted(self.users.values(),
                                        key=lambda u: u["id"])
                if u.get("parent") == parent]
    def switch(self, user_id):
        if user_id not in self.users:
            raise AdbAuthError("ENOENT", "unknown user")
        self.current = user_id; return user_id
    def list_users(self):
        return [dict(self.users[k]) for k in sorted(self.users)]
    def identity(self, user_id, app_id=None, channel="adb", key_fp=None):
        """Shell (app_id None) or app identity inside one user."""
        if user_id not in self.users:
            raise AdbAuthError("ENOENT", "unknown user")
        if app_id is None:
            ident = shell_identity(channel=channel, key_fp=key_fp)
            ident["uid"] = ident["gid"] = make_uid(user_id, 2000)
        else:
            ident = shell_identity(channel=channel, key_fp=key_fp,
                                   app_uid=make_uid(user_id, app_id))
            ident["gid"] = ident["uid"]
            ident["groups"] = [ident["uid"], 3003]
        ident["user_id"] = user_id
        ident["user_locked"] = self.is_locked(user_id)  # phase4
        ident["ce_unlocked"] = self.ce_available(user_id)  # phase4
        return ident
    def save(self, path):
        _atomic_write(path, json.dumps({
            "users": {str(k): v for k, v in self.users.items()},
            "current": self.current, "next_id": self.next_id,
            "data": self.data,  # phase5
            "cross_actions": self.cross_actions,  # phase6
            "cross_components": self.cross_components}).encode(),
            0o600)  # phase7
        return path
    @classmethod
    def load(cls, path, clock=None):
        with open(path, "rb") as f: obj = json.loads(f.read())
        reg = cls(clock)
        reg.users = {int(k): v for k, v in obj.get("users", {}).items()}
        for rec in reg.users.values():  # phase4: legacy records
            rec.setdefault("profile_type",
                           "managed" if rec.get("kind") == "profile" else None)
            rec.setdefault("locked", False)
            rec.setdefault("failed_unlocks", 0)
            rec.setdefault("unlock_locked_until", 0)  # phase5
        reg.data = obj.get("data", {})  # phase5: legacy archives have none
        reg.cross_actions = obj.get("cross_actions", {})  # phase6 legacy
        reg.cross_components = obj.get("cross_components", {})  # phase7
        reg.current = obj.get("current", 0)
        reg.next_id = obj.get("next_id", 10)
        return reg
    def delete_all(self, path=None):
        self.users.clear(); self.data.clear(); self.current = 0  # phase5
        self.cross_actions.clear()  # phase6
        self.cross_components.clear()  # phase7
        if path and os.path.exists(path): os.remove(path)

def authorize_for_user(authorizer, identity, op, target_user, registry=None):
    """Per-request authorization aimed at a user: same-user goes straight
    through; cross-user first needs the dangerous user.switch decision.
    Guest root never reaches another host user. Phase4: with a registry,
    a locked target user (CE storage unavailable) refuses everything
    except switching to it (lock screen) and unlocking it."""
    if op not in OPERATIONS:
        raise AdbAuthError("EINVAL", "unknown operation " + str(op))
    if not isinstance(target_user, int) or target_user < 0:
        raise AdbAuthError("EINVAL", "bad target user")
    own = identity.get("user_id", user_id_of(identity.get("uid", 0)))
    if target_user != own and identity.get("kind") == "guest-root":
        raise AdbAuthError("EPERM", "guest root has no host user")
    if registry is not None and op not in ("user.switch", "user.unlock") \
            and registry.is_locked(target_user):
        raise AdbAuthError("EACCES", "target user locked, CE unavailable")
    if target_user != own:
        authorizer.authorize(identity, "user.switch")
    return authorizer.authorize(identity, op)

APP_OPS = {
    "android:camera": "runtime", "android:record_audio": "runtime",
    "android:coarse_location": "runtime", "android:fine_location": "runtime",
    "android:read_contacts": "runtime", "android:write_contacts": "runtime",
    "android:read_sms": "runtime", "android:send_sms": "runtime",
    "android:post_notification": "runtime",
    "android:system_alert_window": "special",
    "android:write_settings": "special",
    "android:request_install_packages": "special",
    # phase4: expanded catalog (still a subset of the full op table)
    "android:read_external_storage": "runtime",
    "android:write_external_storage": "runtime",
    "android:access_media_location": "runtime",
    "android:read_media_images": "runtime",
    "android:read_media_video": "runtime",
    "android:read_media_audio": "runtime",
    "android:read_call_log": "runtime", "android:write_call_log": "runtime",
    "android:read_calendar": "runtime", "android:write_calendar": "runtime",
    "android:body_sensors": "runtime",
    "android:bluetooth_connect": "runtime",
    "android:nearby_wifi_devices": "runtime",
    "android:schedule_exact_alarm": "special",
    "android:use_full_screen_intent": "special",
    "android:manage_external_storage": "special",
    # phase5: further catalog entries (still a subset)
    "android:read_phone_state": "runtime",
    "android:read_phone_numbers": "runtime",
    "android:call_phone": "runtime",
    "android:receive_sms": "runtime",
    "android:answer_phone_calls": "runtime",
    "android:accept_handover": "runtime",
    "android:use_biometric": "runtime",
    "android:manage_media": "special",
    "android:picture_in_picture": "special",
    "android:turn_screen_on": "special",
    # phase6: further catalog entries (still a subset)
    "android:access_notifications": "special",
    "android:get_usage_stats": "special",
    "android:bind_accessibility_service": "special",
    "android:bind_vpn_service": "special",
    "android:bind_device_admin": "special",
    "android:bind_wallpaper": "special",
    "android:bind_voice_interaction": "special",
    "android:bind_text_service": "special",
    "android:bind_autofill_service": "special",
    "android:bind_condition_provider_service": "special",
    # phase7: further catalog entries (still a subset)
    "android:write_voicemail": "runtime",
    "android:use_sip": "runtime",
    "android:process_outgoing_calls": "runtime",
    "android:read_cell_broadcasts": "runtime",
    "android:manage_own_calls": "runtime",
    "android:mock_location": "special",
    "android:request_delete_packages": "special",
    "android:access_restricted_settings": "special",
    "android:use_icc_auth_with_device_identifier": "special",
    "android:read_nearby_streaming_policy": "special",
}
APP_OP_MODES = ("allow", "ignore", "deny", "default")

class AppOpsStore:
    """appops set/get/reset equivalent: per package, optionally per uid
    (multi-user app instance), set only through the shell authorizer."""
    def __init__(self, clock=None):
        self.clock = clock; self.modes = {}; self.audit = []
        self.notes = {}; self.active = {}  # phase4: note/start accounting
        self.package_uids = {}  # phase5: package -> owning uid binding
        # phase6: package -> {str(user_id): uid}, one uid per user,
        # all sharing the package appId (same package, many users)
        self.package_user_uids = {}
        # phase7: package -> {str(user_id): install record}; once a
        # package has install state, binds must match an installed
        # user and uninstall revokes that user's appops accounting.
        self.installed = {}
    @staticmethod
    def _key(package, op, uid):
        return "%s|%s|%s" % (package, op, "" if uid is None else uid)
    @staticmethod
    def _validate(package, op, uid):
        if op not in APP_OPS:
            raise AdbAuthError("EINVAL", "unknown app op " + str(op))
        if not package or any(c.isspace() for c in package) or "." not in package:
            raise AdbAuthError("EINVAL", "bad package name")
        if uid is not None:
            user_id_of(uid)  # validates shape, EINVAL on bad uid
    # ---- phase5: uid ownership. A bound package's note/start must
    # carry its owning uid; uid-scoped set/get must match it too.
    # Package-level (uid None) set/get stays shell-manageable, and
    # unbound packages keep the legacy behaviour.
    def _bound_uids(self, package):  # phase6: legacy + per-user set
        out = set(self.package_user_uids.get(package, {}).values())
        legacy = self.package_uids.get(package)
        if legacy is not None: out.add(legacy)
        return out
    def _check_uid(self, package, uid, require=False):
        bound = self._bound_uids(package)  # phase6: any bound user uid
        if not bound: return
        if uid is None:
            if require:
                raise AdbAuthError(
                    "EINVAL", "bound package needs its owning uid")
            return
        if uid not in bound:
            raise AdbAuthError("EINVAL", "uid does not own package")
    def _check_installed_for_bind(self, package, uid):  # phase7
        records = self.installed.get(package)
        if records and str(user_id_of(uid)) not in records:
            raise AdbAuthError(
                "ENOENT", "package not installed for that user")
    def _sync_legacy_uid(self, package):  # phase6
        users = self.package_user_uids.get(package, {})
        if users and package not in self.package_uids:
            self.package_uids[package] = users[min(users, key=int)]
    def bind_package(self, authorizer, identity, package, uid):
        self._validate(package, "android:camera", uid)
        if uid is None:
            raise AdbAuthError("EINVAL", "bind needs a uid")
        authorizer.authorize(identity, "appops.set")
        self._check_installed_for_bind(package, uid)  # phase7
        bound = self.package_uids.get(package)
        if bound is not None and bound != uid:
            raise AdbAuthError("EEXIST", "package bound to another uid")
        users = self.package_user_uids.setdefault(package, {})  # phase6
        if any(app_id_of(u) != app_id_of(uid) for u in users.values()) \
                or users.get(str(user_id_of(uid)), uid) != uid:
            raise AdbAuthError("EEXIST", "package bound to another uid")
        users[str(user_id_of(uid))] = uid
        self.package_uids[package] = uid
        self.audit.append({"event": "appops-bind", "package": package,
                           "uid": uid, "selinux_granted": 1})
        return True
    def package_uid(self, package):
        self._validate(package, "android:camera", None)
        self._sync_legacy_uid(package)  # phase6
        return self.package_uids.get(package)
    # ---- phase6: same package installed for several users, one uid
    # per user, all with the same appId.
    def bind_package_user(self, authorizer, identity, package, uid):
        self._validate(package, "android:camera", uid)
        if uid is None:
            raise AdbAuthError("EINVAL", "bind needs a uid")
        authorizer.authorize(identity, "appops.set")
        self._check_installed_for_bind(package, uid)  # phase7
        users = self.package_user_uids.setdefault(package, {})
        legacy = self.package_uids.get(package)
        if legacy is not None:
            users.setdefault(str(user_id_of(legacy)), legacy)
        if any(app_id_of(u) != app_id_of(uid) for u in users.values()) \
                or users.get(str(user_id_of(uid)), uid) != uid:
            raise AdbAuthError(
                "EEXIST", "package appId/user already bound otherwise")
        users[str(user_id_of(uid))] = uid
        self._sync_legacy_uid(package)
        self.audit.append({"event": "appops-bind-user", "package": package,
                           "uid": uid, "selinux_granted": 1})
        return True
    def package_uids_for(self, package):
        self._validate(package, "android:camera", None)
        out = {int(k): v for k, v in
               self.package_user_uids.get(package, {}).items()}
        legacy = self.package_uids.get(package)
        if legacy is not None:
            out.setdefault(user_id_of(legacy), legacy)
        return out
    # ---- phase7: package install state. Installing records the
    # per-user install (and binds its uid); a version downgrade is
    # refused; a disabled install refuses note/start; uninstalling
    # one user revokes exactly that uid's appops accounting and
    # keeps other users. Packages with no install state at all keep
    # the legacy bind-only behaviour.
    def install_package(self, authorizer, identity, package, uid=None,
                        version_code=None):
        self._validate(package, "android:camera", uid)
        if uid is None:
            raise AdbAuthError("EINVAL", "install needs a uid")
        if version_code is not None and (
                not isinstance(version_code, int)
                or isinstance(version_code, bool) or version_code < 0):
            raise AdbAuthError("EINVAL", "bad version_code")
        authorizer.authorize(identity, "appops.set")
        user = user_id_of(uid)
        records = self.installed.setdefault(package, {})
        existing = records.get(str(user))
        if existing is not None and existing.get("uid") != uid:
            raise AdbAuthError("EEXIST", "installed under another uid")
        if any(app_id_of(r["uid"]) != app_id_of(uid)
               for r in records.values()) or any(
                   app_id_of(u) != app_id_of(uid)
                   for u in self._bound_uids(package)):
            raise AdbAuthError("EEXIST", "package appId bound otherwise")
        old_version = existing.get("version_code") if existing else None
        if version_code is not None and old_version is not None \
                and version_code < old_version:
            raise AdbAuthError("EINVAL", "version downgrade refused")
        records[str(user)] = {
            "uid": uid,
            "version_code": version_code if version_code is not None
            else (old_version if old_version is not None else 1),
            "enabled": existing.get("enabled", True) if existing else True,
            "t": _now(self.clock)}
        self.bind_package_user(authorizer, identity, package, uid)
        self.audit.append({"event": "appops-install", "package": package,
                           "uid": uid, "selinux_granted": 1})
        return True
    def is_installed(self, package, user_id=None):
        self._validate(package, "android:camera", None)
        records = self.installed.get(package, {})
        if user_id is None: return bool(records)
        return str(user_id) in records
    def installed_users(self, package):
        self._validate(package, "android:camera", None)
        return sorted(int(k) for k in self.installed.get(package, {}))
    def install_state(self, package, user_id):
        self._validate(package, "android:camera", None)
        rec = self.installed.get(package, {}).get(str(user_id))
        return dict(rec) if rec else None
    def set_package_enabled(self, authorizer, identity, package,
                            user_id, enabled):
        self._validate(package, "android:camera", None)
        if not isinstance(enabled, bool):
            raise AdbAuthError("EINVAL", "enabled must be bool")
        authorizer.authorize(identity, "appops.set")
        rec = self.installed.get(package, {}).get(str(user_id))
        if rec is None:
            raise AdbAuthError("ENOENT", "package not installed for user")
        rec["enabled"] = enabled
        self.audit.append({"event": "appops-package-enabled",
                           "package": package, "user_id": user_id,
                           "enabled": enabled, "selinux_granted": 1})
        return True
    def uninstall_package(self, authorizer, identity, package, user_id):
        self._validate(package, "android:camera", None)
        authorizer.authorize(identity, "appops.set")
        records = self.installed.get(package, {})
        rec = records.get(str(user_id))
        if rec is None:
            raise AdbAuthError("ENOENT", "package not installed for user")
        counts = self.revoke_uid(authorizer, identity, rec["uid"])
        del records[str(user_id)]
        if not records: self.installed.pop(package, None)
        self.audit.append({"event": "appops-uninstall",
                           "package": package, "user_id": user_id,
                           "selinux_granted": 1})
        return counts
    def revoke_uid(self, authorizer, identity, uid):
        """Uninstall accounting: drop every uid-scoped mode/note/active
        entry and package binding for this uid; package-level entries
        (other installs) are kept."""
        user_id_of(uid)  # EINVAL on bad uid
        authorizer.authorize(identity, "appops.set")
        counts = {}
        for name, table in (("modes", self.modes), ("notes", self.notes),
                            ("active", self.active)):
            keys = [k for k in table if k.rsplit("|", 2)[2] == str(uid)]
            for k in keys: del table[k]
            counts[name] = len(keys)
        pkgs = {p for p, u in self.package_uids.items() if u == uid}
        for p in pkgs: del self.package_uids[p]
        for pkg, users in list(self.package_user_uids.items()):  # phase6
            hits = [k for k, u in users.items() if u == uid]
            for k in hits: del users[k]
            if hits: pkgs.add(pkg)
            if not users: del self.package_user_uids[pkg]
            else: self._sync_legacy_uid(pkg)
        counts["bindings"] = len(pkgs)  # phase6: distinct packages
        self.audit.append({"event": "appops-revoke-uid", "uid": uid,
                           "selinux_granted": 1})
        return counts
    def set(self, authorizer, identity, package, op, mode, uid=None):
        self._validate(package, op, uid); self._check_uid(package, uid)
        if mode not in APP_OP_MODES:
            raise AdbAuthError("EINVAL", "bad app op mode " + str(mode))
        authorizer.authorize(identity, "appops.set")
        self.modes[self._key(package, op, uid)] = {
            "mode": mode, "set_by": identity.get("kind"),
            "key_fp": identity.get("key_fp"), "t": _now(self.clock)}
        self.audit.append({"event": "appops-set", "package": package,
                           "op": op, "mode": mode, "uid": uid,
                           "selinux_granted": 1})
        return True
    def get(self, package, op, uid=None):
        self._check_uid(package, uid)  # phase5
        rec = self.modes.get(self._key(package, op, uid))
        return rec["mode"] if rec else "default"
    def list(self, package):
        out = {}
        for key, rec in sorted(self.modes.items()):
            pkg, op, uid = key.rsplit("|", 2)
            if pkg == package and uid == "":
                out[op] = rec["mode"]
        return out
    # ---- phase4: note/start accounting (appops last-access surface).
    # allow/default grant; ignore/deny refuse and never go active.
    def note(self, package, op, uid=None):
        self._validate(package, op, uid)
        self._check_uid(package, uid, require=True)  # phase5
        key = self._key(package, op, uid)
        rec = self.notes.setdefault(key, {"count": 0, "last_t": None})
        rec["count"] += 1; rec["last_t"] = _now(self.clock)
        if uid is not None:  # phase7: disabled install refuses
            install = self.installed.get(package, {}).get(
                str(user_id_of(uid)))
            if install is not None and not install.get("enabled", True):
                return False
        return self.get(package, op, uid) in ("allow", "default")
    def note_stats(self, package, op, uid=None):
        self._validate(package, op, uid)
        self._check_uid(package, uid, require=True)  # phase5
        rec = self.notes.get(self._key(package, op, uid))
        return dict(rec) if rec else {"count": 0, "last_t": None}
    def start(self, package, op, uid=None):
        if not self.note(package, op, uid):
            return False
        key = self._key(package, op, uid)
        self.active[key] = self.active.get(key, 0) + 1
        return True
    def finish(self, package, op, uid=None):
        self._validate(package, op, uid)
        self._check_uid(package, uid, require=True)  # phase5
        key = self._key(package, op, uid)
        if not self.active.get(key):
            raise AdbAuthError("EINVAL", "finish without start")
        self.active[key] -= 1
        if not self.active[key]: del self.active[key]
        return True
    def active_count(self, package, op, uid=None):
        self._validate(package, op, uid)
        self._check_uid(package, uid, require=True)  # phase5
        return self.active.get(self._key(package, op, uid), 0)
    def reset(self, package):
        keys = [k for k in self.modes if k.rsplit("|", 2)[0] == package]
        for k in keys: del self.modes[k]
        for table in (self.notes, self.active):  # phase4
            for k in [k for k in table if k.rsplit("|", 2)[0] == package]:
                del table[k]
        if keys:
            self.audit.append({"event": "appops-reset", "package": package,
                               "selinux_granted": 1})
        return len(keys)
    def save(self, path):
        # phase4: notes persist; active starts do not (process death)
        _atomic_write(path, json.dumps(
            {"modes": self.modes, "notes": self.notes,
             "package_uids": self.package_uids,  # phase5
             "package_user_uids": self.package_user_uids,  # phase6
             "installed": self.installed}).encode(), 0o600)  # phase7
        return path
    @classmethod
    def load(cls, path, clock=None):
        with open(path, "rb") as f: obj = json.loads(f.read())
        store = cls(clock); store.modes = obj.get("modes", {})
        store.notes = obj.get("notes", {})
        store.package_uids = obj.get("package_uids", {})  # phase5 legacy
        store.package_user_uids = obj.get("package_user_uids", {})  # phase6
        store.installed = obj.get("installed", {})  # phase7 legacy
        for pkg, uid in store.package_uids.items():  # phase6: seed map
            store.package_user_uids.setdefault(pkg, {}).setdefault(
                str(user_id_of(uid)), uid)
        return store
    def delete_all(self, path=None):
        self.modes.clear(); self.notes.clear(); self.active.clear()
        self.package_uids.clear()  # phase5
        self.package_user_uids.clear()  # phase6
        self.installed.clear()  # phase7
        if path and os.path.exists(path): os.remove(path)

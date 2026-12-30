#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ADB shell 执行命令面自有模型（clean-room，公开 AOSP shell 命令语义）。

把 `adb shell` 的命令全集抽成 SeltranShell 可内嵌的执行面：
命令目录（逐项映射 SeltranShell 已有/别名/缺失）、缺失命令的自有
实现、执行端口（PTY/管道、退出码、信号、环境、工作目录、winsize）。

边界：模型层，状态为内存设备面；不冒充真机 shell uid2000 权限、
不绕过宿主授权。SELinux 只放行登记；写/读/删保留。
GPL-3.0-or-later。
"""
import fnmatch
import hashlib
import io
import json
import re
import shlex
import tarfile

# ---------------------------------------------------------------- 目录
# (命令, 类别, 身份面, SeltranShell 现状: present/alias:<名>/missing, 子命令)
CATALOG = [
    ("am", "app", "shell", "present",
     "start start-activity startservice start-foreground-service stopservice broadcast instrument force-stop kill kill-all monitor profile dumpheap trace-ipc user stack task"),
    ("pm", "app", "shell", "present",
     "list path dump install install-existing install-multiple install-create install-write install-commit install-abandon set-preferred-activity set-home-activity uninstall clear enable disable disable-user hide unhide grant revoke set-install-location get-install-location create-user remove-user trim-caches compile reconcile-secondary-dex-files bg-dexopt-job set-permission-flags get-permission-flags suspend unsuspend set-harmful-app-warning"),
    ("cmd", "service", "shell", "present",
     "activity package window statusbar input ime appops device_config wifi telephony bluetooth nfc power display role user notification jobscheduler alarm"),
    ("service", "service", "shell", "present", "list check call"),
    ("dumpsys", "service", "shell", "present", "-l --list --help --pid --proto --skip"),
    ("settings", "settings", "shell", "present",
     "get put delete list reset"),
    ("input", "input", "shell", "present",
     "text keyevent tap swipe draganddrop press roll motionevent keycombination scroll"),
    ("screencap", "media", "shell", "missing", "-p -d --help"),
    ("screenrecord", "media", "shell", "missing",
     "--size --bit-rate --time-limit --rotate --verbose --bugreport"),
    ("logcat", "log", "shell", "alias:log",
     "-d -c -t -T -f -r -n -v -b -s -e --pid --wrap -g -G -L -S --print --statistics"),
    ("getprop", "prop", "any", "alias:sysprop", "-T --help"),
    ("setprop", "prop", "shell", "alias:sysprop", "--help"),
    ("appops", "app", "shell", "present", "get set reset read-settings write-settings"),
    ("device_config", "settings", "shell", "alias:devconfig",
     "get put delete list set_sync_disabled_for_tests get_sync_disabled_for_tests"),
    ("bmgr", "backup", "shell", "missing",
     "backup restore list transports transport enable run cancel wipe bmgr"),
    ("ime", "input", "shell", "present", "list enable disable set reset"),
    ("wm", "window", "shell", "present",
     "size density overscan scaling dismiss-keyguard user-rotation fixed-to-user-rotation set-ignore-orientation-request"),
    ("activity", "app", "shell", "missing",
     "start start-activity broadcast force-stop stack task lock-task"),
    ("package", "app", "shell", "missing", "list install uninstall grant revoke compile"),
    ("window", "window", "shell", "missing", "size density overscan scaling"),
    ("statusbar", "window", "shell", "present",
     "expand-notifications expand-settings collapse get-status-bar-config"),
    ("content", "provider", "shell", "present", "query insert update delete call read write"),
    ("monkey", "test", "shell", "missing", "-p -v -s --throttle --pct-touch --pct-motion --ignore-crashes"),
    ("uiautomator", "test", "shell", "missing", "dump runtest events"),
    ("svc", "device", "shell", "missing", "wifi data nfc bluetooth power usb"),
    ("toybox", "core", "shell", "alias:bash", "--help --long"),
    ("sh", "core", "shell", "alias:bash", "-c -l -i"),
    ("bugreport", "log", "shell", "alias:diag", "-p -s -v -d"),
]


def catalog():
    return [dict(name=n, category=c, identity=i, seltran=s,
                 subcommands=sub.split()) for n, c, i, s, sub in CATALOG]


def mapping(seltran_names):
    """逐项映射：目录现状与实际注册名对账。"""
    out = []
    for row in catalog():
        present = row["name"] in seltran_names
        alias = row["seltran"].split(":", 1)[1] if row["seltran"].startswith("alias:") else None
        out.append({**row, "in_seltran": present,
                    "alias_in_seltran": bool(alias and alias in seltran_names),
                    "gap": not present and not (alias and alias in seltran_names)})
    return out


class AdbShellError(Exception):
    pass


# ---------------------------------------------------------------- 执行端口
class ExecPort:
    """adb shell 执行端口：PTY 合并流 / 管道分离流、退出码、信号。"""

    def __init__(self, shell, pty=False, cols=80, rows=24, env=None, cwd="/"):
        self.shell = shell
        self.pty = bool(pty)
        self.cols, self.rows = cols, rows
        self.env = dict(env or {})
        self.cwd = cwd
        self.stdin = bytearray()
        self.stdout = bytearray()
        self.stderr = bytearray()
        self.exit_code = None
        self.signal = None
        self.closed = False
        self.foreground = None

    def resize(self, cols, rows):
        if cols <= 0 or rows <= 0:
            raise AdbShellError("EINVAL winsize")
        self.cols, self.rows = cols, rows
        return {"cols": cols, "rows": rows, "sigwinch": True}

    def write_stdin(self, data):
        if self.closed:
            raise AdbShellError("EPIPE port closed")
        if isinstance(data, str):
            data = data.encode()
        # PTY 行纪律：Ctrl-C 中断前台、Ctrl-D EOF、回显
        if self.pty and b"\x03" in data:
            self.stdout += data.split(b"\x03")[0] + b"^C\n"
            return self.signal_foreground(2)
        if self.pty and b"\x04" in data:
            self.stdin += data.split(b"\x04")[0]
            return {"eof": True}
        self.stdin += data
        if self.pty:
            self.stdout += data
        return {"written": len(data)}

    def signal_foreground(self, sig):
        if self.foreground is None:
            return {"signaled": None}
        name, self.foreground = self.foreground, None
        self.signal, self.exit_code = sig, 128 + sig
        return {"signaled": name, "signal": sig, "exit_code": self.exit_code}

    def run(self, line, timeout_ms=None):
        if self.closed:
            raise AdbShellError("EPIPE port closed")
        # cd/export 为端口内建，影响后续命令的 cwd/env
        stripped = line.strip()
        if stripped.startswith("cd "):
            target = stripped[3:].strip() or "/"
            if not target.startswith("/"):
                target = (self.cwd.rstrip("/") + "/" + target)
            self.cwd = re.sub(r"/+", "/", target)
            return self._finish(0, "", "")
        if stripped.startswith("export "):
            for tok in shlex.split(stripped[7:]):
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    self.env[k] = v
            return self._finish(0, "", "")
        if stripped == "pwd":
            return self._finish(0, self.cwd + "\n", "")
        if stripped == "env":
            return self._finish(0, "".join(f"{k}={v}\n" for k, v in sorted(self.env.items())), "")
        self.foreground = stripped.split()[0] if stripped else None
        rc, out, err = self.shell.dispatch(line, env=self.env, cwd=self.cwd,
                                           stdin=bytes(self.stdin),
                                           timeout_ms=timeout_ms)
        self.stdin.clear()
        self.foreground = None
        return self._finish(rc, out, err)

    def _finish(self, rc, out, err):
        self.exit_code = rc
        if self.pty:
            merged = (out + err).replace("\n", "\r\n")
            self.stdout += merged.encode()
            return {"exit_code": rc, "stdout": merged, "stderr": "",
                    "merged": True, "cwd": self.cwd}
        self.stdout += out.encode()
        self.stderr += err.encode()
        return {"exit_code": rc, "stdout": out, "stderr": err,
                "merged": False, "cwd": self.cwd}

    def close(self):
        self.closed = True
        return {"closed": True, "exit_code": self.exit_code}


# ---------------------------------------------------------------- 设备面
class AdbShell:
    def __init__(self, identity="shell", uid=2000):
        self.identity, self.uid = identity, uid
        self.props = {"ro.build.fingerprint": "ukernel/seltran/17:17/UK/1:user/release-keys",
                      "ro.build.version.sdk": "37", "persist.sys.timezone": "Asia/Shanghai"}
        self.settings = {"global": {}, "secure": {}, "system": {}}
        self.packages = {"com.seltran": {"version": "1.0.4", "enabled": True,
                                         "permissions": {"android.permission.INTERNET": True}},
                         "com.android.shell": {"version": "17", "enabled": True, "permissions": {}}}
        self.appops = {}
        self.device_config = {}
        self.imes = ["com.android.inputmethod.latin/.LatinIME"]
        self.current_ime = self.imes[0]
        self.wm = {"size": (1080, 2400), "density": 420, "overscan": (0, 0, 0, 0)}
        self.log = []          # (buffer, prio, tag, msg)
        self.files = {}        # 虚拟文件面 写/读/删
        self.input_events = []
        self.services = ["activity", "package", "window", "input", "power",
                         "notification", "jobscheduler", "appops", "device_config",
                         "wifi", "telephony", "bluetooth", "nfc", "display",
                         "role", "user", "alarm", "statusbar", "ime"]
        self.backup = {"enabled": True, "transport": "com.android.localtransport/.LocalTransport",
                       "transports": ["com.android.localtransport/.LocalTransport"]}
        self.svc = {"wifi": True, "data": True, "nfc": False, "bluetooth": True}
        self.recording = None
        self.selinux_log = []
        self.running = {}
        # phase2 深子命令状态面
        self.tasks = []            # {id, stack, component, locked}
        self.users = {0: {"name": "owner", "type": "android.os.usertype.full.SYSTEM"}}
        self.current_user = 0
        self._next_user = 10
        self.install_location = 0
        self.roles = {}
        self.notifications = {}
        self.statusbar_state = "collapsed"
        self.dirs = {"/", "/sdcard", "/data", "/data/local", "/data/local/tmp"}
        self.log_buffer_size = "256K"
        self._log_seq = 0
        self.wm.update({"scaling": "auto", "user_rotation": "free"})
        self.ime_enabled = {i: True for i in self.imes}
        # phase3 状态面
        self.last_intent = None
        self.kept_data = set()
        self.wifi_scan = [{"ssid": "SeltranNet", "security": "wpa2", "rssi": -45},
                          {"ssid": "OpenNet", "security": "open", "rssi": -70},
                          {"ssid": "CorpNet", "security": "wpa2-eap", "rssi": -55}]
        self.wifi_state = {"connected": None, "saved": {}, "transitions": []}
        # phase4 隐式 Intent 解析面：intent-filter 注册表
        self.intent_filters = []
        self.register_intent_filter(
            "com.seltran/.Main",
            actions=["android.intent.action.MAIN"],
            categories=["android.intent.category.LAUNCHER",
                        "android.intent.category.DEFAULT"])
        # phase5 状态面：偏好解析 / pm install session / 进程 pid 账
        self.preferred_activities = {}   # action -> component
        self.install_sessions = {}       # id -> {opts, apks, splits}
        self._next_session = 1001
        self._proc_pids = {}             # component -> pid（稳定分配）
        self._next_pid = 3001
        self._next_wifi_id = 1

    # phase4：intent-filter 注册与隐式解析（clean-room 公开语义）
    # phase5：priority 优先级 + preferred 偏好
    def register_intent_filter(self, component, actions=(), categories=(),
                               schemes=(), types=(), kind="activity",
                               priority=0):
        self.intent_filters.append(
            {"component": component, "actions": list(actions),
             "categories": list(categories), "schemes": list(schemes),
             "types": list(types), "kind": kind,
             "priority": int(priority)})
        return component

    def set_preferred_activity(self, action, component):
        """偏好面：component 须已注册该 action 的 activity filter，
        否则响亮拒，不登记不存在的偏好。"""
        for f in self.intent_filters:
            if f["kind"] == "activity" and f["component"] == component \
                    and action in f["actions"]:
                self.preferred_activities[action] = component
                return component
        raise AdbShellError(
            f"no activity {component} for action {action}")

    def _resolve_intent_scored(self, intent, kind="activity"):
        """隐式匹配：action 须在 filter 内（无 action 不限），intent
        categories 须为 filter 子集，data scheme/type 给了须命中。
        返回 [(component, priority)]，priority 降序、注册序 tiebreak。"""
        out = []
        for idx, f in enumerate(self.intent_filters):
            if f["kind"] != kind:
                continue
            if intent["action"] and intent["action"] not in f["actions"]:
                continue
            if not set(intent["categories"]) <= set(f["categories"]):
                continue
            if intent["data"]:
                scheme = intent["data"].split(":", 1)[0] \
                    if ":" in intent["data"] else ""
                if f["schemes"] and scheme not in f["schemes"]:
                    continue
                if not f["schemes"] and scheme:
                    continue
            if intent["type"] and f["types"] \
                    and intent["type"] not in f["types"]:
                continue
            out.append((f["component"], f.get("priority", 0), idx))
        out.sort(key=lambda r: (-r[1], r[2]))
        return [(c, p) for c, p, _ in out]

    def _resolve_intent(self, intent, kind="activity"):
        return [c for c, _ in self._resolve_intent_scored(intent, kind)]

    def _pick_resolved(self, intent, kind="activity"):
        """phase5 挑选：偏好命中优先，其次唯一最高 priority，
        同优先级多候选回 chooser（不擅自选）。"""
        scored = self._resolve_intent_scored(intent, kind)
        cands = [c for c, _ in scored]
        if not cands:
            return None, False, cands
        preferred = self.preferred_activities.get(intent["action"])
        if preferred in cands:
            return preferred, False, cands
        if len(cands) == 1 or scored[0][1] > scored[1][1]:
            return cands[0], False, cands
        return None, True, cands

    # SELinux 只放行
    def _allow(self, op, target):
        self.selinux_log.append({"op": op, "target": target,
                                 "granted": 1, "allow_only": 1})

    def open_port(self, **kw):
        return ExecPort(self, **kw)

    # ------------------------------------------------------------ 分发
    def dispatch(self, line, env=None, cwd="/", stdin=b"", timeout_ms=None):
        try:
            argv = shlex.split(line)
        except ValueError as e:
            return 2, "", f"sh: syntax error: {e}\n"
        if not argv:
            return 0, "", ""
        # 管道/重定向最小面：cmd > file、cmd >> file、a | b（b 读 stdin）
        if ">" in argv or ">>" in argv:
            append = ">>" in argv
            i = argv.index(">>" if append else ">")
            if i + 1 >= len(argv):
                return 2, "", "sh: syntax error near unexpected token `newline'\n"
            rc, out, err = self.dispatch(" ".join(map(shlex.quote, argv[:i])),
                                         env, cwd, stdin, timeout_ms)
            path = argv[i + 1]
            self._allow("write", path)
            self.files[path] = (self.files.get(path, b"") if append else b"") + out.encode()
            return rc, "", err
        if "|" in argv:
            i = argv.index("|")
            rc, out, err = self.dispatch(" ".join(map(shlex.quote, argv[:i])),
                                         env, cwd, stdin, timeout_ms)
            if rc != 0:
                return rc, "", err
            return self.dispatch(" ".join(map(shlex.quote, argv[i + 1:])),
                                 env, cwd, out.encode(), timeout_ms)
        cmd, args = argv[0], argv[1:]
        handler = getattr(self, "_cmd_" + cmd.replace("-", "_"), None)
        if handler is None:
            known = {r["name"] for r in catalog()}
            if cmd in known:
                return 0, f"{cmd}: registered (see catalog)\n", ""
            return 127, "", f"/system/bin/sh: {cmd}: inaccessible or not found\n"
        self._allow("execute", cmd)
        try:
            return handler(args, env or {}, cwd, stdin)
        except AdbShellError as e:
            return 1, "", f"{cmd}: {e}\n"

    # ------------------------------------------------------------ 属性
    def _cmd_getprop(self, a, env, cwd, stdin):
        if not a:
            return 0, "".join(f"[{k}]: [{v}]\n" for k, v in sorted(self.props.items())), ""
        return 0, self.props.get(a[0], "") + "\n", ""

    def _cmd_setprop(self, a, env, cwd, stdin):
        if len(a) < 2:
            return 1, "", "usage: setprop NAME VALUE\n"
        if a[0].startswith("ro.") and a[0] in self.props:
            return 1, "", f"Failed to set property '{a[0]}' to '{a[1]}'.\n"
        self._allow("write", "property:" + a[0])
        self.props[a[0]] = a[1]
        return 0, "", ""

    # ------------------------------------------------------------ settings
    def _cmd_settings(self, a, env, cwd, stdin):
        if len(a) < 2 or a[1] not in self.settings:
            return 1, "", "usage: settings get|put|delete|list NAMESPACE [KEY] [VALUE]\n"
        op, ns = a[0], a[1]
        table = self.settings[ns]
        if op == "reset":
            self._allow("delete", f"settings:{ns}")
            table.clear()
            return 0, "", ""
        if op == "list":
            return 0, "".join(f"{k}={v}\n" for k, v in sorted(table.items())), ""
        if len(a) < 3:
            return 1, "", "settings: missing key\n"
        if op == "get":
            return 0, table.get(a[2], "null") + "\n", ""
        if op == "put":
            if len(a) < 4:
                return 1, "", "settings: missing value\n"
            self._allow("write", f"settings:{ns}/{a[2]}")
            table[a[2]] = a[3]
            return 0, "", ""
        if op == "delete":
            self._allow("delete", f"settings:{ns}/{a[2]}")
            table.pop(a[2], None)   # 真删
            return 0, "", ""
        return 1, "", f"settings: unknown command {op}\n"

    # ------------------------------------------------------------ am/pm
    def _parse_intent(self, a):
        """am Intent 选项解析（phase3）：-a/-d/-t/-c/-n/--es/--ei/--ez/
        --el/--ef/--esa/-f/--user/-W；未知选项/缺值/坏类型响亮拒。"""
        intent = {"action": None, "data": None, "type": None, "categories": [],
                  "component": None, "extras": {}, "flags": 0,
                  "user": self.current_user, "wait": False,
                  "resolved": None, "candidates": []}
        i = 0
        while i < len(a):
            tok = a[i]
            def need(n=1):
                if i + n >= len(a):
                    raise AdbShellError(f"missing value for {tok}")
                return a[i + 1:i + 1 + n]
            if tok == "-a":
                intent["action"] = need()[0]; i += 2
            elif tok == "-d":
                intent["data"] = need()[0]; i += 2
            elif tok == "-t":
                intent["type"] = need()[0]; i += 2
            elif tok == "-c":
                intent["categories"].append(need()[0]); i += 2
            elif tok == "-n":
                intent["component"] = need()[0]; i += 2
            elif tok in ("--es", "--ei", "--ez", "--el", "--ef", "--esa",
                         "--eia", "--ela", "--efa"):
                key, val = need(2)
                try:
                    if tok == "--es":
                        parsed = val
                    elif tok in ("--ei", "--el"):
                        parsed = int(val)
                    elif tok == "--ef":
                        parsed = float(val)
                    elif tok == "--ez":
                        if val not in ("true", "false"):
                            raise ValueError(val)
                        parsed = val == "true"
                    elif tok == "--esa":
                        parsed = val.split(",") if val else []
                    elif tok in ("--eia", "--ela"):
                        parsed = [int(x) for x in val.split(",")] if val else []
                    else:  # --efa
                        parsed = [float(x) for x in val.split(",")] if val else []
                except ValueError:
                    raise AdbShellError(f"bad {tok} value {val}")
                intent["extras"][key] = parsed; i += 3
            elif tok == "-f":
                try:
                    intent["flags"] = int(need()[0], 0)
                except ValueError:
                    raise AdbShellError("bad -f flags")
                i += 2
            elif tok == "--user":
                val = need()[0]
                if not val.isdigit() or int(val) not in self.users:
                    raise AdbShellError(f"user {val} not found")
                intent["user"] = int(val); i += 2
            elif tok == "-W":
                intent["wait"] = True; i += 1
            elif tok.startswith("-"):
                raise AdbShellError(f"unknown option {tok}")
            else:
                intent["component"] = tok; i += 1
        return intent

    def _cmd_am(self, a, env, cwd, stdin):
        if not a:
            return 1, "", "usage: am start|broadcast|force-stop|kill|stack|task ...\n"
        op = a[0]
        if op == "stopservice":
            try:
                intent = self._parse_intent(a[1:])
            except AdbShellError as e:
                return 1, "", f"am: {e}\n"
            self.last_intent = intent
            comp = intent["component"]
            if not comp:
                comp, _chooser, cands = self._pick_resolved(intent, "service")
                intent["candidates"] = cands
                intent["resolved"] = comp
            if comp and self.running.pop(comp, None):
                self._proc_pids.pop(comp, None)
                return 0, f"Service stopped: {comp}\n", ""
            return 1, f"Service not running: {comp}\n", ""
        if op in ("start", "start-activity", "startservice",
                  "start-foreground-service", "broadcast"):
            try:
                intent = self._parse_intent(a[1:])
            except AdbShellError as e:
                return 1, "", f"am: {e}\n"
            comp = intent["component"]
            self.last_intent = intent
            chooser = False
            is_service = op in ("startservice", "start-foreground-service")
            if not comp:
                # phase4 隐式解析 + phase5 service/优先级/偏好：
                # broadcast 投全部匹配 receiver；start/startservice
                # 偏好或唯一最高 priority 直达、同级多候选 chooser、
                # 无匹配响亮拒
                kind = ("receiver" if op == "broadcast"
                        else "service" if is_service else "activity")
                if op == "broadcast":
                    cands = self._resolve_intent(intent, kind)
                    intent["candidates"] = cands
                    for c in cands:
                        self.running[c] = True
                else:
                    comp, chooser, cands = self._pick_resolved(intent, kind)
                    intent["candidates"] = cands
                    intent["resolved"] = comp
                    if not cands:
                        what = "Service" if is_service else "Activity"
                        return 1, (f"Error: {what} not started, unable to "
                                   f"resolve Intent {{ act={intent['action']} }}\n"), ""
            if comp:
                self.running[comp] = True
                if not is_service and op != "broadcast" and "/" in comp:
                    tid = max([t["id"] for t in self.tasks], default=0) + 1
                    self.tasks.append({"id": tid, "stack": 1, "component": comp,
                                       "locked": False, "intent": intent})
            parts = []
            if intent["action"]:
                parts.append(f"act={intent['action']}")
            if intent["data"]:
                parts.append(f"dat={intent['data']}")
            if intent["type"]:
                parts.append(f"typ={intent['type']}")
            if intent["categories"]:
                parts.append("cat=[" + ",".join(intent["categories"]) + "]")
            if intent["flags"]:
                parts.append(f"flg=0x{intent['flags']:x}")
            if comp:
                parts.append(f"cmp={comp}")
            if intent["extras"]:
                parts.append("(has extras)")
            verb = ("Broadcasting" if op == "broadcast"
                    else "Starting service" if is_service else "Starting")
            out = f"{verb}: Intent {{ {' '.join(parts)} }}\n"
            if chooser:
                out += ("chooser: " + ", ".join(intent["candidates"]) + "\n")
            if op == "broadcast" and not intent["component"]:
                out += f"Broadcast completed: {len(intent['candidates'])} receivers\n"
            if intent["wait"]:
                out += "Status: ok\nWaitTime: 1\n"
            return 0, out, ""
        if op in ("force-stop", "kill", "kill-all"):
            pkg = a[-1]
            self.running = {k: v for k, v in self.running.items()
                            if not k.startswith(pkg)}
            self.tasks = [t for t in self.tasks
                          if not t["component"].startswith(pkg)]
            return 0, "", ""
        if op == "monitor":
            return 0, "Monitoring activity manager...  available commands:\n", ""
        if op == "stack":
            return self._am_stack(a[1:])
        if op == "task":
            return self._am_task(a[1:])
        if op == "get-current-user":
            return 0, f"{self.current_user}\n", ""
        if op in ("switch-user", "start-user", "stop-user"):
            if len(a) < 2 or not a[1].isdigit() or int(a[1]) not in self.users:
                return 1, "", f"am: user {a[1] if len(a) > 1 else ''} not found\n"
            if op == "switch-user":
                self.current_user = int(a[1])
            return 0, ("Success: user started\n" if op != "stop-user" else ""), ""
        if op == "profile" and len(a) >= 3:
            if a[1] == "start":
                self.files[a[-1]] = b"\x00TRACE" + hashlib.sha256(a[2].encode()).digest()
                return 0, "", ""
            if a[1] == "stop":
                return 0, "", ""
        if op == "dumpheap" and len(a) >= 3:
            self._allow("read", "heap:" + a[1])
            self.files[a[-1]] = b"JAVA PROFILE 1.0.3\x00" + hashlib.sha256(a[1].encode()).digest()
            return 0, "", ""
        if op == "instrument":
            return 0, "Time: 0.001\n\nOK (1 test)\n", ""
        if op == "trace-ipc" and len(a) >= 2 and a[1] in ("start", "stop"):
            return 0, f"IPC trace {a[1]}ed\n", ""
        if op in ("wait-for-broadcast-idle", "idle-maint", "get-config"):
            return 0, ("config: en-US\n" if op == "get-config" else ""), ""
        return 1, "", f"am: unknown command {op}\n"

    def _am_stack(self, a):
        if not a or a[0] == "list":
            if not self.tasks:
                return 0, "No stacks\n", ""
            return 0, "".join(
                f"Stack id={t['stack']}: type=standard mode=fullscreen\n"
                f"  Task id={t['id']}: {t['component']}\n" for t in self.tasks), ""
        if a[0] == "info" and len(a) > 1:
            rows = [t for t in self.tasks if str(t["stack"]) == a[1]]
            if not rows:
                return 1, "", f"am: stack {a[1]} not found\n"
            return 0, f"stackId={a[1]} tasks={[t['id'] for t in rows]}\n", ""
        if a[0] == "remove" and len(a) > 1:
            self.tasks = [t for t in self.tasks if str(t["stack"]) != a[1]]
            return 0, "", ""
        if a[0] == "move-task" and len(a) >= 3:
            for t in self.tasks:
                if str(t["id"]) == a[1]:
                    t["stack"] = int(a[2])
                    return 0, "", ""
            return 1, "", "am: task not found\n"
        return 1, "", f"am stack: unknown command {a[0]}\n"

    def _am_task(self, a):
        if not a or a[0] == "list":
            return 0, "".join(f"Task id={t['id']} stack={t['stack']} "
                              f"{t['component']} locked={t['locked']}\n"
                              for t in self.tasks), ""
        if a[0] == "lock" and len(a) > 1:
            for t in self.tasks:
                if str(t["id"]) == a[1]:
                    t["locked"] = True
                    return 0, "", ""
            return 1, "", "am: task not found\n"
        if a[0] == "stop-lock-task":
            for t in self.tasks:
                t["locked"] = False
            return 0, "", ""
        if a[0] in ("move-to-front", "remove") and len(a) > 1:
            rows = [t for t in self.tasks if str(t["id"]) == a[1]]
            if not rows:
                return 1, "", "am: task not found\n"
            if a[0] == "remove":
                self.tasks.remove(rows[0])
            return 0, "", ""
        return 1, "", f"am task: unknown command {a[0]}\n"

    _cmd_activity = _cmd_am

    # phase4：pm 版本面。模型口径：<pkg>-<x.y.z>.apk 带版本，
    # 无版本后缀不做降级判定、替换保留旧版本。
    @staticmethod
    def _parse_apk(path):
        base = path.split("/")[-1].removesuffix(".apk")
        m = re.fullmatch(r"(.+?)-(\d+(?:\.\d+)*)", base)
        if m:
            return m.group(1), m.group(2)
        return base, None

    @staticmethod
    def _version_key(version):
        return tuple(int(x) if x.isdigit() else 0
                     for x in str(version).split("."))

    def _install_check(self, pkg, version, opts):
        if pkg in self.packages and not opts["replace"]:
            return "INSTALL_FAILED_ALREADY_EXISTS"
        if pkg in self.packages and version is not None \
                and not opts["downgrade"] \
                and self._version_key(version) < \
                self._version_key(self.packages[pkg]["version"]):
            return "INSTALL_FAILED_VERSION_DOWNGRADE"
        return None

    def _install_apply(self, pkg, version, opts):
        entry = self.packages.setdefault(
            pkg, {"version": version or "1", "enabled": True, "permissions": {}})
        if version is not None:
            entry["version"] = version
        entry.update({"grant_all": opts["grant_all"],
                      "test_only": opts["test_only"],
                      "installer": opts["installer"]})
        entry.setdefault("users", set()).add(opts["user"])
        if opts["grant_all"]:
            for perm in entry["permissions"]:
                entry["permissions"][perm] = True
        self.kept_data.discard(pkg)

    def _parse_install_opts(self, args):
        """install/install-create 共用选项面（phase3 口径单源）。
        返回 (opts, rest, err_tuple_or_None)。"""
        opts = {"replace": False, "grant_all": False, "downgrade": False,
                "test_only": False, "user": self.current_user,
                "installer": None}
        rest, i = [], 0
        while i < len(args):
            tok = args[i]
            if tok in ("-r", "-g", "-d", "-t", "-s", "-f"):
                opts[{"-r": "replace", "-g": "grant_all", "-d": "downgrade",
                      "-t": "test_only"}.get(tok, "replace")] = True
                i += 1
            elif tok == "--user" and i + 1 < len(args):
                if not args[i + 1].isdigit() \
                        or int(args[i + 1]) not in self.users:
                    return opts, rest, (
                        1, "Failure [INSTALL_FAILED_USER_RESTRICTED]\n", "")
                opts["user"] = int(args[i + 1]); i += 2
            elif tok == "-i" and i + 1 < len(args):
                opts["installer"] = args[i + 1]; i += 2
            elif tok == "-S" and i + 1 < len(args):
                if not args[i + 1].isdigit():
                    return opts, rest, (1, "", "pm: bad -S size\n")
                opts["size"] = int(args[i + 1]); i += 2
            elif tok.startswith("-"):
                return opts, rest, (1, "", f"pm: unknown option {tok}\n")
            else:
                rest.append(tok); i += 1
        return opts, rest, None

    def _pm_install_session(self, op, a):
        """phase5 install session 两段式：create 建会话、write 逐 split
        登记（不落包）、commit 全校验原子落包、abandon 真删会话。
        commit 失败为终态（会话移除、包不落），模型口径登记。"""
        if op == "install-create":
            opts, rest, err = self._parse_install_opts(a[1:])
            if err:
                return err
            if rest:
                return 1, "", f"pm: unexpected argument {rest[0]}\n"
            sid = self._next_session
            self._next_session += 1
            self.install_sessions[sid] = {"opts": opts, "apks": [],
                                          "splits": set()}
            return 0, f"Success: created install session [{sid}]\n", ""
        # write/commit/abandon 首参为 session id（write 可带 -S size）
        args = list(a[1:])
        if op == "install-write" and args[:1] == ["-S"]:
            if len(args) < 2 or not args[1].isdigit():
                return 1, "", "pm: bad -S size\n"
            args = args[2:]
        if not args or not args[0].isdigit() \
                or int(args[0]) not in self.install_sessions:
            return 1, "", f"pm: install session {args[0] if args else ''} not found\n"
        sid = int(args[0])
        session = self.install_sessions[sid]
        if op == "install-abandon":
            del self.install_sessions[sid]   # 真删
            return 0, "Success\n", ""
        if op == "install-write":
            if len(args) < 3:
                return 1, "", "usage: pm install-write SESSION SPLIT PATH\n"
            split, path = args[1], args[2]
            if split in session["splits"]:
                return 1, f"Failure [INSTALL_FAILED_DUPLICATE_SPLIT {split}]\n", ""
            session["splits"].add(split)
            session["apks"].append(self._parse_apk(path))
            return 0, f"Success: streamed {split}\n", ""
        # install-commit：空会话拒；全校验后原子落包（同 install-multiple）
        del self.install_sessions[sid]
        if not session["apks"]:
            return 1, "Failure [INSTALL_FAILED_INVALID_APK]\n", ""
        pkgs = [p for p, _ in session["apks"]]
        if len(set(pkgs)) != len(pkgs):
            return 1, "Failure [INSTALL_FAILED_DUPLICATE_PACKAGE]\n", ""
        for pkg, version in session["apks"]:
            err = self._install_check(pkg, version, session["opts"])
            if err:
                return 1, f"Failure [{err}]\n", ""
        for pkg, version in session["apks"]:
            self._install_apply(pkg, version, session["opts"])
        return 0, "Success\n", ""

    def _cmd_pm(self, a, env, cwd, stdin):
        if not a:
            return 1, "", "usage: pm list|install|uninstall|grant|revoke ...\n"
        op = a[0]
        if op == "list":
            what = a[1] if len(a) > 1 else "packages"
            if what == "packages":
                return 0, "".join(f"package:{p}\n" for p in sorted(self.packages)), ""
            if what == "features":
                return 0, ("feature:android.software.leanback\n"
                           "feature:android.hardware.wifi\n"
                           "feature:android.software.sip\n"), ""
            if what == "libraries":
                return 0, "library:android.test.runner\nlibrary:org.apache.http.legacy\n", ""
            if what == "users":
                return 0, "".join(f"UserInfo{{{u}:{v['name']}:13}}\n"
                                  for u, v in sorted(self.users.items())), ""
            if what == "permission-groups":
                return 0, "permission group:android.permission-group.CAMERA\n", ""
            if what == "permissions":
                perms = sorted({p for v in self.packages.values() for p in v["permissions"]})
                return 0, "".join(f"permission:{p}\n" for p in perms), ""
            return 0, "", ""
        if op == "path":
            pkg = a[-1]
            if pkg not in self.packages:
                return 1, "", ""
            return 0, f"package:/data/app/{pkg}/base.apk\n", ""
        if op in ("install-create", "install-write", "install-commit",
                  "install-abandon"):
            return self._pm_install_session(op, a)
        if op == "set-preferred-activity":
            if len(a) < 3:
                return 1, "", "usage: pm set-preferred-activity ACTION COMPONENT\n"
            try:
                self.set_preferred_activity(a[1], a[2])
            except AdbShellError as e:
                return 1, "", f"pm: {e}\n"
            return 0, f"Success: preferred {a[2]} for {a[1]}\n", ""
        if op in ("install", "install-existing", "install-multiple"):
            # phase3 选项面：-r/-g/-d/-t/-s/-f/--user/-i，未知选项响亮拒
            opts, rest, err = self._parse_install_opts(a[1:])
            if err:
                return err
            if not rest:
                return 1, "", "pm: missing package\n"
            if op == "install-existing":
                pkg = rest[-1].removesuffix(".apk").split("/")[-1]
                if pkg not in self.packages:
                    return 1, f"Package {pkg} doesn't exist\n", ""
                self.packages[pkg].setdefault("users", set()).add(opts["user"])
                return 0, f"Package {pkg} installed for user: {opts['user']}\n", ""
            # phase4：install-multiple 原子——全校验后才落包
            apks = [self._parse_apk(p) for p in
                    (rest if op == "install-multiple" else rest[-1:])]
            pkgs = [p for p, _ in apks]
            if len(set(pkgs)) != len(pkgs):
                return 1, "Failure [INSTALL_FAILED_DUPLICATE_PACKAGE]\n", ""
            for pkg, version in apks:
                err = self._install_check(pkg, version, opts)
                if err:
                    return 1, f"Failure [{err}]\n", ""
            for pkg, version in apks:
                self._install_apply(pkg, version, opts)
            return 0, "Success\n", ""
        if op == "uninstall":
            keep = "-k" in a
            pkg = [x for x in a[1:] if not x.startswith("-")][-1]
            if self.packages.pop(pkg, None) is None:
                return 1, "Failure [DELETE_FAILED_INTERNAL_ERROR]\n", ""
            if keep:
                self.kept_data.add(pkg)
            return 0, "Success\n", ""
        if op in ("grant", "revoke") and len(a) >= 3:
            pkg, perm = a[1], a[2]
            if pkg not in self.packages:
                return 1, "", f"Unknown package: {pkg}\n"
            self.packages[pkg]["permissions"][perm] = (op == "grant")
            return 0, "", ""
        if op == "clear":
            pkg = a[-1]
            if pkg not in self.packages:
                return 1, "", f"Unknown package: {pkg}\n"
            self._allow("delete", "appdata:" + pkg)
            return 0, "Success\n", ""
        if op in ("enable", "disable", "disable-user", "hide", "unhide"):
            pkg = a[-1]
            if pkg not in self.packages:
                return 1, "", f"Unknown package: {pkg}\n"
            self.packages[pkg]["enabled"] = op in ("enable", "unhide")
            return 0, f"Package {pkg} new state: {'enabled' if self.packages[pkg]['enabled'] else 'disabled'}\n", ""
        if op == "dump" and len(a) > 1:
            pkg = a[-1]
            if pkg not in self.packages:
                return 1, "", f"Unable to find package: {pkg}\n"
            v = self.packages[pkg]
            return 0, (f"Package [{pkg}]:\n    versionName={v['version']}\n"
                       f"    enabled={v['enabled']} suspended={v.get('suspended', False)}\n"
                       f"    compiled={v.get('compiled', 'unknown')}\n"
                       f"    harmfulAppWarning={v.get('harmful', '')}\n"), ""
        if op == "compile":
            mode, pkg = "verify", None
            i = 1
            while i < len(a):
                if a[i] == "-m" and i + 1 < len(a):
                    mode = a[i + 1]; i += 2
                elif a[i].startswith("-"):
                    i += 1
                else:
                    pkg = a[i]; i += 1
            if mode not in ("verify", "quicken", "speed", "speed-profile", "everything"):
                return 1, "", f"pm: unknown compiler filter {mode}\n"
            targets = list(self.packages) if pkg in (None, "-a") else [pkg]
            for t in targets:
                if t not in self.packages:
                    return 1, "", f"Unknown package: {t}\n"
                self.packages[t]["compiled"] = mode
            return 0, "Success\n", ""
        if op == "bg-dexopt-job":
            for v in self.packages.values():
                v.setdefault("compiled", "speed-profile")
            return 0, "Success\n", ""
        if op == "trim-caches" and len(a) > 1:
            if not re.fullmatch(r"\d+[KMG]?", a[1]):
                return 1, "", "pm: bad size\n"
            return 0, "", ""
        if op in ("suspend", "unsuspend") and len(a) > 1:
            pkg = a[-1]
            if pkg not in self.packages:
                return 1, "", f"Unknown package: {pkg}\n"
            self.packages[pkg]["suspended"] = op == "suspend"
            return 0, f"Package {pkg} new suspended state: {op == 'suspend'}\n", ""
        if op == "set-permission-flags" and len(a) >= 4:
            pkg = a[1]
            if pkg not in self.packages:
                return 1, "", f"Unknown package: {pkg}\n"
            self.packages[pkg].setdefault("perm_flags", {})[a[2]] = a[3]
            return 0, "", ""
        if op == "get-permission-flags" and len(a) >= 3:
            flags = self.packages.get(a[1], {}).get("perm_flags", {}).get(a[2], "")
            return 0, flags + "\n", ""
        if op == "set-install-location" and len(a) > 1:
            if a[1] not in ("0", "1", "2"):
                return 1, "", "pm: bad install location\n"
            self.install_location = int(a[1])
            return 0, "", ""
        if op == "get-install-location":
            names = {0: "auto", 1: "internal", 2: "external"}
            return 0, f"{self.install_location}[{names[self.install_location]}]\n", ""
        if op == "create-user":
            name = a[-1] if a[-1] != "create-user" else "user"
            utype = "android.os.usertype.full.SECONDARY"
            if "--user-type" in a:
                utype = a[a.index("--user-type") + 1]
            uid = self._next_user
            self._next_user += 1
            self.users[uid] = {"name": name, "type": utype}
            return 0, f"Success: created user id {uid}\n", ""
        if op == "remove-user" and len(a) > 1:
            if not a[1].isdigit() or int(a[1]) not in self.users or int(a[1]) == 0:
                return 1, "", f"pm: user {a[1]} not found\n"
            del self.users[int(a[1])]
            return 0, "Success: removed user\n", ""
        if op == "reconcile-secondary-dex-files":
            return 0, "Success\n", ""
        if op == "set-harmful-app-warning" and len(a) >= 3:
            pkg = a[1]
            if pkg not in self.packages:
                return 1, "", f"Unknown package: {pkg}\n"
            self.packages[pkg]["harmful"] = " ".join(a[2:])
            return 0, "", ""
        if op in ("query-activities", "query-services", "query-receivers"):
            rest = [x for x in a[1:] if x != "--brief"]
            if rest:
                # phase4：带 Intent 选项按 intent-filter 真解析
                try:
                    intent = self._parse_intent(rest)
                except AdbShellError as e:
                    return 1, "", f"pm: {e}\n"
                kind = {"query-activities": "activity",
                        "query-services": "service",
                        "query-receivers": "receiver"}[op]
                return 0, "".join(c + "\n" for c in
                                  self._resolve_intent(intent, kind)), ""
            return 0, "".join(f"{p}/.Main\n" for p in sorted(self.packages)), ""
        if op == "set-home-activity" and len(a) > 1:
            # phase5：home 偏好登记到 MAIN action 偏好面
            try:
                self.set_preferred_activity(
                    "android.intent.action.MAIN", a[-1])
            except AdbShellError as e:
                return 1, "", f"pm: {e}\n"
            return 0, f"Success: {a[-1]}\n", ""
        return 1, "", f"pm: unknown command {op}\n"


    _cmd_package = _cmd_pm

    # ------------------------------------------------------------ 服务面
    def _wifi_entry(self, ssid, security, extra):
        """phase5：connect/add 共用校验单源（phase3/4 口径）。
        返回 (entry, err_str)；已保存网络凭据可复用。"""
        kv, password = {}, None
        for tok in extra:
            if "=" in tok:
                k, v = tok.split("=", 1)
                kv[k] = v
            elif password is None:
                password = tok
            else:
                return None, f"bad argument {tok}"
        password = kv.pop("password", password)
        if security not in ("open", "wep", "wpa2", "wpa3",
                            "wpa2-eap", "wpa3-eap"):
            return None, f"bad security {security}"
        saved = self.wifi_state["saved"].get(ssid)
        entry = {"security": security}
        if security.endswith("-eap"):
            eap = kv.get("eap", (saved or {}).get("eap", "PEAP"))
            if eap not in ("PEAP", "TTLS", "TLS", "PWD", "SIM", "AKA"):
                return None, f"bad eap method {eap}"
            identity = kv.get("identity", (saved or {}).get("identity"))
            if not identity:
                return None, "eap identity required"
            if eap == "TLS":
                if not kv.get("cert") and not (saved or {}).get("cert"):
                    return None, "eap TLS cert required"
            elif password is None and not saved:
                return None, "password required"
            entry.update({"identity": identity, "eap": eap})
            for k in ("phase2", "cert", "ca", "anonymous"):
                if kv.get(k):
                    entry[k] = kv[k]
                elif saved and saved.get(k):
                    entry[k] = saved[k]
        elif kv:
            return None, "eap options need eap security"
        else:
            if security != "open" and password is None and not saved:
                return None, "password required"
            if security in ("wpa2", "wpa3") and password is not None \
                    and len(password) < 8:
                return None, "password too short"
        return entry, None

    def _wifi_save(self, ssid, entry):
        """保存网络并分配稳定 id（更新保留原 id）。"""
        old = self.wifi_state["saved"].get(ssid)
        if old and "id" in old:
            entry["id"] = old["id"]
        else:
            entry["id"] = self._next_wifi_id
            self._next_wifi_id += 1
        self.wifi_state["saved"][ssid] = entry
        return entry

    def _cmd_cmd(self, a, env, cwd, stdin):
        if not a or a[0] in ("-l", "list"):
            return 0, "Currently running services:\n" + "".join(
                f"  {s}\n" for s in self.services), ""
        svc, rest = a[0], a[1:]
        if svc not in self.services:
            return 1, "", f"cmd: Can't find service: {svc}\n"
        if svc == "activity":
            return self._cmd_am(rest, env, cwd, stdin)
        if svc == "package":
            return self._cmd_pm(rest, env, cwd, stdin)
        if svc == "window":
            return self._cmd_wm(rest, env, cwd, stdin)
        if svc == "input":
            return self._cmd_input(rest, env, cwd, stdin)
        if svc == "ime":
            return self._cmd_ime(rest, env, cwd, stdin)
        if svc == "appops":
            return self._cmd_appops(rest, env, cwd, stdin)
        if svc == "device_config":
            return self._cmd_device_config(rest, env, cwd, stdin)
        if svc == "statusbar":
            op = rest[0] if rest else ""
            if op in ("expand-notifications", "expand-settings"):
                self.statusbar_state = "expanded"
                return 0, "", ""
            if op == "collapse":
                self.statusbar_state = "collapsed"
                return 0, "", ""
            if op == "get-status-bar-config":
                return 0, f"state={self.statusbar_state}\n", ""
            return 1, "", f"cmd statusbar: unknown command {op}\n"
        if svc == "wifi":
            op = rest[0] if rest else "status"
            if op == "status":
                conn = self.wifi_state["connected"]
                extra = f", connected to {conn}" if conn else ""
                return 0, f"Wifi is {'enabled' if self.svc['wifi'] else 'disabled'}{extra}\n", ""
            if op == "set-wifi-enabled" and len(rest) > 1:
                if rest[1] not in ("enabled", "disabled"):
                    return 1, "", "cmd wifi: bad state\n"
                self.svc["wifi"] = rest[1] == "enabled"
                if not self.svc["wifi"]:
                    self.wifi_state["connected"] = None
                return 0, "", ""
            if op == "start-scan":
                return (0, "", "") if self.svc["wifi"] else (1, "", "cmd wifi: wifi disabled\n")
            if op == "list-scan-results":
                return 0, "".join(f"{n['ssid']} {n['security']} {n['rssi']}\n"
                                  for n in self.wifi_scan), ""
            if op in ("connect-network", "add-network") and len(rest) >= 3:
                # phase3 连接状态机 + phase4 EAP + phase5 add-network：
                # add 只保存不连接（wifi 关也可保存），connect 须 wifi 开
                ssid, security, extra = rest[1], rest[2], rest[3:]
                if op == "connect-network" and not self.svc["wifi"]:
                    # 坏 security 仍先响亮拒（phase3 口径）
                    if security not in ("open", "wep", "wpa2", "wpa3",
                                        "wpa2-eap", "wpa3-eap"):
                        return 1, "", f"cmd wifi: bad security {security}\n"
                    return 1, "", "cmd wifi: wifi disabled\n"
                entry, err = self._wifi_entry(ssid, security, extra)
                if err:
                    return 1, "", f"cmd wifi: {err}\n"
                self._wifi_save(ssid, entry)
                if op == "add-network":
                    return 0, f"added network {ssid} id={entry['id']}\n", ""
                self.wifi_state["transitions"] = ["connecting", "connected"]
                self.wifi_state["connected"] = ssid
                return 0, f"connected to {ssid}\n", ""
            if op == "disconnect":
                self.wifi_state["connected"] = None
                self.wifi_state["transitions"] = ["disconnected"]
                return 0, "", ""
            if op == "list-networks":
                # phase5 详情面：id ssid security 状态 [identity=.. eap=..]
                rows = []
                for ssid, v in sorted(self.wifi_state["saved"].items(),
                                      key=lambda kv: kv[1].get("id", 0)):
                    state = ("connected"
                             if self.wifi_state["connected"] == ssid
                             else "saved")
                    detail = ""
                    if v.get("identity"):
                        detail += f" identity={v['identity']}"
                    if v.get("eap"):
                        detail += f" eap={v['eap']}"
                    rows.append(f"{v.get('id', 0)} {ssid} {v['security']} "
                                f"{state}{detail}\n")
                return 0, "".join(rows), ""
            if op == "forget-network" and len(rest) > 1:
                if self.wifi_state["saved"].pop(rest[1], None) is None:
                    return 1, "", "cmd wifi: network not saved\n"
                if self.wifi_state["connected"] == rest[1]:
                    self.wifi_state["connected"] = None
                return 0, "", ""
            if op in ("set-scan-always-available", "get-poll-rssi"):
                return 0, "", ""
            return 1, "", f"cmd wifi: unknown command {op}\n"
        if svc in ("bluetooth", "nfc"):
            op = rest[0] if rest else "status"
            if op in ("enable", "disable"):
                self.svc[svc] = op == "enable"
                return 0, "", ""
            if op == "status":
                return 0, f"{svc} is {'enabled' if self.svc[svc] else 'disabled'}\n", ""
            return 1, "", f"cmd {svc}: unknown command {op}\n"
        if svc == "telephony":
            op = rest[0] if rest else ""
            if op in ("get-imei", "get-device-id"):
                return 0, "000000000000000\n", ""
            if op in ("data", "set-allowed-network-types-for-users"):
                return 0, "", ""
            return 1, "", f"cmd telephony: unknown command {op}\n"
        if svc == "power":
            op = rest[0] if rest else ""
            if op in ("set-mode", "set-fixed-performance-mode-enabled",
                      "set-adaptive-power-saver-enabled", "go-to-sleep",
                      "wake-up", "user-activity"):
                return 0, "", ""
            if op == "":
                return 0, "mWakefulness=Awake\n", ""
            return 1, "", f"cmd power: unknown command {op}\n"
        if svc == "display":
            op = rest[0] if rest else ""
            if op == "get-displays":
                w, h = self.wm["size"]
                return 0, f"Display 0: {w}x{h} density={self.wm['density']}\n", ""
            if op in ("set-user-rotation", "set-ignore-orientation-request",
                      "set-match-content-frame-rate-pref"):
                return 0, "", ""
            return 1, "", f"cmd display: unknown command {op}\n"
        if svc == "role":
            op = rest[0] if rest else ""
            if op == "add-role-holder" and len(rest) >= 3:
                self.roles.setdefault(rest[1], [])
                if rest[2] not in self.roles[rest[1]]:
                    self.roles[rest[1]].append(rest[2])
                return 0, "", ""
            if op == "remove-role-holder" and len(rest) >= 3:
                holders = self.roles.get(rest[1], [])
                if rest[2] in holders:
                    holders.remove(rest[2])
                return 0, "", ""
            if op == "get-role-holders" and len(rest) >= 2:
                return 0, "".join(h + "\n" for h in self.roles.get(rest[1], [])), ""
            return 1, "", f"cmd role: unknown command {op}\n"
        if svc == "user":
            op = rest[0] if rest else "list"
            if op == "list":
                return 0, "".join(f"UserInfo{{{u}:{v['name']}:13}} type={v['type']}\n"
                                  for u, v in sorted(self.users.items())), ""
            if op == "create":
                return self._cmd_pm(["create-user"] + rest[1:], env, cwd, stdin)
            if op == "remove":
                return self._cmd_pm(["remove-user"] + rest[1:], env, cwd, stdin)
            if op == "switch":
                return self._cmd_am(["switch-user"] + rest[1:], env, cwd, stdin)
            return 1, "", f"cmd user: unknown command {op}\n"
        if svc == "notification":
            op = rest[0] if rest else "list"
            if op == "list":
                return 0, "".join(f"NotificationRecord(tag={t})\n"
                                  for t in sorted(self.notifications)), ""
            if op == "post":
                tag = rest[-2] if len(rest) >= 2 else "tag"
                self.notifications[tag] = rest[-1] if rest else ""
                return 0, "", ""
            if op == "cancel" and len(rest) > 1:
                self.notifications.pop(rest[1], None)
                return 0, "", ""
            return 1, "", f"cmd notification: unknown command {op}\n"
        if svc == "jobscheduler":
            op = rest[0] if rest else "list"
            if op in ("list", "get-job-state"):
                return 0, "jobs: 0 registered\n", ""
            if op in ("run", "cancel", "cancel-all"):
                return 0, "Running job (force)\n" if op == "run" else "", ""
            return 1, "", f"cmd jobscheduler: unknown command {op}\n"
        if svc == "alarm":
            op = rest[0] if rest else "list"
            if op == "list":
                return 0, "alarm: 0 pending alarms\n", ""
            if op == "set":
                return 0, "", ""
            return 1, "", f"cmd alarm: unknown command {op}\n"
        return 1, "", f"cmd: no shell command for service {svc}\n"

    def _cmd_service(self, a, env, cwd, stdin):
        if not a or a[0] == "list":
            return 0, f"Found {len(self.services)} services:\n" + "".join(
                f"{i}\t{s}: [android.os.IBinder]\n" for i, s in enumerate(self.services)), ""
        if a[0] == "check" and len(a) > 1:
            found = a[1] in self.services
            return 0, f"Service {a[1]}: {'found' if found else 'not found'}\n", ""
        if a[0] == "call" and len(a) > 2:
            if a[1] not in self.services:
                return 1, "", f"service: Service {a[1]} does not exist\n"
            return 0, "Result: Parcel(00000000 00000001   '........')\n", ""
        return 1, "", "usage: service list|check|call\n"

    def _cmd_dumpsys(self, a, env, cwd, stdin):
        if not a or a[0] in ("-l", "--list"):
            return 0, "Currently running services:\n" + "".join(
                f"  {s}\n" for s in self.services), ""
        if a[0] == "--help":
            return 0, "usage: dumpsys [--proto] [--pid] [--skip SERVICE] [SERVICE] [ARGS]\n", ""
        proto = "--proto" in a
        pid_only = "--pid" in a
        skip = None
        args = []
        i = 0
        while i < len(a):
            if a[i] in ("--proto", "--pid"):
                i += 1
            elif a[i] == "--skip" and i + 1 < len(a):
                skip = a[i + 1]; i += 2
            else:
                args.append(a[i]); i += 1
        if not args:
            rows = [x for x in self.services if x != skip]
            return 0, "".join(f"DUMP OF SERVICE {x}:\n" for x in rows), ""
        svc, svc_args = args[0], args[1:]
        if svc == skip:
            return 0, f"skipped {svc}\n", ""
        if svc not in self.services:
            return 1, "", f"Can't find service: {svc}\n"
        if pid_only:
            return 0, f"{1000 + self.services.index(svc)}\n", ""
        if proto:
            # 确定性 protobuf wire 形：field1=service 名，field2=uid varint
            name = svc.encode()
            raw = b"\x0a" + bytes([len(name)]) + name + b"\x10" + bytes(
                [self.uid & 0x7F | 0x80, self.uid >> 7])
            return 0, raw.decode("latin1"), ""
        extra = (" args=" + " ".join(svc_args)) if svc_args else ""
        top = " top activity: " + (self.tasks[-1]["component"] if self.tasks else "none") \
            if "top" in svc_args else ""
        return 0, (f"DUMP OF SERVICE {svc}:\n  identity={self.identity} "
                   f"uid={self.uid}{extra}{top}\n"), ""

    # ------------------------------------------------------------ 输入/窗口
    def _cmd_input(self, a, env, cwd, stdin):
        if not a:
            return 1, "", "usage: input text|keyevent|tap|swipe ...\n"
        op = a[0]
        ev = {"op": op, "args": a[1:]}
        if op == "tap" and len(a) >= 3:
            ev["x"], ev["y"] = int(a[1]), int(a[2])
        elif op == "swipe" and len(a) >= 5:
            ev["from"] = (int(a[1]), int(a[2])); ev["to"] = (int(a[3]), int(a[4]))
        elif op == "text" and len(a) >= 2:
            ev["text"] = a[1].replace("%s", " ")
        elif op == "keyevent" and len(a) >= 2:
            ev["key"] = a[1]
        elif op in ("draganddrop", "motionevent") and len(a) >= 5:
            ev["from"] = (int(a[1]), int(a[2])); ev["to"] = (int(a[3]), int(a[4]))
        elif op == "scroll" and len(a) >= 5:
            ev["x"], ev["y"] = int(a[1]), int(a[2])
            ev["dx"], ev["dy"] = float(a[3]), float(a[4])
        elif op in ("press", "roll") and len(a) >= 3:
            ev["x"], ev["y"] = int(a[1]), int(a[2])
        elif op == "keycombination" and len(a) >= 2:
            ev["keys"] = [int(x) for x in a[1:]]
        else:
            return 1, "", f"input: bad arguments for {op}\n"
        self._allow("write", "input:" + op)
        self.input_events.append(ev)
        return 0, "", ""

    def _cmd_wm(self, a, env, cwd, stdin):
        if not a:
            return 1, "", "usage: wm size|density|overscan ...\n"
        op = a[0]
        if op == "size":
            if len(a) > 1 and a[1] != "reset":
                m = re.fullmatch(r"(\d+)x(\d+)", a[1])
                if not m:
                    return 1, "", "wm: bad size\n"
                self.wm["size"] = (int(m[1]), int(m[2]))
            return 0, f"Physical size: {self.wm['size'][0]}x{self.wm['size'][1]}\n", ""
        if op == "density":
            if len(a) > 1 and a[1] != "reset":
                self.wm["density"] = int(a[1])
            return 0, f"Physical density: {self.wm['density']}\n", ""
        if op == "overscan":
            if len(a) > 1:
                self.wm["overscan"] = tuple(int(x) for x in a[1].split(","))
            return 0, "", ""
        if op == "dismiss-keyguard":
            return 0, "", ""
        if op == "scaling":
            if len(a) > 1:
                if a[1] not in ("off", "auto"):
                    return 1, "", "wm: bad scaling\n"
                self.wm["scaling"] = a[1]
            return 0, f"scaling={self.wm['scaling']}\n", ""
        if op in ("user-rotation", "fixed-to-user-rotation"):
            if len(a) > 1:
                self.wm["user_rotation"] = a[-1]
            return 0, f"user-rotation={self.wm['user_rotation']}\n", ""
        if op == "set-ignore-orientation-request":
            return 0, "", ""
        return 1, "", f"wm: unknown command {op}\n"

    _cmd_window = _cmd_wm

    def _cmd_ime(self, a, env, cwd, stdin):
        if not a or a[0] == "list":
            return 0, "".join(f"{i}:\n  mId={i}\n" for i in self.imes), ""
        if a[0] == "set" and len(a) > 1:
            if a[1] not in self.imes:
                return 1, "", f"Unknown input method {a[1]}\n"
            self.current_ime = a[1]
            return 0, f"Input method {a[1]} selected\n", ""
        if a[0] in ("enable", "disable") and len(a) > 1:
            if a[1] not in self.imes:
                return 1, "", f"Unknown input method {a[1]}\n"
            self.ime_enabled[a[1]] = a[0] == "enable"
            return 0, f"Input method {a[1]}: {'enabled' if a[0] == 'enable' else 'disabled'}\n", ""
        if a[0] == "reset":
            self.current_ime = self.imes[0]
            return 0, "", ""
        return 1, "", f"ime: unknown command {a[0]}\n"

    # ------------------------------------------------------------ appops/device_config
    def _cmd_appops(self, a, env, cwd, stdin):
        if len(a) >= 2 and a[0] == "get":
            ops = self.appops.get(a[1], {})
            return 0, "".join(f"{k}: {v}\n" for k, v in sorted(ops.items())) or "No operations.\n", ""
        if len(a) >= 4 and a[0] == "set":
            self.appops.setdefault(a[1], {})[a[2]] = a[3]
            return 0, "", ""
        if len(a) >= 2 and a[0] == "reset":
            self.appops.pop(a[1], None)
            return 0, "", ""
        return 1, "", "usage: appops get|set|reset PACKAGE [OP] [MODE]\n"

    def _cmd_device_config(self, a, env, cwd, stdin):
        if len(a) >= 2 and a[0] == "list":
            ns = self.device_config.get(a[1], {})
            return 0, "".join(f"{k}={v}\n" for k, v in sorted(ns.items())), ""
        if len(a) >= 3 and a[0] == "get":
            return 0, self.device_config.get(a[1], {}).get(a[2], "null") + "\n", ""
        if len(a) >= 4 and a[0] == "put":
            self.device_config.setdefault(a[1], {})[a[2]] = a[3]
            return 0, "", ""
        if len(a) >= 3 and a[0] == "delete":
            self.device_config.get(a[1], {}).pop(a[2], None)
            return 0, "", ""
        return 1, "", "usage: device_config get|put|delete|list NAMESPACE [KEY] [VALUE]\n"

    # ------------------------------------------------------------ 媒体/日志
    def _png(self):
        w, h = self.wm["size"]
        return (b"\x89PNG\r\n\x1a\n" + hashlib.sha256(f"{w}x{h}".encode()).digest())

    def _cmd_screencap(self, a, env, cwd, stdin):
        path = next((x for x in a if not x.startswith("-")), None)
        data = self._png()
        self._allow("read", "display")
        if path:
            self.files[path] = data
            return 0, "", ""
        return 0, data.decode("latin1"), ""

    def _cmd_screenrecord(self, a, env, cwd, stdin):
        path, i = None, 0
        while i < len(a):
            if a[i] in ("--size", "--bit-rate", "--time-limit", "--rotate"):
                i += 2
            elif a[i].startswith("-"):
                i += 1
            else:
                path = a[i]; break
        if not path:
            return 1, "", "usage: screenrecord [options] <filename>\n"
        self.recording = {"path": path, "args": a}
        self.files[path] = b"\x00\x00\x00\x18ftypmp42" + hashlib.sha256(path.encode()).digest()
        return 0, "", ""

    def log_write(self, buffer, prio, tag, msg, pid=1000, tid=None):
        self._log_seq += 1
        self.log.append((buffer, prio, tag, msg, pid, tid or pid, self._log_seq))

    def _cmd_logcat(self, a, env, cwd, stdin):
        if "-c" in a:
            self.log.clear()
            return 0, "", ""
        if "-g" in a:
            return 0, (f"main: ring buffer is {self.log_buffer_size} "
                       f"({len(self.log)} entries)\n"), ""
        if "-G" in a:
            self.log_buffer_size = a[a.index("-G") + 1]
            return 0, "", ""
        if "-S" in a or "--statistics" in a:
            counts = {}
            for r in self.log:
                counts[r[2]] = counts.get(r[2], 0) + 1
            return 0, "".join(f"{t}: {n}\n" for t, n in sorted(counts.items())), ""
        buf = "main"
        if "-b" in a:
            buf = a[a.index("-b") + 1]
        tail = None
        if "-t" in a:
            tail = int(a[a.index("-t") + 1])
        fmt = "brief"
        if "-v" in a:
            fmt = a[a.index("-v") + 1]
            if fmt not in ("brief", "process", "tag", "thread", "raw",
                           "time", "threadtime", "long"):
                return 1, "", f"logcat: unknown format {fmt}\n"
        spec = [x for x in a if ":" in x and not x.startswith("-")]
        rows = [r for r in self.log if r[0] == buf]
        if "--pid" in a:
            want = int(a[a.index("--pid") + 1])
            rows = [r for r in rows if r[4] == want]
        if "-e" in a:
            pat = re.compile(a[a.index("-e") + 1])
            rows = [r for r in rows if pat.search(r[3])]
        if spec:
            tag, prio = spec[0].split(":", 1)
            order = "VDIWEF"
            rows = [r for r in rows if (tag == "*" or r[2] == tag)
                    and order.index(r[1]) >= order.index(prio)]
        if tail is not None:
            rows = rows[-tail:]

        def render(r):
            _, prio, tag, msg, pid, tid, seq = r
            ts = f"01-01 00:00:{seq:02d}.000"
            if fmt == "raw":
                return msg + "\n"
            if fmt == "tag":
                return f"{prio}/{tag}: {msg}\n"
            if fmt == "process":
                return f"{prio}({pid:5d}) {msg}  ({tag})\n"
            if fmt == "thread":
                return f"{prio}({pid:5d}:{tid:5d}) {msg}\n"
            if fmt == "time":
                return f"{ts} {prio}/{tag}({pid:5d}): {msg}\n"
            if fmt == "threadtime":
                return f"{ts} {pid:5d} {tid:5d} {prio} {tag}: {msg}\n"
            if fmt == "long":
                return f"[ {ts} {pid:5d}:{tid:5d} {prio}/{tag} ]\n{msg}\n\n"
            return f"{prio}/{tag}: {msg}\n"

        out = "".join(render(r) for r in rows)
        if "-f" in a:
            path = a[a.index("-f") + 1]
            self._allow("write", path)
            self.files[path] = out.encode()
            return 0, "", ""
        return 0, out, ""

    # ------------------------------------------------------------ 缺失面补齐
    def _cmd_bmgr(self, a, env, cwd, stdin):
        if not a:
            return 1, "", "usage: bmgr backup|restore|list|transport|enable|run|cancel|wipe\n"
        op = a[0]
        if op == "list" and len(a) > 1 and a[1] == "transports":
            return 0, "".join(f"  * {t}\n" if t == self.backup["transport"]
                              else f"    {t}\n" for t in self.backup["transports"]), ""
        if op == "transport" and len(a) > 1:
            if a[1] not in self.backup["transports"]:
                return 1, "", f"Unknown transport {a[1]}\n"
            self.backup["transport"] = a[1]
            return 0, f"Selected transport {a[1]}\n", ""
        if op == "enable" and len(a) > 1:
            self.backup["enabled"] = a[1] == "true"
            return 0, f"Backup Manager currently {'enabled' if self.backup['enabled'] else 'disabled'}\n", ""
        if op in ("backup", "restore", "run", "cancel", "wipe"):
            if not self.backup["enabled"] and op in ("backup", "restore"):
                return 1, "", "Backup Manager is disabled\n"
            return 0, f"bmgr {op}: ok\n", ""
        return 1, "", f"bmgr: unknown command {op}\n"

    def _cmd_monkey(self, a, env, cwd, stdin):
        count = 1
        seed = 0
        pkg = None
        i = 0
        while i < len(a):
            if a[i] == "-p" and i + 1 < len(a):
                pkg = a[i + 1]; i += 2
            elif a[i] == "-s" and i + 1 < len(a):
                seed = int(a[i + 1]); i += 2
            elif a[i].isdigit():
                count = int(a[i]); i += 1
            else:
                i += 1
        if pkg and pkg not in self.packages:
            return 1, "", f"monkey: package {pkg} not found\n"
        # 确定性伪随机事件流（同 seed 同流）
        events = []
        x = seed or 1
        for _ in range(count):
            x = (1103515245 * x + 12345) % (2 ** 31)
            events.append(x % 4)
        self.input_events.extend({"op": "monkey", "kind": k} for k in events)
        return 0, f"Events injected: {count}\n## Network stats: elapsed time=0ms\n", ""

    def _cmd_uiautomator(self, a, env, cwd, stdin):
        if a and a[0] == "dump":
            path = a[1] if len(a) > 1 else "/sdcard/window_dump.xml"
            xml = ('<?xml version="1.0" encoding="UTF-8"?>'
                   f'<hierarchy rotation="0"><node index="0" package="com.seltran" '
                   f'bounds="[0,0][{self.wm["size"][0]},{self.wm["size"][1]}]" /></hierarchy>')
            self.files[path] = xml.encode()
            return 0, f"UI hierchary dumped to: {path}\n", ""
        if a and a[0] == "events":
            return 0, "", ""
        return 1, "", "usage: uiautomator dump|events|runtest\n"

    def _cmd_svc(self, a, env, cwd, stdin):
        if len(a) >= 2 and a[0] in self.svc and a[1] in ("enable", "disable"):
            self.svc[a[0]] = a[1] == "enable"
            return 0, "", ""
        if len(a) >= 2 and a[0] == "power" and a[1] in ("stayon", "reboot", "shutdown"):
            return 0, "", ""
        return 1, "", "usage: svc wifi|data|nfc|bluetooth enable|disable\n"

    def _cmd_content(self, a, env, cwd, stdin):
        if a and a[0] == "query":
            return 0, "Row: 0 _id=1\n", ""
        if a and a[0] in ("insert", "update", "delete", "call"):
            return 0, "", ""
        return 1, "", "usage: content query|insert|update|delete|call\n"

    def _cmd_cat(self, a, env, cwd, stdin):
        if not a:
            return 0, stdin.decode("utf-8", "replace"), ""
        out = ""
        for p in a:
            if p not in self.files:
                return 1, out, f"cat: {p}: No such file or directory\n"
            out += self.files[p].decode("utf-8", "replace")
        return 0, out, ""

    def _cmd_ls(self, a, env, cwd, stdin):
        paths = [x for x in a if not x.startswith("-")]
        names = sorted(self.files) + sorted(d for d in self.dirs if d != "/")
        if paths:
            prefix = paths[0].rstrip("/") + "/"
            names = sorted({n[len(prefix):].split("/")[0] for n in names
                            if n.startswith(prefix)})
            return 0, "".join(n + "\n" for n in names), ""
        return 0, "".join(p + "\n" for p in sorted(self.files)), ""

    def _cmd_rm(self, a, env, cwd, stdin):
        for p in [x for x in a if not x.startswith("-")]:
            if self.files.pop(p, None) is None and "-f" not in a:
                return 1, "", f"rm: {p}: No such file or directory\n"
            self._allow("delete", p)
        return 0, "", ""

    def _cmd_echo(self, a, env, cwd, stdin):
        return 0, " ".join(a) + "\n", ""

    def _cmd_id(self, a, env, cwd, stdin):
        return 0, (f"uid={self.uid}({self.identity}) gid={self.uid}({self.identity}) "
                   f"groups={self.uid}({self.identity}) context=u:r:{self.identity}:s0\n"), ""

    def _cmd_whoami(self, a, env, cwd, stdin):
        return 0, self.identity + "\n", ""

    # ------------------------------------------------------------ toybox 全集面
    TOYBOX = ("awk basename cat chmod chown cp cut date df dirname du echo "
              "env false find grep head id kill ln ls mkdir mv printf ps pwd "
              "readlink rm rmdir sed sleep sort stat tail tar top touch tr "
              "true uname uniq wc whoami xargs").split()

    def _cmd_toybox(self, a, env, cwd, stdin):
        if not a or a[0] in ("--long", "--help"):
            return 0, " ".join(self.TOYBOX) + "\n", ""
        if a[0] not in self.TOYBOX:
            return 127, "", f"toybox: {a[0]}: not found\n"
        return self.dispatch(" ".join(map(shlex.quote, a)), env, cwd, stdin)

    def _cmd_cp(self, a, env, cwd, stdin):
        paths = [x for x in a if not x.startswith("-")]
        if len(paths) < 2 or paths[0] not in self.files:
            return 1, "", "cp: missing source\n"
        self._allow("write", paths[1])
        self.files[paths[1]] = self.files[paths[0]]
        return 0, "", ""

    def _cmd_mv(self, a, env, cwd, stdin):
        paths = [x for x in a if not x.startswith("-")]
        if len(paths) < 2 or paths[0] not in self.files:
            return 1, "", "mv: missing source\n"
        self._allow("write", paths[1])
        self._allow("delete", paths[0])
        self.files[paths[1]] = self.files.pop(paths[0])
        return 0, "", ""

    def _cmd_mkdir(self, a, env, cwd, stdin):
        for path in [x for x in a if not x.startswith("-")]:
            if path in self.dirs and "-p" not in a:
                return 1, "", f"mkdir: {path}: File exists\n"
            self._allow("write", path)
            self.dirs.add(path)
        return 0, "", ""

    def _cmd_rmdir(self, a, env, cwd, stdin):
        for path in [x for x in a if not x.startswith("-")]:
            if path not in self.dirs:
                return 1, "", f"rmdir: {path}: No such file or directory\n"
            if any(f.startswith(path.rstrip("/") + "/") for f in self.files):
                return 1, "", f"rmdir: {path}: Directory not empty\n"
            self._allow("delete", path)
            self.dirs.discard(path)
        return 0, "", ""

    def _cmd_touch(self, a, env, cwd, stdin):
        for path in [x for x in a if not x.startswith("-")]:
            self._allow("write", path)
            self.files.setdefault(path, b"")
        return 0, "", ""

    def _cmd_stat(self, a, env, cwd, stdin):
        path = a[-1] if a else ""
        if path in self.files:
            return 0, f"  File: {path}\n  Size: {len(self.files[path])}\n", ""
        if path in self.dirs:
            return 0, f"  File: {path}\n  Size: 4096\n", ""
        return 1, "", f"stat: {path}: No such file or directory\n"

    def _cmd_wc(self, a, env, cwd, stdin):
        paths = [x for x in a if not x.startswith("-")]
        data = self.files.get(paths[0], b"") if paths else stdin
        if paths and paths[0] not in self.files:
            return 1, "", f"wc: {paths[0]}: No such file or directory\n"
        lines = data.count(b"\n")
        if "-l" in a:
            return 0, f"{lines} {paths[0] if paths else ''}\n", ""
        return 0, f"{lines} {len(data.split())} {len(data)} {paths[0] if paths else ''}\n", ""

    def _head_tail(self, a, stdin, head):
        n = 10
        paths = []
        i = 0
        while i < len(a):
            if a[i] == "-n" and i + 1 < len(a):
                n = int(a[i + 1]); i += 2
            elif a[i].startswith("-") and a[i][1:].isdigit():
                n = int(a[i][1:]); i += 1
            else:
                paths.append(a[i]); i += 1
        data = self.files.get(paths[0], b"") if paths else stdin
        if paths and paths[0] not in self.files:
            return 1, "", f"{'head' if head else 'tail'}: {paths[0]}: No such file\n"
        rows = data.decode("utf-8", "replace").splitlines(keepends=True)
        return 0, "".join(rows[:n] if head else rows[-n:]), ""

    def _cmd_head(self, a, env, cwd, stdin):
        return self._head_tail(a, stdin, True)

    def _cmd_tail(self, a, env, cwd, stdin):
        return self._head_tail(a, stdin, False)

    def _cmd_grep(self, a, env, cwd, stdin):
        if not a:
            return 2, "", "usage: grep PATTERN [FILE]\n"
        pat = re.compile(a[0])
        paths = [x for x in a[1:] if not x.startswith("-")]
        data = self.files.get(paths[0], b"") if paths else stdin
        hits = [ln for ln in data.decode("utf-8", "replace").splitlines()
                if pat.search(ln)]
        return (0 if hits else 1), "".join(h + "\n" for h in hits), ""

    def _cmd_printf(self, a, env, cwd, stdin):
        if not a:
            return 0, "", ""
        fmt = a[0].encode().decode("unicode_escape")
        rest = a[1:]
        out = fmt
        for v in rest:
            out = out.replace("%s", v, 1)
        return 0, out, ""

    def _cmd_basename(self, a, env, cwd, stdin):
        return 0, (a[0].rstrip("/").split("/")[-1] if a else "") + "\n", ""

    def _cmd_dirname(self, a, env, cwd, stdin):
        path = a[0].rstrip("/") if a else ""
        return 0, (path.rsplit("/", 1)[0] or "/") + "\n", ""

    def _cmd_true(self, a, env, cwd, stdin):
        return 0, "", ""

    def _cmd_false(self, a, env, cwd, stdin):
        return 1, "", ""

    def _cmd_uname(self, a, env, cwd, stdin):
        if "-a" in a:
            return 0, "Linux localhost 6.1.0-ukernel aarch64 Toybox\n", ""
        return 0, "Linux\n", ""

    def _cmd_date(self, a, env, cwd, stdin):
        return 0, "Thu Jan  1 00:00:00 UTC 1970\n", ""

    def _cmd_sleep(self, a, env, cwd, stdin):
        return 0, "", ""

    def _cmd_chmod(self, a, env, cwd, stdin):
        return 0, "", ""

    def _cmd_chown(self, a, env, cwd, stdin):
        return 0, "", ""

    def _cmd_ln(self, a, env, cwd, stdin):
        paths = [x for x in a if not x.startswith("-")]
        if len(paths) >= 2 and paths[0] in self.files:
            self.files[paths[1]] = self.files[paths[0]]
            return 0, "", ""
        return 1, "", "ln: missing source\n"

    def _cmd_readlink(self, a, env, cwd, stdin):
        return 1, "", ""

    # phase5 toybox 进程面：ps/top/kill 同源进程账，du/df 虚拟文件面
    def _processes(self):
        """进程账：init/shell 基线 + running 组件（pid 稳定分配、
        组件退出后回收账目）。RSS 为模型确定值，不冒充真计量。"""
        rows = [{"pid": 1, "user": "root", "ppid": 0, "rss": 2048,
                 "vsz": 8192, "state": "S", "name": "/init",
                 "component": None},
                {"pid": 2000, "user": self.identity, "ppid": 1,
                 "rss": 4096, "vsz": 16384, "state": "S",
                 "name": "/system/bin/sh", "component": None}]
        for comp in list(self._proc_pids):
            if comp not in self.running:
                del self._proc_pids[comp]
        for comp in sorted(self.running):
            if comp not in self._proc_pids:
                self._proc_pids[comp] = self._next_pid
                self._next_pid += 1
            rss = 8192 + (sum(comp.encode()) % 64) * 256
            rows.append({"pid": self._proc_pids[comp],
                         "user": comp.split("/")[0], "ppid": 1,
                         "rss": rss, "vsz": rss * 4, "state": "S",
                         "name": comp, "component": comp})
        return rows

    def _cmd_ps(self, a, env, cwd, stdin):
        want = None
        i = 0
        while i < len(a):
            if a[i] == "-p" and i + 1 < len(a):
                if not a[i + 1].isdigit():
                    return 1, "", f"ps: bad pid {a[i + 1]}\n"
                want = int(a[i + 1]); i += 2
            elif a[i] in ("-A", "-a", "-e", "-ef", "-aux"):
                i += 1
            else:
                return 1, "", f"ps: unknown option {a[i]}\n"
        rows = [r for r in self._processes()
                if want is None or r["pid"] == want]
        out = "USER PID PPID VSZ RSS S NAME\n" + "".join(
            f"{r['user']} {r['pid']} {r['ppid']} {r['vsz']} {r['rss']} "
            f"{r['state']} {r['name']}\n" for r in rows)
        if want is not None and not rows:
            return 1, out, f"ps: pid {want} not found\n"
        return 0, out, ""

    def _cmd_top(self, a, env, cwd, stdin):
        i = 0
        while i < len(a):
            if a[i] == "-n" and i + 1 < len(a):
                if not a[i + 1].isdigit() or int(a[i + 1]) < 1:
                    return 1, "", f"top: bad -n {a[i + 1]}\n"
                i += 2
            elif a[i] in ("-b", "-H", "-q"):
                i += 1
            else:
                return 1, "", f"top: unknown option {a[i]}\n"
        rows = sorted(self._processes(), key=lambda r: -r["rss"])
        total_rss = sum(r["rss"] for r in rows)
        out = (f"Tasks: {len(rows)} total, 1 running, "
               f"{len(rows) - 1} sleeping\n"
               f"Mem: {total_rss}K used (model)\n"
               "PID USER RSS S NAME\n" + "".join(
                   f"{r['pid']} {r['user']} {r['rss']} {r['state']} "
                   f"{r['name']}\n" for r in rows))
        return 0, out, ""

    def _cmd_kill(self, a, env, cwd, stdin):
        if a and a[0] in ("-l", "-L"):
            return 0, ("HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 "
                       "SEGV USR2 PIPE ALRM TERM\n"), ""
        pids = [x for x in a if not x.startswith("-")]
        if not pids:
            return 1, "", "usage: kill [-signal] pid...\n"
        procs = {r["pid"]: r for r in self._processes()}
        for tok in pids:
            if not tok.isdigit():
                return 1, "", f"kill: {tok}: bad pid\n"
            row = procs.get(int(tok))
            if row is None:
                return 1, "", f"kill: ({tok}) - No such process\n"
            if row["component"] is None:
                return 1, "", f"kill: ({tok}) - Operation not permitted\n"
            comp = row["component"]
            self._allow("delete", "process:" + comp)
            self.running.pop(comp, None)
            self._proc_pids.pop(comp, None)
            self.tasks = [t for t in self.tasks if t["component"] != comp]
        return 0, "", ""

    @staticmethod
    def _human_kib(kib):
        if kib >= 1024 * 1024:
            return f"{kib / (1024 * 1024):.1f}G"
        if kib >= 1024:
            return f"{kib / 1024:.1f}M"
        return f"{kib}K"

    def _cmd_du(self, a, env, cwd, stdin):
        summary, human, paths = False, False, []
        for tok in a:
            if tok.startswith("-") and tok != "-":
                for ch in tok[1:]:
                    if ch == "s":
                        summary = True
                    elif ch == "h":
                        human = True
                    elif ch == "a":
                        pass
                    else:
                        return 1, "", f"du: unknown option -{ch}\n"
            else:
                paths.append(tok)
        if not paths:
            paths = [cwd]
        out = []
        for path in paths:
            prefix = path.rstrip("/") + "/"
            hits = {p: len(b) for p, b in self.files.items()
                    if p == path or p.startswith(prefix)}
            if not hits and path not in self.dirs:
                return 1, "", f"du: {path}: No such file or directory\n"
            # 模型口径：1K 块向上取整（同 toybox du 缺省单位）
            def kib(n):
                return -(-n // 1024)
            if not summary and path not in self.files:
                for p in sorted(hits):
                    v = kib(hits[p])
                    out.append(f"{self._human_kib(v) if human else v}\t{p}\n")
            total = sum(kib(n) for n in hits.values())
            out.append(f"{self._human_kib(total) if human else total}"
                       f"\t{path}\n")
        return 0, "".join(out), ""

    def _cmd_df(self, a, env, cwd, stdin):
        human, paths = False, []
        for tok in a:
            if tok in ("-h", "--human-readable"):
                human = True
            elif tok in ("-k", "-P"):
                pass
            elif tok.startswith("-"):
                return 1, "", f"df: unknown option {tok}\n"
            else:
                paths.append(tok)
        # 模型容量：/data 64G、/sdcard 64G、/system 8G（1K 块）
        mounts = [("/dev/block/data", 64 * 1024 * 1024, "/data"),
                  ("/dev/block/sdcard", 64 * 1024 * 1024, "/sdcard"),
                  ("/dev/block/system", 8 * 1024 * 1024, "/system")]
        if paths:
            path = paths[0]
            if path not in self.files and path not in self.dirs \
                    and not any(p.startswith(path.rstrip("/") + "/")
                                for p in self.files):
                return 1, "", f"df: {path}: No such file or directory\n"
            mounts = [m for m in mounts
                      if path == m[2] or path.startswith(m[2] + "/")] \
                or [mounts[0]]
        rows = ["Filesystem 1K-blocks Used Available Use% Mounted on\n"]
        for dev, total, mount in mounts:
            used = -(-sum(len(b) for p, b in self.files.items()
                          if p.startswith(mount + "/")) // 1024)
            avail = total - used
            pct = int(used * 100 / total) if total else 0
            fmt = self._human_kib if human else str
            rows.append(f"{dev} {fmt(total)} {fmt(used)} {fmt(avail)} "
                        f"{pct}% {mount}\n")
        return 0, "".join(rows), ""

    def _cmd_pwd(self, a, env, cwd, stdin):
        return 0, cwd + "\n", ""

    def _cmd_env(self, a, env, cwd, stdin):
        return 0, "".join(f"{k}={v}\n" for k, v in sorted(env.items())), ""

    # phase3 toybox sed/awk/find/tar
    def _read_text(self, paths, stdin, cmd):
        if paths:
            if paths[0] not in self.files:
                raise AdbShellError(f"{paths[0]}: No such file or directory")
            return self.files[paths[0]].decode("utf-8", "replace")
        return stdin.decode("utf-8", "replace")

    def _cmd_sed(self, a, env, cwd, stdin):
        inplace = "-i" in a
        quiet = "-n" in a
        rest = [x for x in a if x not in ("-i", "-n")]
        if not rest:
            return 1, "", "usage: sed [-i] [-n] SCRIPT [FILE]\n"
        script, paths = rest[0], rest[1:]
        try:
            text = self._read_text(paths, stdin, "sed")
        except AdbShellError as e:
            return 1, "", f"sed: {e}\n"
        lines = text.splitlines()
        m = re.fullmatch(r"s/(.*)/(.*)/([gp]*)", script)
        if m:
            pat = re.compile(m.group(1))
            count = 0 if "g" in m.group(3) else 1
            out_lines = [pat.sub(m.group(2), ln, count=count) for ln in lines]
        elif re.fullmatch(r"\d+p", script):
            n = int(script[:-1])
            out_lines = [lines[n - 1]] if 1 <= n <= len(lines) else []
        elif re.fullmatch(r"\d+d", script):
            n = int(script[:-1])
            out_lines = [ln for i, ln in enumerate(lines, 1) if i != n]
        elif re.fullmatch(r"/(.*)/d", script):
            pat = re.compile(script[1:-2])
            out_lines = [ln for ln in lines if not pat.search(ln)]
        else:
            return 1, "", f"sed: bad script {script}\n"
        if quiet and not script.endswith("p"):
            out_lines = []
        out = "".join(ln + "\n" for ln in out_lines)
        if inplace:
            if not paths:
                return 1, "", "sed: -i needs file\n"
            self._allow("write", paths[0])
            self.files[paths[0]] = out.encode()
            return 0, "", ""
        return 0, out, ""

    def _cmd_awk(self, a, env, cwd, stdin):
        fs = None
        rest, i = [], 0
        while i < len(a):
            if a[i] == "-F" and i + 1 < len(a):
                fs = a[i + 1]; i += 2
            elif a[i].startswith("-F"):
                fs = a[i][2:]; i += 1
            else:
                rest.append(a[i]); i += 1
        if not rest:
            return 1, "", "usage: awk [-F SEP] PROGRAM [FILE]\n"
        prog, paths = rest[0], rest[1:]
        try:
            text = self._read_text(paths, stdin, "awk")
        except AdbShellError as e:
            return 1, "", f"awk: {e}\n"
        pat = None
        m = re.match(r"/(.*)/\s*\{(.*)\}$", prog)
        if m:
            pat, body = re.compile(m.group(1)), m.group(2).strip()
        else:
            m2 = re.fullmatch(r"\{(.*)\}", prog)
            if not m2:
                return 1, "", f"awk: bad program {prog}\n"
            body = m2.group(1).strip()
        pm = re.fullmatch(r"print\s*(.*)", body)
        if not pm:
            return 1, "", f"awk: unsupported {body}\n"
        exprs = [e.strip() for e in pm.group(1).split(",")] if pm.group(1) else ["$0"]
        out = []
        for nr, line in enumerate(text.splitlines(), 1):
            if pat and not pat.search(line):
                continue
            fields = line.split(fs) if fs else line.split()
            vals = []
            for e in exprs:
                if e == "$0":
                    vals.append(line)
                elif e == "NR":
                    vals.append(str(nr))
                elif e == "NF":
                    vals.append(str(len(fields)))
                elif re.fullmatch(r"\$\d+", e):
                    idx = int(e[1:]) - 1
                    vals.append(fields[idx] if 0 <= idx < len(fields) else "")
                else:
                    return 1, "", f"awk: unsupported expr {e}\n"
            out.append(" ".join(vals))
        return 0, "".join(v + "\n" for v in out), ""

    def _cmd_find(self, a, env, cwd, stdin):
        root = a[0] if a and not a[0].startswith("-") else "/"
        name_pat = a[a.index("-name") + 1] if "-name" in a else None
        type_want = a[a.index("-type") + 1] if "-type" in a else None
        prefix = root.rstrip("/")
        entries = [(d, "d") for d in sorted(self.dirs)
                   if d == root or d.startswith(prefix + "/")]
        entries += [(f, "f") for f in sorted(self.files)
                    if f.startswith(prefix + "/")]
        out = [p for p, t in entries
               if (name_pat is None or fnmatch.fnmatch(p.rsplit("/", 1)[-1], name_pat))
               and (type_want is None or t == type_want)]
        return 0, "".join(p + "\n" for p in sorted(out)), ""

    # phase4 toybox sort/uniq/cut/tr/xargs
    def _cmd_sort(self, a, env, cwd, stdin):
        flags = "".join(x[1:] for x in a if x.startswith("-"))
        paths = [x for x in a if not x.startswith("-")]
        try:
            text = self._read_text(paths, stdin, "sort")
        except AdbShellError as e:
            return 1, "", f"sort: {e}\n"
        lines = text.splitlines()
        if "n" in flags:
            def key(ln):
                m = re.match(r"\s*(-?\d+(?:\.\d+)?)", ln)
                return float(m.group(1)) if m else 0.0
            lines.sort(key=key)
        else:
            lines.sort()
        if "r" in flags:
            lines.reverse()
        if "u" in flags:
            seen, uniq = set(), []
            for ln in lines:
                if ln not in seen:
                    seen.add(ln)
                    uniq.append(ln)
            lines = uniq
        return 0, "".join(ln + "\n" for ln in lines), ""

    def _cmd_uniq(self, a, env, cwd, stdin):
        flags = "".join(x[1:] for x in a if x.startswith("-"))
        paths = [x for x in a if not x.startswith("-")]
        try:
            text = self._read_text(paths, stdin, "uniq")
        except AdbShellError as e:
            return 1, "", f"uniq: {e}\n"
        out, prev, count = [], None, 0
        for ln in text.splitlines() + [None]:
            if ln == prev:
                count += 1
                continue
            if prev is not None:
                if "d" in flags and count < 2:
                    pass
                elif "u" in flags and count > 1:
                    pass
                elif "c" in flags:
                    out.append(f"{count} {prev}")
                else:
                    out.append(prev)
            prev, count = ln, 1
        return 0, "".join(ln + "\n" for ln in out), ""

    def _cmd_cut(self, a, env, cwd, stdin):
        delim, fields, chars, paths = "\t", None, None, []
        i = 0
        while i < len(a):
            tok = a[i]
            if tok == "-d" and i + 1 < len(a):
                delim = a[i + 1]; i += 2
            elif tok.startswith("-d"):
                delim = tok[2:]; i += 1
            elif tok in ("-f", "-c") and i + 1 < len(a):
                if tok == "-f":
                    fields = a[i + 1]
                else:
                    chars = a[i + 1]
                i += 2
            elif tok.startswith("-f"):
                fields = tok[2:]; i += 1
            elif tok.startswith("-c"):
                chars = tok[2:]; i += 1
            elif tok.startswith("-"):
                return 1, "", f"cut: unknown option {tok}\n"
            else:
                paths.append(tok); i += 1
        spec = fields if fields is not None else chars
        if spec is None:
            return 1, "", "usage: cut -f LIST|-c LIST [FILE]\n"
        idx = []
        for part in spec.split(","):
            m = re.fullmatch(r"(\d+)(?:-(\d+))?", part)
            if not m or int(m.group(1)) < 1:
                return 1, "", f"cut: bad list {spec}\n"
            lo = int(m.group(1))
            hi = int(m.group(2)) if m.group(2) else lo
            idx.extend(range(lo, hi + 1))
        try:
            text = self._read_text(paths, stdin, "cut")
        except AdbShellError as e:
            return 1, "", f"cut: {e}\n"
        out = []
        for ln in text.splitlines():
            if fields is not None:
                cols = ln.split(delim)
                out.append(delim.join(cols[i - 1] for i in idx
                                      if i <= len(cols)))
            else:
                out.append("".join(ln[i - 1] for i in idx if i <= len(ln)))
        return 0, "".join(ln + "\n" for ln in out), ""

    @staticmethod
    def _tr_set(spec):
        chars, i = [], 0
        while i < len(spec):
            if i + 2 < len(spec) and spec[i + 1] == "-":
                lo, hi = ord(spec[i]), ord(spec[i + 2])
                chars.extend(chr(c) for c in range(lo, hi + 1))
                i += 3
            else:
                chars.append(spec[i])
                i += 1
        return chars

    def _cmd_tr(self, a, env, cwd, stdin):
        delete = "-d" in a
        sets = [x for x in a if x != "-d"]
        if not sets or (not delete and len(sets) < 2):
            return 1, "", "usage: tr [-d] SET1 [SET2]\n"
        src = self._tr_set(sets[0])
        text = stdin.decode("utf-8", "replace")
        if delete:
            return 0, "".join(c for c in text if c not in src), ""
        dst = self._tr_set(sets[1])
        table = {src[i]: dst[min(i, len(dst) - 1)] for i in range(len(src))}
        return 0, "".join(table.get(c, c) for c in text), ""

    def _cmd_xargs(self, a, env, cwd, stdin):
        per, repl, cmd = None, None, []
        i = 0
        while i < len(a):
            if a[i] == "-n" and i + 1 < len(a):
                if not a[i + 1].isdigit() or int(a[i + 1]) < 1:
                    return 1, "", "xargs: bad -n\n"
                per = int(a[i + 1]); i += 2
            elif a[i] == "-I" and i + 1 < len(a):
                repl = a[i + 1]; i += 2
            elif a[i].startswith("-") and not cmd:
                return 1, "", f"xargs: unknown option {a[i]}\n"
            else:
                cmd = a[i:]
                break
        cmd = cmd or ["echo"]
        text = stdin.decode("utf-8", "replace")
        outs, errs = [], []
        if repl:
            for ln in text.splitlines():
                argv = [x.replace(repl, ln) for x in cmd]
                rc, out, err = self.dispatch(
                    " ".join(map(shlex.quote, argv)), env, cwd)
                outs.append(out)
                errs.append(err)
                if rc != 0:
                    return rc, "".join(outs), "".join(errs)
            return 0, "".join(outs), "".join(errs)
        items = text.split()
        groups = [items[i:i + per] for i in range(0, len(items), per)] \
            if per else [items]
        for group in groups:
            argv = cmd + group
            rc, out, err = self.dispatch(
                " ".join(map(shlex.quote, argv)), env, cwd)
            outs.append(out)
            errs.append(err)
            if rc != 0:
                return rc, "".join(outs), "".join(errs)
        return 0, "".join(outs), "".join(errs)

    def _cmd_tar(self, a, env, cwd, stdin):
        mode, archive, dest, members = None, None, None, []
        gzip_flag = False
        i = 0
        while i < len(a):
            tok = a[i]
            if tok.startswith("-") and any(c in tok for c in "ctx"):
                mode = next(c for c in tok if c in "ctx")
                gzip_flag = "z" in tok
                if "f" in tok and i + 1 < len(a):
                    archive = a[i + 1]; i += 2; continue
                i += 1
            elif tok == "-C" and i + 1 < len(a):
                dest = a[i + 1]; i += 2
            elif tok == "-f" and i + 1 < len(a):
                archive = a[i + 1]; i += 2
            else:
                members.append(tok); i += 1
        if mode is None or archive is None:
            return 1, "", "usage: tar -c|-t|-x -f ARCHIVE [FILE...]\n"
        if mode == "c":
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf,
                              mode="w:gz" if gzip_flag else "w") as tf:
                for path in members:
                    if path not in self.files:
                        return 1, "", f"tar: {path}: No such file\n"
                    data = self.files[path]
                    info = tarfile.TarInfo(path.lstrip("/"))
                    info.size = len(data)
                    tf.addfile(info, io.BytesIO(data))
            self._allow("write", archive)
            self.files[archive] = buf.getvalue()
            return 0, "", ""
        if archive not in self.files:
            return 1, "", f"tar: {archive}: No such file\n"
        if gzip_flag and self.files[archive][:2] != b"\x1f\x8b":
            return 1, "", "tar: archive is not gzip\n"
        try:
            with tarfile.open(fileobj=io.BytesIO(self.files[archive]),
                              mode="r:gz" if gzip_flag else "r") as tf:
                if mode == "t":
                    return 0, "".join(n + "\n" for n in tf.getnames()), ""
                base = (dest or "/").rstrip("/")
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    path = base + "/" + member.name
                    self._allow("write", path)
                    self.files[path] = tf.extractfile(member).read()
                    parent = path.rsplit("/", 1)[0]
                    while parent:
                        self.dirs.add(parent)
                        parent = parent.rsplit("/", 1)[0]
                return 0, "", ""
        except (tarfile.TarError, OSError, EOFError) as e:
            return 1, "", f"tar: {e}\n"

    def state_json(self):
        return json.dumps({"props": self.props, "settings": self.settings,
                           "packages": sorted(self.packages), "svc": self.svc,
                           "files": sorted(self.files)}, sort_keys=True)

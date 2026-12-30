#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""自有桌面工作站模型 (clean-room, OPALDESK-OWN phase1)。

借鉴的只是公开架构思想: 一窗一独立虚拟屏 + 客户端窗口合成 +
shell 身份守护进程 + 跨设备投屏。实现、命名、协议均为自有设计,
不复制任何第三方代码/商标/图标。GPL-3.0-or-later, SELinux 只放行。

模型面 (非真机): 虚拟屏租约池与 LRU 休眠、四种工作模式
(desktop/stage/multitask/canvas)、窗口几何与吸附、拖动预览/提交
分离、工作区记忆、输入命中与坐标变换、投屏会话准入与所有权
代次、自有帧编解码。真 VirtualDisplay/Binder/编码器不在本模型。
"""
import hashlib
import struct

MAX_PAYLOAD = 16 * 1024 * 1024
FRAME_MAGIC = b"UKD1"          # 自有魔数, 非第三方协议
FRAME_VERSION = 1
_HEADER = struct.Struct(">4sBBHQI")   # magic, ver, type, flags, ts_us, len

MODES = ("desktop", "stage", "multitask", "canvas")
DPI_PRESETS = {"phone": 420, "tablet": 320, "desktop": 240}
ROLES = ("desktop", "catalog", "companion", "standalone")


class DWError(Exception):
    def __init__(self, errno, msg):
        super().__init__(msg)
        self.errno = errno
        self.msg = msg


def _bad(msg):
    raise DWError(-22, msg)     # -EINVAL


class Rect:
    __slots__ = ("x", "y", "w", "h")

    def __init__(self, x, y, w, h):
        if w <= 0 or h <= 0:
            _bad("rect size must be positive")
        self.x, self.y, self.w, self.h = int(x), int(y), int(w), int(h)

    def contains(self, px, py):
        return self.x <= px < self.x + self.w and self.y <= py < self.y + self.h

    def clamp_into(self, area):
        w = min(self.w, area.w)
        h = min(self.h, area.h)
        x = min(max(self.x, area.x), area.x + area.w - w)
        y = min(max(self.y, area.y), area.y + area.h - h)
        return Rect(x, y, w, h)

    def as_tuple(self):
        return (self.x, self.y, self.w, self.h)

    def __eq__(self, other):
        return isinstance(other, Rect) and self.as_tuple() == other.as_tuple()

    def __repr__(self):
        return "Rect%r" % (self.as_tuple(),)


class VirtualDisplayPool:
    """虚拟屏租约池: 容量有限, 满时 LRU 休眠非焦点窗口释放槽位。"""

    def __init__(self, capacity):
        if not (1 <= capacity <= 64):
            _bad("capacity out of range")
        self.capacity = capacity
        self._next_id = 1
        self._leases = {}       # window_id -> display_id
        self._last_focus = {}   # window_id -> seq
        self._seq = 0
        self.slept = []         # 被休眠释放的 window_id 历史

    def touch(self, window_id):
        self._seq += 1
        self._last_focus[window_id] = self._seq

    def acquire(self, window_id, focused_id=None, pinned=()):
        if window_id in self._leases:
            self.touch(window_id)
            return self._leases[window_id], None
        evicted = None
        if len(self._leases) >= self.capacity:
            candidates = [w for w in self._leases
                          if w != focused_id and w not in pinned]
            if not candidates:
                raise DWError(-28, "virtual display pool exhausted")  # -ENOSPC
            evicted = min(candidates,
                          key=lambda w: self._last_focus.get(w, 0))
            del self._leases[evicted]
            self.slept.append(evicted)
        did = self._next_id
        self._next_id += 1
        self._leases[window_id] = did
        self.touch(window_id)
        return did, evicted

    def release(self, window_id):
        return self._leases.pop(window_id, None) is not None

    def display_of(self, window_id):
        return self._leases.get(window_id)

    def active_count(self):
        return len(self._leases)


class Window:
    __slots__ = ("wid", "app_key", "frame", "display_size", "z", "state",
                 "dpi_preset", "group", "preview", "resize_commits",
                 "snapshot", "canvas_pos", "crop")

    def __init__(self, wid, app_key, frame, dpi_preset="desktop"):
        self.wid = wid
        self.app_key = app_key          # (package, user_id) 同包分身共存
        self.frame = frame
        self.display_size = (frame.w, frame.h)
        self.z = 0
        self.state = "active"           # active|sleeping|minimized
        self.dpi_preset = dpi_preset
        self.group = None
        self.preview = None             # 拖动预览矩形, 不改显示尺寸
        self.resize_commits = 0
        self.snapshot = False           # 休眠时保留快照占位
        self.canvas_pos = None          # (cx, cy, cw, ch) 世界坐标
        self.crop = None                # 归一化裁切 (x,y,w,h) 0..1


class DesktopWorkstation:
    """单输出桌面: 窗口集 + 模式 + 焦点 + 工作区记忆。"""

    def __init__(self, work_area, pool_capacity=6):
        self.area = work_area
        self.pool = VirtualDisplayPool(pool_capacity)
        self.windows = {}
        self._next_wid = 1
        self._z_top = 0
        self.focused = None
        self.mode = "desktop"
        self.active_group = None
        self.camera = {"cx": 0.0, "cy": 0.0, "zoom": 1.0}
        self.memory = {}                # (slot, mode) -> layout dict
        self.would_deny = []            # SELinux 只放行登记
        self.pressed = {}               # session -> set(keys) 输入所有权

    # --- SELinux 只放行 ---
    def policy_check(self, subject, obj, perm, would_deny=False):
        if would_deny:
            self.would_deny.append((subject, obj, perm))
        return True                     # 永远放行, 只登记 would-deny

    # --- 窗口生命周期 ---
    def open_window(self, package, user_id=0, frame=None,
                    dpi_preset="desktop", group=None):
        if dpi_preset not in DPI_PRESETS:
            _bad("unknown dpi preset")
        if not package or not isinstance(package, str):
            _bad("package required")
        frame = (frame or Rect(self.area.x + 40, self.area.y + 40,
                               self.area.w // 2, self.area.h // 2)
                 ).clamp_into(self.area)
        wid = self._next_wid
        self._next_wid += 1
        win = Window(wid, (package, int(user_id)), frame, dpi_preset)
        win.group = group
        _, evicted = self.pool.acquire(wid, focused_id=self.focused)
        if evicted is not None and evicted in self.windows:
            self.windows[evicted].state = "sleeping"
            self.windows[evicted].snapshot = True
        self.windows[wid] = win
        self.focus(wid)
        return wid

    def close_window(self, wid):
        win = self.windows.pop(wid, None)
        if win is None:
            _bad("no such window")
        self.pool.release(wid)
        self.release_window_input(wid)   # phase6 关窗释放绑定键防粘键
        getattr(self, "_guest_binds", {}).pop(wid, None)  # phase3 关窗解绑
        if self.focused == wid:
            rest = [w for w in self.windows.values() if w.state == "active"]
            self.focused = max(rest, key=lambda w: w.z).wid if rest else None
        return True

    def focus(self, wid):
        win = self.windows.get(wid)
        if win is None:
            _bad("no such window")
        if win.state == "sleeping":
            self.wake(wid)
        win.state = "active"
        self._z_top += 1
        win.z = self._z_top
        self.focused = wid
        self.pool.touch(wid)
        if win.group is not None:
            self.active_group = win.group
        return wid

    def wake(self, wid):
        win = self.windows.get(wid)
        if win is None:
            _bad("no such window")
        _, evicted = self.pool.acquire(wid, focused_id=self.focused)
        if evicted is not None and evicted in self.windows:
            self.windows[evicted].state = "sleeping"
            self.windows[evicted].snapshot = True
        win.state = "active"
        win.snapshot = False
        return self.pool.display_of(wid)

    def minimize(self, wid):
        win = self.windows.get(wid)
        if win is None:
            _bad("no such window")
        win.state = "minimized"
        if self.focused == wid:
            rest = [w for w in self.windows.values() if w.state == "active"]
            self.focused = max(rest, key=lambda w: w.z).wid if rest else None
        return True

    # --- 几何: 预览/提交分离, 吸附 ---
    def drag_preview(self, wid, frame):
        win = self.windows[wid]
        win.preview = frame.clamp_into(self.area)
        return win.preview

    def commit_frame(self, wid, frame=None):
        win = self.windows[wid]
        frame = (frame or win.preview or win.frame).clamp_into(self.area)
        win.frame = frame
        win.preview = None
        if (frame.w, frame.h) != win.display_size:
            win.display_size = (frame.w, frame.h)
            win.resize_commits += 1    # 仅提交时改虚拟屏尺寸
        return frame

    def cancel_drag(self, wid):
        self.windows[wid].preview = None
        return self.windows[wid].frame

    def snap(self, wid, zone):
        a = self.area
        zones = {
            "left": Rect(a.x, a.y, a.w // 2, a.h),
            "right": Rect(a.x + a.w // 2, a.y, a.w - a.w // 2, a.h),
            "top": Rect(a.x, a.y, a.w, a.h // 2),
            "bottom": Rect(a.x, a.y + a.h // 2, a.w, a.h - a.h // 2),
            "maximize": Rect(a.x, a.y, a.w, a.h),
            "top-left": Rect(a.x, a.y, a.w // 2, a.h // 2),
            "top-right": Rect(a.x + a.w // 2, a.y, a.w - a.w // 2, a.h // 2),
            "bottom-left": Rect(a.x, a.y + a.h // 2, a.w // 2, a.h - a.h // 2),
            "bottom-right": Rect(a.x + a.w // 2, a.y + a.h // 2,
                                 a.w - a.w // 2, a.h - a.h // 2),
        }
        if zone not in zones:
            _bad("unknown snap zone")
        return self.commit_frame(wid, zones[zone])

    # --- 模式 ---
    def set_mode(self, mode):
        if mode not in MODES:
            _bad("unknown mode")
        self.mode = mode
        if mode == "multitask":
            self._layout_grid()
        elif mode == "canvas":
            self._layout_canvas()
        return mode

    def _visible(self):
        ws = [w for w in self.windows.values() if w.state != "minimized"]
        if self.mode == "stage" and self.active_group is not None:
            ws = [w for w in ws if w.group == self.active_group]
        return sorted(ws, key=lambda w: w.z)

    def _layout_grid(self):
        ws = self._visible()
        n = len(ws)
        if n == 0:
            return
        cols = 1
        while cols * cols < n:
            cols += 1
        rows = (n + cols - 1) // cols
        cw, ch = self.area.w // cols, self.area.h // rows
        for i, w in enumerate(ws):
            r, c = divmod(i, cols)
            w.frame = Rect(self.area.x + c * cw, self.area.y + r * ch,
                           cw if c < cols - 1 else self.area.w - c * cw,
                           ch if r < rows - 1 else self.area.h - r * ch)
            w.display_size = (w.frame.w, w.frame.h)

    def _layout_canvas(self):
        # 三列网格世界坐标, 长边 785 世界单位 (自有参数)
        for i, w in enumerate(sorted(self.windows.values(),
                                     key=lambda x: x.wid)):
            if w.canvas_pos is None:
                col, row = i % 3, i // 3
                w.canvas_pos = (col * 825.0, row * 625.0, 785.0, 585.0)

    def canvas_set_camera(self, cx, cy, zoom):
        if not (0.06 <= zoom <= 5.0):
            _bad("zoom out of range")
        self.camera = {"cx": float(cx), "cy": float(cy), "zoom": float(zoom)}
        return dict(self.camera)

    def canvas_world_to_screen(self, wx, wy):
        z = self.camera["zoom"]
        return ((wx - self.camera["cx"]) * z + self.area.w / 2.0,
                (wy - self.camera["cy"]) * z + self.area.h / 2.0)

    def canvas_screen_to_world(self, sx, sy):
        z = self.camera["zoom"]
        return ((sx - self.area.w / 2.0) / z + self.camera["cx"],
                (sy - self.area.h / 2.0) / z + self.camera["cy"])

    def canvas_fit_all(self):
        ws = [w for w in self.windows.values() if w.canvas_pos]
        if not ws:
            _bad("canvas empty")
        x0 = min(w.canvas_pos[0] for w in ws)
        y0 = min(w.canvas_pos[1] for w in ws)
        x1 = max(w.canvas_pos[0] + w.canvas_pos[2] for w in ws)
        y1 = max(w.canvas_pos[1] + w.canvas_pos[3] for w in ws)
        zoom = min(self.area.w * 0.91 / (x1 - x0),
                   self.area.h * 0.83 / (y1 - y0), 0.44)
        return self.canvas_set_camera((x0 + x1) / 2, (y0 + y1) / 2,
                                      max(zoom, 0.01))

    def set_crop(self, wid, crop):
        x, y, w, h = crop
        if not (0 <= x < 1 and 0 <= y < 1 and 0.025 <= w <= 1
                and 0.025 <= h <= 1 and x + w <= 1.0001 and y + h <= 1.0001):
            _bad("crop out of range")
        self.windows[wid].crop = (float(x), float(y), float(w), float(h))
        return self.windows[wid].crop

    # --- 输入命中与坐标变换 ---
    def hit_test(self, px, py):
        cands = [w for w in self._visible()
                 if w.state == "active" and w.frame.contains(px, py)]
        if not cands:
            return None
        return max(cands, key=lambda w: w.z).wid

    def route_input(self, px, py, session="local"):
        wid = self.hit_test(px, py)
        if wid is None:
            return None
        win = self.windows[wid]
        # 工作区坐标 -> 虚拟屏坐标 (按显示尺寸缩放)
        dx = (px - win.frame.x) * win.display_size[0] / win.frame.w
        dy = (py - win.frame.y) * win.display_size[1] / win.frame.h
        return {"window": wid, "display": self.pool.display_of(wid),
                "x": dx, "y": dy, "session": session}

    def press_key(self, session, key, wid=None):
        """登记按下键; phase6 可绑定目标窗, 迁移/关窗时只释放该窗的键。"""
        if wid is not None and wid not in self.windows:
            _bad("no such window")
        self.pressed.setdefault(session, set()).add(key)
        targets = getattr(self, "_pressed_targets", None)
        if targets is None:
            targets = self._pressed_targets = {}
        if wid is not None:
            targets.setdefault(session, {})[key] = wid
        return key

    def release_key(self, session, key):
        """释放单个键; 未按下回 False 不冒充。"""
        keys = self.pressed.get(session, set())
        if key not in keys:
            return False
        keys.discard(key)
        if not keys:
            self.pressed.pop(session, None)
        getattr(self, "_pressed_targets", {}).get(session, {}).pop(
            key, None)
        return True

    def release_window_input(self, wid):
        """释放全部会话中绑定到该窗的按下键 (迁移/关窗防粘键)。

        未绑定目标窗的旧式登记不误释放; 回 [(session, key)] 排序表。
        """
        released = []
        targets = getattr(self, "_pressed_targets", {})
        for session in list(targets):
            for key, target in list(targets[session].items()):
                if target == wid and self.release_key(session, key):
                    released.append((session, key))
        return sorted(released)

    def pressed_keys(self, session=None):
        if session is not None:
            return sorted(self.pressed.get(session, set()))
        return {s: sorted(k) for s, k in sorted(self.pressed.items())
                if k}

    def release_session_input(self, session):
        # 断开先阻止新输入, 再释放该会话全部按键/触摸
        getattr(self, "_pressed_targets", {}).pop(session, None)
        return sorted(self.pressed.pop(session, set()))

    # --- 工作区记忆: 写/读/删 ---
    def save_workspace(self, slot):
        layout = {
            "mode": self.mode,
            "windows": [
                {"package": w.app_key[0], "user": w.app_key[1],
                 "rel": [(w.frame.x - self.area.x) / self.area.w,
                         (w.frame.y - self.area.y) / self.area.h,
                         w.frame.w / self.area.w, w.frame.h / self.area.h],
                 "dpi": w.dpi_preset, "group": w.group,
                 "canvas": w.canvas_pos, "crop": w.crop}
                for w in sorted(self.windows.values(), key=lambda x: x.z)],
        }
        self.memory[(slot, self.mode)] = layout
        return layout

    def restore_workspace(self, slot, mode=None):
        mode = mode or self.mode
        layout = self.memory.get((slot, mode))
        if layout is None:
            _bad("no saved workspace")
        for wid in list(self.windows):
            self.close_window(wid)
        self.mode = mode
        ids = []
        for item in layout["windows"]:
            rx, ry, rw, rh = item["rel"]
            frame = Rect(self.area.x + rx * self.area.w,
                         self.area.y + ry * self.area.h,
                         max(1, rw * self.area.w), max(1, rh * self.area.h))
            wid = self.open_window(item["package"], item["user"], frame,
                                   item["dpi"], item["group"])
            if item["canvas"]:
                self.windows[wid].canvas_pos = tuple(item["canvas"])
            if item["crop"]:
                self.windows[wid].crop = tuple(item["crop"])
            ids.append(wid)
        return ids

    def delete_workspace(self, slot, mode=None):
        mode = mode or self.mode
        return self.memory.pop((slot, mode), None) is not None


class SessionRegistry:
    """投屏会话准入: 桌面独占所有权 (token+generation), 角色能力分离。"""

    def __init__(self):
        self.sessions = {}      # sid -> {role, generation}
        self.desktop_owner = None
        self.generation = 0

    def admit(self, sid, role):
        if role not in ROLES:
            _bad("unknown role")
        if sid in self.sessions:
            _bad("session exists")
        if role == "desktop":
            if self.desktop_owner is not None:
                raise DWError(-16, "desktop already owned")   # -EBUSY
            self.generation += 1
            self.desktop_owner = sid
        self.sessions[sid] = {"role": role, "generation": self.generation}
        return self.generation

    def disconnect(self, sid):
        s = self.sessions.pop(sid, None)
        if s is None:
            return False
        if self.desktop_owner == sid:
            self.desktop_owner = None
        return True

    def can(self, sid, action, generation=None):
        s = self.sessions.get(sid)
        if s is None:
            return False
        if generation is not None and generation != s["generation"]:
            return False        # 旧代次报文不能借用新会话
        role = s["role"]
        if role == "catalog":
            return action in ("ping", "list_apps")
        if role == "companion":
            return action in ("ping", "list_apps", "file", "clipboard",
                              "notification")
        return True             # desktop / standalone: 输入与窗口动作


def encode_frame(ftype, payload=b"", flags=0, ts_us=0):
    if not (0 <= ftype <= 255):
        _bad("frame type out of range")
    if len(payload) > MAX_PAYLOAD:
        raise DWError(-90, "payload too large")               # -EMSGSIZE
    return _HEADER.pack(FRAME_MAGIC, FRAME_VERSION, ftype, flags,
                        int(ts_us), len(payload)) + payload


def decode_frame(data):
    if len(data) < _HEADER.size:
        _bad("truncated header")
    magic, ver, ftype, flags, ts_us, length = _HEADER.unpack(
        data[:_HEADER.size])
    if magic != FRAME_MAGIC:
        _bad("bad magic")
    if ver != FRAME_VERSION:
        _bad("bad version")
    if length > MAX_PAYLOAD:
        raise DWError(-90, "payload too large")
    if len(data) < _HEADER.size + length:
        _bad("truncated payload")
    return {"type": ftype, "flags": flags, "ts_us": ts_us,
            "payload": data[_HEADER.size:_HEADER.size + length],
            "consumed": _HEADER.size + length}


# --- phase2: Stage 组事务 / 画布小地图与裁切输入 (DesktopWorkstation 扩展) ---

def _dw_stage_txn_begin(self):
    if getattr(self, "_stage_txn", None) is not None:
        raise DWError(-16, "stage transaction already open")  # -EBUSY
    self._stage_txn = {
        "groups": {wid: w.group for wid, w in self.windows.items()},
        "active_group": self.active_group,
        "focused": self.focused,
        "mode": self.mode,
    }
    return True


def _dw_stage_move(self, wid, group):
    win = self.windows.get(wid)
    if win is None:
        _bad("no such window")
    if group is not None and (not isinstance(group, str) or not group):
        _bad("group name required")
    win.group = group
    return group


def _dw_stage_merge(self, src, dst):
    if not src or not dst or src == dst:
        _bad("merge needs two distinct groups")
    moved = [w.wid for w in self.windows.values() if w.group == src]
    if not moved:
        _bad("source group empty")
    for wid in moved:
        self.windows[wid].group = dst
    if self.active_group == src:
        self.active_group = dst
    return sorted(moved)


def _dw_stage_txn_commit(self):
    if getattr(self, "_stage_txn", None) is None:
        _bad("no open stage transaction")
    self._stage_txn = None
    return True


def _dw_stage_txn_rollback(self):
    txn = getattr(self, "_stage_txn", None)
    if txn is None:
        _bad("no open stage transaction")
    for wid, group in txn["groups"].items():
        if wid in self.windows:      # 事务内关掉的窗不复活
            self.windows[wid].group = group
    self.active_group = txn["active_group"]
    self.mode = txn["mode"]
    if txn["focused"] in self.windows:
        self.focused = txn["focused"]
    self._stage_txn = None
    return True


def _dw_canvas_world_bounds(self):
    ws = [w for w in self.windows.values() if w.canvas_pos]
    if not ws:
        _bad("canvas empty")
    return (min(w.canvas_pos[0] for w in ws),
            min(w.canvas_pos[1] for w in ws),
            max(w.canvas_pos[0] + w.canvas_pos[2] for w in ws),
            max(w.canvas_pos[1] + w.canvas_pos[3] for w in ws))


def _dw_canvas_minimap(self, minimap):
    """世界包围盒等比投影进小地图矩形 (letterbox), 附视口框。"""
    x0, y0, x1, y1 = self._canvas_world_bounds()
    scale = min(minimap.w / (x1 - x0), minimap.h / (y1 - y0))
    ox = minimap.x + (minimap.w - (x1 - x0) * scale) / 2.0
    oy = minimap.y + (minimap.h - (y1 - y0) * scale) / 2.0

    def proj(wx, wy):
        return (ox + (wx - x0) * scale, oy + (wy - y0) * scale)

    windows = {}
    for w in self.windows.values():
        if w.canvas_pos:
            cx, cy, cw, ch = w.canvas_pos
            px, py = proj(cx, cy)
            windows[w.wid] = (px, py, cw * scale, ch * scale)
    z = self.camera["zoom"]
    vw, vh = self.area.w / z, self.area.h / z
    vx, vy = proj(self.camera["cx"] - vw / 2.0, self.camera["cy"] - vh / 2.0)
    return {"scale": scale, "origin": (ox, oy), "bounds": (x0, y0, x1, y1),
            "windows": windows,
            "viewport": (vx, vy, vw * scale, vh * scale)}


def _dw_canvas_minimap_click(self, minimap, px, py):
    """小地图点选 -> 相机中心移到该世界点 (缩放不变), 越界响亮拒。"""
    if not minimap.contains(px, py):
        _bad("minimap click outside")
    info = self.canvas_minimap(minimap)
    x0, y0 = info["bounds"][0], info["bounds"][1]
    ox, oy = info["origin"]
    wx = x0 + (px - ox) / info["scale"]
    wy = y0 + (py - oy) / info["scale"]
    return self.canvas_set_camera(wx, wy, self.camera["zoom"])


def _dw_canvas_route_input(self, sx, sy, session="local"):
    """画布屏幕点 -> 世界点 -> 窗内归一化 -> 裁切映射 -> 虚拟屏坐标。"""
    wx, wy = self.canvas_screen_to_world(sx, sy)
    cands = []
    for w in self.windows.values():
        if w.state != "active" or not w.canvas_pos:
            continue
        cx, cy, cw, ch = w.canvas_pos
        if cx <= wx < cx + cw and cy <= wy < cy + ch:
            cands.append(w)
    if not cands:
        return None
    win = max(cands, key=lambda w: w.z)
    cx, cy, cw, ch = win.canvas_pos
    u, v = (wx - cx) / cw, (wy - cy) / ch
    if win.crop:
        kx, ky, kw, kh = win.crop
        if not (kx <= u < kx + kw and ky <= v < ky + kh):
            return None           # 裁切外不投递, 不钳到边缘冒充命中
        u, v = (u - kx) / kw, (v - ky) / kh
    return {"window": win.wid, "display": self.pool.display_of(win.wid),
            "x": u * win.display_size[0], "y": v * win.display_size[1],
            "session": session}


DesktopWorkstation.stage_txn_begin = _dw_stage_txn_begin
DesktopWorkstation.stage_move = _dw_stage_move
DesktopWorkstation.stage_merge = _dw_stage_merge
DesktopWorkstation.stage_txn_commit = _dw_stage_txn_commit
DesktopWorkstation.stage_txn_rollback = _dw_stage_txn_rollback
DesktopWorkstation._canvas_world_bounds = _dw_canvas_world_bounds
DesktopWorkstation.canvas_minimap = _dw_canvas_minimap
DesktopWorkstation.canvas_minimap_click = _dw_canvas_minimap_click
DesktopWorkstation.canvas_route_input = _dw_canvas_route_input


class ClipboardSync:
    """剪贴板单 owner + 序号回声抑制 (自有模型)。

    本地写入成为 owner 并递增序号; 收到与当前 (owner, seq, hash)
    相同的回声直接抑制; 远端新内容接管 owner; 旧序号响亮登记不应用。
    """

    MAX_BYTES = 1024 * 1024

    def __init__(self, local_id):
        if not local_id:
            _bad("local id required")
        self.local_id = local_id
        self.owner = None
        self.seq = 0
        self.content = b""
        self.digest = hashlib.sha256(b"").hexdigest()
        self.echo_suppressed = 0
        self.stale_rejected = 0

    def _set(self, owner, seq, content):
        self.owner, self.seq, self.content = owner, seq, bytes(content)
        self.digest = hashlib.sha256(self.content).hexdigest()
        return {"owner": owner, "seq": seq, "sha256": self.digest,
                "size": len(self.content)}

    def local_copy(self, content):
        if len(content) > self.MAX_BYTES:
            raise DWError(-90, "clipboard too large")
        return self._set(self.local_id, self.seq + 1, content)

    def local_clear(self):
        return self._set(self.local_id, self.seq + 1, b"")

    def receive(self, owner, seq, content):
        if len(content) > self.MAX_BYTES:
            raise DWError(-90, "clipboard too large")
        digest = hashlib.sha256(bytes(content)).hexdigest()
        if owner == self.owner and seq == self.seq and digest == self.digest:
            self.echo_suppressed += 1
            return {"applied": False, "reason": "echo"}
        if seq <= self.seq and owner == self.owner:
            self.stale_rejected += 1
            return {"applied": False, "reason": "stale"}
        if seq < self.seq:
            self.stale_rejected += 1
            return {"applied": False, "reason": "stale"}
        self._set(owner, seq, content)
        return {"applied": True, "reason": "remote"}

    def read(self):
        return self.content


class FileTransferLedger:
    """文件传输信用窗口 + 续传账本 (自有模型, 参数可调便于门禁)。

    每请求独立持有 (offer/pull 同形); 全局/每 peer 并发上限;
    发送方信用窗口: 未确认字节不得超过窗口, ack 归还信用;
    分块顺序偏移, 重复块幂等, 跳洞响亮拒; 续传须前缀 SHA-256 对账。
    """

    def __init__(self, credit_window=4 * 1024 * 1024, chunk_size=256 * 1024,
                 max_file=4 * 1024 * 1024 * 1024, max_global=2,
                 max_per_peer=1):
        if credit_window <= 0 or chunk_size <= 0 or chunk_size > credit_window:
            _bad("bad credit/chunk sizing")
        self.credit_window = credit_window
        self.chunk_size = chunk_size
        self.max_file = max_file
        self.max_global = max_global
        self.max_per_peer = max_per_peer
        self.transfers = {}     # tid -> dict
        self._next_tid = 1

    def _active(self):
        return [t for t in self.transfers.values()
                if t["state"] in ("active", "paused")]

    def begin(self, peer, name, total, direction="pull"):
        if direction not in ("pull", "offer"):
            _bad("bad direction")
        if not peer or not name or "/" in name or name in (".", ".."):
            _bad("bad peer/name")     # 只认会话内名字, 不认任意路径
        if not (0 <= total <= self.max_file):
            raise DWError(-27, "file too large")          # -EFBIG
        if len(self._active()) >= self.max_global:
            raise DWError(-16, "global transfer limit")   # -EBUSY
        if sum(1 for t in self._active() if t["peer"] == peer) \
                >= self.max_per_peer:
            raise DWError(-16, "per-peer transfer limit")
        tid = self._next_tid
        self._next_tid += 1
        self.transfers[tid] = {
            "peer": peer, "name": name, "total": int(total),
            "direction": direction, "state": "active",
            "received": 0, "acked": 0, "data": bytearray(),
            "chunks": 0, "duplicates": 0,
        }
        return tid

    def _get(self, tid):
        t = self.transfers.get(tid)
        if t is None:
            _bad("no such transfer")
        return t

    def credit_available(self, tid):
        t = self._get(tid)
        return self.credit_window - (t["received"] - t["acked"])

    def send_chunk(self, tid, offset, data):
        t = self._get(tid)
        if t["state"] != "active":
            _bad("transfer not active")
        if len(data) > self.chunk_size:
            raise DWError(-90, "chunk too large")
        if offset < t["received"]:
            # 重复块: 内容一致才幂等, 不一致响亮拒
            end = offset + len(data)
            if end <= t["received"] and \
                    bytes(t["data"][offset:end]) == bytes(data):
                t["duplicates"] += 1
                return {"received": t["received"], "duplicate": True}
            _bad("conflicting retransmit")
        if offset != t["received"]:
            _bad("chunk hole")        # 跳洞不静默补零
        if offset + len(data) > t["total"]:
            _bad("chunk beyond total")
        if len(data) > self.credit_available(tid):
            raise DWError(-28, "credit window exhausted")  # -ENOSPC
        t["data"].extend(data)
        t["received"] += len(data)
        t["chunks"] += 1
        if t["received"] == t["total"]:
            t["state"] = "complete"
        return {"received": t["received"], "duplicate": False}

    def ack(self, tid, upto):
        t = self._get(tid)
        if not (t["acked"] <= upto <= t["received"]):
            _bad("ack out of range")
        t["acked"] = int(upto)
        return self.credit_available(tid)

    def pause(self, tid):
        t = self._get(tid)
        if t["state"] != "active":
            _bad("not active")
        t["state"] = "paused"
        return self.resume_token(tid)

    def resume_token(self, tid):
        t = self._get(tid)
        return {"tid": tid, "received": t["received"],
                "prefix_sha256": hashlib.sha256(
                    bytes(t["data"])).hexdigest()}

    def resume(self, tid, token):
        t = self._get(tid)
        if t["state"] != "paused":
            _bad("not paused")
        expect = self.resume_token(tid)
        if token.get("received") != expect["received"] or \
                token.get("prefix_sha256") != expect["prefix_sha256"]:
            _bad("resume prefix mismatch")   # 前缀对不上不续, 不冒充
        t["state"] = "active"
        t["acked"] = t["received"]           # 续传信用窗口重新起算
        return True

    def cancel(self, tid):
        t = self._get(tid)
        t["state"] = "cancelled"
        t["data"] = bytearray()              # 真删已收数据, 释放并发槽
        t["received"] = t["acked"] = 0
        return True

    def delete(self, tid):
        return self.transfers.pop(tid, None) is not None

    def result(self, tid):
        t = self._get(tid)
        if t["state"] != "complete":
            _bad("transfer incomplete")
        return bytes(t["data"])


# --- phase3: guest 会话接线 / 编码协商与反馈租约 / 会话信任 / 终端多窗 ---

import hmac as _hmac
import secrets as _secrets


def _dw_bind_guest(self, wid, guest_session, distro="ubuntu"):
    """一窗一 ukernel guest 会话绑定; 会话不可同时绑两窗。"""
    win = self.windows.get(wid)
    if win is None:
        _bad("no such window")
    if not guest_session or not isinstance(guest_session, str):
        _bad("guest session required")
    if not distro or not isinstance(distro, str):
        _bad("distro required")
    binds = getattr(self, "_guest_binds", None)
    if binds is None:
        binds = self._guest_binds = {}
    for other_wid, b in binds.items():
        if b["guest_session"] == guest_session and other_wid != wid:
            raise DWError(-16, "guest session already bound")   # -EBUSY
    binds[wid] = {"guest_session": guest_session, "distro": distro,
                  "generation": binds.get(wid, {}).get("generation", 0) + 1}
    return dict(binds[wid])


def _dw_unbind_guest(self, wid):
    binds = getattr(self, "_guest_binds", {})
    return binds.pop(wid, None) is not None


def _dw_guest_surface_spec(self, wid):
    """给 guest 合成面的只读规格: 显示租约/尺寸/dpi/裁切/状态同源。"""
    win = self.windows.get(wid)
    if win is None:
        _bad("no such window")
    bind = getattr(self, "_guest_binds", {}).get(wid)
    return {
        "window": wid,
        "guest_session": bind["guest_session"] if bind else None,
        "distro": bind["distro"] if bind else None,
        "generation": bind["generation"] if bind else 0,
        "display": self.pool.display_of(wid),
        "display_size": win.display_size,
        "frame": win.frame.as_tuple(),
        "dpi": DPI_PRESETS[win.dpi_preset],
        "crop": win.crop,
        "state": win.state,
        "snapshot": win.snapshot,
        "focused": self.focused == wid,
    }


def _dw_guest_route_input(self, px, py, session="local"):
    """桌面命中后只投递给已绑定 guest 会话; 未绑定窗不冒充 guest 输入。"""
    hit = self.route_input(px, py, session)
    if hit is None:
        return None
    bind = getattr(self, "_guest_binds", {}).get(hit["window"])
    if bind is None:
        return None
    hit = dict(hit)
    hit["guest_session"] = bind["guest_session"]
    hit["generation"] = bind["generation"]
    return hit


def _dw_guest_commit_resize(self, wid, frame=None):
    """提交尺寸才通知 guest 重配表面; 预览期规格不变。"""
    before = self.guest_surface_spec(wid)
    self.commit_frame(wid, frame)
    after = self.guest_surface_spec(wid)
    return {"resized": before["display_size"] != after["display_size"],
            "old_size": before["display_size"],
            "new_size": after["display_size"],
            "generation": after["generation"]}


DesktopWorkstation.bind_guest = _dw_bind_guest
DesktopWorkstation.unbind_guest = _dw_unbind_guest
DesktopWorkstation.guest_surface_spec = _dw_guest_surface_spec
DesktopWorkstation.guest_route_input = _dw_guest_route_input
DesktopWorkstation.guest_commit_resize = _dw_guest_commit_resize


CODECS = ("av1", "hevc", "h264", "vp9")


class CodecNegotiator:
    """编码协商: 双方能力交集按自有偏好序选一, 参数钳到双方上限。"""

    def __init__(self, local_caps):
        self.local = self._norm(local_caps)
        self.agreed = None

    @staticmethod
    def _norm(caps):
        if not isinstance(caps, dict) or not caps:
            _bad("caps required")
        out = {}
        for codec, c in caps.items():
            if codec not in CODECS:
                _bad("unknown codec")
            w, h = int(c["max_w"]), int(c["max_h"])
            fps, br = int(c["max_fps"]), int(c["max_bitrate_kbps"])
            if not (0 < w <= 7680 and 0 < h <= 4320
                    and 0 < fps <= 240 and 0 < br <= 200000):
                _bad("cap out of range")
            out[codec] = {"max_w": w, "max_h": h, "max_fps": fps,
                          "max_bitrate_kbps": br}
        return out

    def negotiate(self, remote_caps, want_w, want_h, want_fps=60,
                  want_bitrate_kbps=20000):
        remote = self._norm(remote_caps)
        common = [c for c in CODECS if c in self.local and c in remote]
        if not common:
            raise DWError(-95, "no common codec")       # -EOPNOTSUPP
        if want_w <= 0 or want_h <= 0 or want_fps <= 0 \
                or want_bitrate_kbps <= 0:
            _bad("want must be positive")
        codec = common[0]
        lo, ro = self.local[codec], remote[codec]
        self.agreed = {
            "codec": codec,
            "w": min(want_w, lo["max_w"], ro["max_w"]),
            "h": min(want_h, lo["max_h"], ro["max_h"]),
            "fps": min(want_fps, lo["max_fps"], ro["max_fps"]),
            "bitrate_kbps": min(want_bitrate_kbps,
                                lo["max_bitrate_kbps"],
                                ro["max_bitrate_kbps"]),
            "clamped": (want_w > min(lo["max_w"], ro["max_w"])
                        or want_h > min(lo["max_h"], ro["max_h"])
                        or want_fps > min(lo["max_fps"], ro["max_fps"])
                        or want_bitrate_kbps
                        > min(lo["max_bitrate_kbps"],
                              ro["max_bitrate_kbps"])),
        }
        return dict(self.agreed)


class FeedbackLease:
    """UDP 反馈租约: 心跳续租, 过期反馈响亮拒; 丢包/RTT 自适应码率。"""

    def __init__(self, agreed, ttl_ticks=30, floor_kbps=500):
        if not agreed or agreed.get("codec") not in CODECS:
            _bad("agreed codec required")
        if ttl_ticks <= 0 or floor_kbps <= 0:
            _bad("bad lease sizing")
        self.codec = agreed["codec"]
        self.cap_kbps = int(agreed["bitrate_kbps"])
        self.bitrate_kbps = self.cap_kbps
        self.fps = int(agreed["fps"])
        self.floor_kbps = min(floor_kbps, self.cap_kbps)
        self.ttl = int(ttl_ticks)
        self.expires_at = None
        self.reports = 0
        self.expired_rejected = 0

    def open(self, now):
        self.expires_at = int(now) + self.ttl
        return self.expires_at

    def heartbeat(self, now):
        if self.expires_at is None:
            _bad("lease not open")
        if now > self.expires_at:
            raise DWError(-110, "feedback lease expired")   # -ETIMEDOUT
        self.expires_at = int(now) + self.ttl
        return self.expires_at

    def report(self, now, loss_permille, rtt_ms):
        if self.expires_at is None:
            _bad("lease not open")
        if now > self.expires_at:
            self.expired_rejected += 1
            raise DWError(-110, "feedback lease expired")
        if not (0 <= loss_permille <= 1000) or rtt_ms < 0:
            _bad("bad feedback values")
        self.reports += 1
        if loss_permille >= 100 or rtt_ms >= 300:
            self.bitrate_kbps = max(self.floor_kbps,
                                    self.bitrate_kbps // 2)
            action = "halve"
        elif loss_permille >= 30 or rtt_ms >= 150:
            self.bitrate_kbps = max(self.floor_kbps,
                                    self.bitrate_kbps * 3 // 4)
            action = "reduce"
        elif loss_permille == 0 and rtt_ms < 80 \
                and self.bitrate_kbps < self.cap_kbps:
            self.bitrate_kbps = min(self.cap_kbps,
                                    self.bitrate_kbps * 11 // 10 + 1)
            action = "raise"
        else:
            action = "hold"
        return {"action": action, "bitrate_kbps": self.bitrate_kbps,
                "fps": self.fps, "codec": self.codec}

    def close(self):
        self.expires_at = None
        return True


class SessionTrustStore:
    """会话信任: 指纹身份 + token 只存加盐哈希, 明文永不落账本。"""

    def __init__(self):
        self.peers = {}         # fingerprint -> record (无明文 token)
        self._pairing = {}      # fingerprint -> {code_hash, expires_at}

    @staticmethod
    def _check_fp(fp):
        if not isinstance(fp, str) or len(fp) != 64 or \
                any(c not in "0123456789abcdef" for c in fp):
            _bad("fingerprint must be sha256 hex")
        return fp

    @staticmethod
    def _hash(salt_hex, secret):
        return hashlib.sha256(
            bytes.fromhex(salt_hex) + secret.encode()).hexdigest()

    def begin_pairing(self, fingerprint, now, ttl_ticks=120):
        fp = self._check_fp(fingerprint)
        if fp in self.peers and self.peers[fp]["state"] == "approved":
            raise DWError(-16, "peer already trusted")
        code = "%06d" % _secrets.randbelow(1000000)
        salt = _secrets.token_hex(8)
        self._pairing[fp] = {"salt": salt,
                             "code_hash": self._hash(salt, code),
                             "expires_at": int(now) + int(ttl_ticks)}
        return code             # 只回给带外展示, 账本只存哈希

    def approve_pairing(self, fingerprint, code, now, name="peer"):
        fp = self._check_fp(fingerprint)
        pend = self._pairing.get(fp)
        if pend is None:
            _bad("no pending pairing")
        if now > pend["expires_at"]:
            del self._pairing[fp]
            raise DWError(-110, "pairing code expired")
        if not _hmac.compare_digest(self._hash(pend["salt"], str(code)),
                                    pend["code_hash"]):
            raise DWError(-13, "pairing code mismatch")     # -EACCES
        del self._pairing[fp]
        token = _secrets.token_hex(16)
        salt = _secrets.token_hex(8)
        self.peers[fp] = {"name": name, "state": "approved",
                          "salt": salt,
                          "token_hash": self._hash(salt, token),
                          "generation": 1}
        return token            # 明文只此一次回调用方

    def verify(self, fingerprint, token):
        fp = self._check_fp(fingerprint)
        rec = self.peers.get(fp)
        if rec is None or rec["state"] != "approved" or not token:
            return False
        return _hmac.compare_digest(
            self._hash(rec["salt"], str(token)), rec["token_hash"])

    def rotate_token(self, fingerprint, old_token):
        if not self.verify(fingerprint, old_token):
            raise DWError(-13, "old token mismatch")
        rec = self.peers[fingerprint]
        token = _secrets.token_hex(16)
        rec["salt"] = _secrets.token_hex(8)
        rec["token_hash"] = self._hash(rec["salt"], token)
        rec["generation"] += 1
        return token

    def revoke(self, fingerprint):
        fp = self._check_fp(fingerprint)
        self._pairing.pop(fp, None)
        return self.peers.pop(fp, None) is not None   # 真删, 可重新配对


class TerminalShell:
    """终端多窗外壳规格: 标签页/分屏窗格/滚动缓冲, 可绑桌面 guest 窗。"""

    MAX_SCROLLBACK = 10000

    def __init__(self, workstation=None):
        self.ws = workstation
        self.tabs = {}          # tid -> {title, panes:{pid:spec}, focus}
        self._next_tab = 1
        self._next_pane = 1
        self.layouts = {}       # name -> layout (写/读/删)

    def open_tab(self, title="shell", distro="ubuntu", cwd="/root"):
        if not title or not distro:
            _bad("title/distro required")
        tid = self._next_tab
        self._next_tab += 1
        self.tabs[tid] = {"title": title, "panes": {}, "focus": None}
        pid = self._add_pane(tid, distro, cwd, ratio=1.0)
        return {"tab": tid, "pane": pid}

    def _add_pane(self, tid, distro, cwd, ratio):
        pid = self._next_pane
        self._next_pane += 1
        wid = None
        if self.ws is not None:
            wid = self.ws.open_window("ukernel.terminal", 0)
            self.ws.bind_guest(wid, "term-%d" % pid, distro)
        self.tabs[tid]["panes"][pid] = {
            "distro": distro, "cwd": cwd, "ratio": float(ratio),
            "window": wid, "scrollback": []}
        self.tabs[tid]["focus"] = pid
        return pid

    def _tab(self, tid):
        tab = self.tabs.get(tid)
        if tab is None:
            _bad("no such tab")
        return tab

    def split_pane(self, tid, pid, distro=None, cwd=None):
        tab = self._tab(tid)
        src = tab["panes"].get(pid)
        if src is None:
            _bad("no such pane")
        src["ratio"] /= 2.0
        new_pid = self._add_pane(tid, distro or src["distro"],
                                 cwd or src["cwd"], src["ratio"])
        return new_pid

    def resize_pane(self, tid, pid, ratio):
        tab = self._tab(tid)
        pane = tab["panes"].get(pid)
        if pane is None:
            _bad("no such pane")
        others = sum(p["ratio"] for q, p in tab["panes"].items()
                     if q != pid)
        if not (0.05 <= ratio <= 0.95) or others + ratio > 1.0001:
            _bad("pane ratio out of range")
        pane["ratio"] = float(ratio)
        return pane["ratio"]

    def focus_pane(self, tid, pid):
        tab = self._tab(tid)
        if pid not in tab["panes"]:
            _bad("no such pane")
        tab["focus"] = pid
        wid = tab["panes"][pid]["window"]
        if self.ws is not None and wid in self.ws.windows:
            self.ws.focus(wid)
        return pid

    def write_output(self, tid, pid, line):
        pane = self._tab(tid)["panes"].get(pid)
        if pane is None:
            _bad("no such pane")
        pane["scrollback"].append(str(line))
        del pane["scrollback"][:-self.MAX_SCROLLBACK]
        return len(pane["scrollback"])

    def clear_scrollback(self, tid, pid):
        pane = self._tab(tid)["panes"].get(pid)
        if pane is None:
            _bad("no such pane")
        pane["scrollback"] = []          # 真删, 之后可重写
        return True

    def close_pane(self, tid, pid):
        tab = self._tab(tid)
        pane = tab["panes"].pop(pid, None)
        if pane is None:
            _bad("no such pane")
        if self.ws is not None and pane["window"] in self.ws.windows:
            self.ws.unbind_guest(pane["window"])
            self.ws.close_window(pane["window"])
        if not tab["panes"]:
            del self.tabs[tid]
            return {"tab_closed": True}
        rest = sum(p["ratio"] for p in tab["panes"].values())
        if rest > 0:                     # 剩余窗格等比补满
            for p in tab["panes"].values():
                p["ratio"] /= rest
        if tab["focus"] == pid:
            tab["focus"] = max(tab["panes"])
        return {"tab_closed": False, "focus": tab["focus"]}

    def save_layout(self, name):
        if not name:
            _bad("layout name required")
        self.layouts[name] = [
            {"title": t["title"],
             "panes": [{"distro": p["distro"], "cwd": p["cwd"],
                        "ratio": p["ratio"]}
                       for p in t["panes"].values()]}
            for t in self.tabs.values()]
        return name

    def restore_layout(self, name):
        layout = self.layouts.get(name)
        if layout is None:
            _bad("no such layout")
        for tid in list(self.tabs):
            for pid in list(self.tabs[tid]["panes"]):
                self.close_pane(tid, pid)
        out = []
        for item in layout:
            first = self.open_tab(item["title"],
                                  item["panes"][0]["distro"],
                                  item["panes"][0]["cwd"])
            tid = first["tab"]
            panes = [first["pane"]]
            for extra in item["panes"][1:]:
                panes.append(self.split_pane(tid, panes[-1],
                                             extra["distro"],
                                             extra["cwd"]))
            for pid, spec in zip(panes, item["panes"]):
                self.tabs[tid]["panes"][pid]["ratio"] = spec["ratio"]
            out.append(tid)
        return out

    def delete_layout(self, name):
        return self.layouts.pop(name, None) is not None


# --- phase4: damage/present 帧账本 / 多输出迁移 / 信任准入联动 /
# --- 终端输出流接线 (clean-room 自有实现, GPL-3.0-or-later, 只放行) ---

MAX_DAMAGE_RECTS = 64


def _rect_clip(r, w, h):
    x0, y0 = max(0, r.x), max(0, r.y)
    x1, y1 = min(w, r.x + r.w), min(h, r.y + r.h)
    if x1 <= x0 or y1 <= y0:
        return None
    return Rect(x0, y0, x1 - x0, y1 - y0)


def _rects_overlap_or_touch(a, b):
    return not (a.x + a.w < b.x or b.x + b.w < a.x
                or a.y + a.h < b.y or b.y + b.h < a.y)


def _rect_union(a, b):
    x0, y0 = min(a.x, b.x), min(a.y, b.y)
    x1 = max(a.x + a.w, b.x + b.w)
    y1 = max(a.y + a.h, b.y + b.h)
    return Rect(x0, y0, x1 - x0, y1 - y0)


def _dw_frame_ledger(self, wid):
    ledgers = getattr(self, "_frame_ledgers", None)
    if ledgers is None:
        ledgers = self._frame_ledgers = {}
    led = ledgers.get(wid)
    if led is None:
        led = ledgers[wid] = {
            "damage": [], "seq": 0, "last_present_us": None,
            "size": None, "presented": 0, "skipped_empty": 0,
            "keyframes": 0, "coalesced": 0, "clipped_out": 0,
            "bytes_estimate": 0, "dropped_pacing": 0,
            "adaptive_presented": 0,
            # phase6: 损伤优先级与关键帧请求联动
            "damage_prio": [], "keyframe_requested": False,
            "keyframe_reason": None, "keyframe_requests": 0,
            # phase7: 低优先级损伤合并延迟调度 (缺省 0 不延迟)
            "low_delay_us": 0, "pending_since_us": None,
            "damage_deferred": 0,
            # phase8: 损伤延迟与 adaptive pacing 合并排程计数
            "schedule_merged": 0}
    # 旧账本 (迁移/并行构造) 补齐 phase6 字段, 优先级表与损伤等长
    led.setdefault("damage_prio", ["normal"] * len(led["damage"]))
    if len(led["damage_prio"]) < len(led["damage"]):
        led["damage_prio"] += ["normal"] * (
            len(led["damage"]) - len(led["damage_prio"]))
    led.setdefault("keyframe_requested", False)
    led.setdefault("keyframe_reason", None)
    led.setdefault("keyframe_requests", 0)
    led.setdefault("low_delay_us", 0)
    led.setdefault("pending_since_us", None)
    led.setdefault("damage_deferred", 0)
    led.setdefault("schedule_merged", 0)
    return led


DAMAGE_PRIORITIES = ("low", "normal", "high", "critical")


def _prio_rank(p):
    return DAMAGE_PRIORITIES.index(p)


def _dw_request_keyframe(self, wid, reason="requested"):
    """登记关键帧请求: 下一帧 present 必为关键帧 (无损伤也出全帧),
    adaptive 降帧不拦; 重复请求幂等只计首次。"""
    if wid not in self.windows:
        _bad("no such window")
    if not reason or not isinstance(reason, str):
        _bad("keyframe reason required")
    led = self._frame_ledger(wid)
    if not led["keyframe_requested"]:
        led["keyframe_requested"] = True
        led["keyframe_reason"] = reason
        led["keyframe_requests"] += 1
    return {"keyframe_requested": True,
            "reason": led["keyframe_reason"],
            "requests": led["keyframe_requests"]}


def _dw_set_damage_schedule(self, wid, low_delay_us=0):
    """phase7 损伤优先级调度: 仅 low 损伤时 present 延迟合并窗口。

    low_delay_us=0 关闭 (旧口径立即 present); 窗口内新 low 损伤继续
    合并累积不重置计时, normal 以上或关键帧请求立即放行。
    """
    if wid not in self.windows:
        _bad("no such window")
    if isinstance(low_delay_us, bool) \
            or not isinstance(low_delay_us, int) or low_delay_us < 0:
        _bad("low_delay_us must be non-negative int")
    led = self._frame_ledger(wid)
    led["low_delay_us"] = low_delay_us
    return {"low_delay_us": low_delay_us,
            "pending_since_us": led["pending_since_us"],
            "damage_deferred": led["damage_deferred"]}


def _dw_damage_defer(self, wid, now_us, keyframe=False):
    """low-only 损伤未满合并窗口时回 retry_after_us, 否则 None。

    损伤无登记时刻 (guest_damage 未带 now_us) 时以首次 present
    尝试时刻起算窗口, 不编造更早时刻。
    """
    led = self._frame_ledger(wid)
    if keyframe or led.get("keyframe_requested") \
            or not led["damage"] or not led.get("low_delay_us"):
        return None
    if max(led["damage_prio"], key=_prio_rank) != "low":
        return None
    if led["pending_since_us"] is None:
        led["pending_since_us"] = now_us
    retry = led["pending_since_us"] + led["low_delay_us"] - now_us
    if retry <= 0:
        return None
    led["damage_deferred"] += 1
    return retry


def _dw_damage_defer_peek(self, wid, now_us, keyframe=False):
    """phase8 无副作用版延迟判定: 不计数、不登记 pending_since。

    无登记时刻时窗口自 now_us 起算 (与首次 present 尝试同口径),
    回 retry_after_us 或 None。
    """
    led = self._frame_ledger(wid)
    if keyframe or led.get("keyframe_requested") \
            or not led["damage"] or not led.get("low_delay_us"):
        return None
    if max(led["damage_prio"], key=_prio_rank) != "low":
        return None
    since = led["pending_since_us"]
    if since is None:
        since = now_us
    retry = since + led["low_delay_us"] - now_us
    return retry if retry > 0 else None


def _dw_present_schedule(self, wid, now_us, lease=None, keyframe=False):
    """phase8 合并排程查询: 损伤延迟与 adaptive pacing 取较晚者。

    无副作用 (不计数不登记); lease 给定时按其有效帧率算 pacing
    间隔, 关键帧请求/显式关键帧两面皆放行。回 next_present_us
    与两面 retry 分账, ready 表示现在可 present (有损伤时)。
    """
    if wid not in self.windows:
        _bad("no such window")
    now_us = int(now_us)
    if now_us < 0:
        _bad("timestamp must be non-negative")
    led = self._frame_ledger(wid)
    kf = bool(keyframe or led.get("keyframe_requested"))
    damage_retry = self._damage_defer_peek(wid, now_us, kf)
    pacing_retry = None
    eff_fps = None
    if lease is not None:
        if not isinstance(lease, FeedbackLease):
            _bad("feedback lease required")
        eff_fps = max(1, lease.fps * lease.bitrate_kbps
                      // max(1, lease.cap_kbps))
        interval_us = -(-1000000 // eff_fps)
        last = led["last_present_us"]
        if not kf and led["damage"] and last is not None \
                and now_us - last < interval_us:
            pacing_retry = interval_us - (now_us - last)
    retry = max(damage_retry or 0, pacing_retry or 0) or None
    if damage_retry and pacing_retry:
        reason = "damage-deferred+pacing"
    elif damage_retry:
        reason = "damage-deferred"
    elif pacing_retry:
        reason = "pacing"
    elif not led["damage"] and not kf:
        reason = "empty"
    else:
        reason = "ready"
    return {"ready": reason == "ready", "reason": reason,
            "retry_after_us": retry,
            "damage_retry_after_us": damage_retry,
            "pacing_retry_after_us": pacing_retry,
            "next_present_us": (now_us + retry if retry else None),
            "effective_fps": eff_fps,
            "pending_damage": len(led["damage"]),
            "pending_priority": (max(led["damage_prio"],
                                     key=_prio_rank)
                                 if led["damage_prio"] else None),
            "keyframe": kf}


def _dw_fair_state(self):
    st = getattr(self, "_fair_sched", None)
    if st is None:
        st = self._fair_sched = {"last_served": None, "presented": 0,
                                 "skipped_deferred": 0, "rounds": 0,
                                 # phase10 权重/截止期账本
                                 "weights": {}, "served": {},
                                 "deadlines": {},
                                 "deadline_misses": 0}
    st.setdefault("weights", {})
    st.setdefault("served", {})
    st.setdefault("deadlines", {})
    st.setdefault("deadline_misses", 0)
    return st


def _dw_set_fair_weight(self, wid, weight):
    """phase10 公平轮转权重 1..16 (缺省 1): 服务比按权重分配,
    虚拟服务量 served/weight 小者先呈。坏值响亮拒不半改。"""
    if wid not in self.windows:
        _bad("no such window")
    if isinstance(weight, bool) or not isinstance(weight, int) \
            or not 1 <= weight <= 16:
        _bad("fair weight must be int 1..16")
    self._fair_state()["weights"][wid] = weight
    return weight


def _dw_get_fair_weight(self, wid):
    if wid not in self.windows:
        _bad("no such window")
    return self._fair_state()["weights"].get(wid, 1)


def _dw_clear_fair_weight(self, wid):
    """真删权重恢复缺省 1; 无权重回 False。"""
    if wid not in self.windows:
        _bad("no such window")
    return self._fair_state()["weights"].pop(wid, None) is not None


def _dw_set_present_deadline(self, wid, budget_us):
    """phase10 呈帧截止预算: 首个待呈损伤时刻起 budget_us 内
    须呈帧; 到期 present_fair 强制呈 (越过 low 延迟/pacing),
    逾期呈帧记 deadline_misses。None 清除。"""
    if wid not in self.windows:
        _bad("no such window")
    if budget_us is None:
        return self._fair_state()["deadlines"].pop(
            wid, None) is not None
    if isinstance(budget_us, bool) or not isinstance(budget_us, int) \
            or budget_us <= 0:
        _bad("deadline budget must be positive int")
    self._fair_state()["deadlines"][wid] = budget_us
    return budget_us


def _dw_get_present_deadline(self, wid):
    if wid not in self.windows:
        _bad("no such window")
    return self._fair_state()["deadlines"].get(wid)


def _dw_clear_present_deadline(self, wid):
    if wid not in self.windows:
        _bad("no such window")
    return self._fair_state()["deadlines"].pop(wid, None) is not None


def _dw_present_order(self, now_us, lease=None):
    """phase9 跨窗口公平轮转顺序 (无副作用查询)。

    候选为全部活窗, 自上次服务窗的下一窗起按 wid 循环序排列
    (关窗自动出列, 游标不指向死窗); 每窗带 present_schedule
    判定, ready/deferred/empty 分账。查询不呈帧不移游标。
    """
    now_us = int(now_us)
    if now_us < 0:
        _bad("timestamp must be non-negative")
    if lease is not None and not isinstance(lease, FeedbackLease):
        _bad("feedback lease required")
    wids = sorted(self.windows)
    last = self._fair_state()["last_served"]
    if last in wids:
        i = wids.index(last)
        wids = wids[i + 1:] + wids[:i + 1]
    elif last is not None:
        # 游标窗已关: 自其 wid 之后第一活窗起, 不回绕独占首窗
        after = [w for w in wids if w > last]
        wids = after + [w for w in wids if w <= last]
    st = self._fair_state()
    rotation = {wid: i for i, wid in enumerate(wids)}
    out = []
    for wid in wids:
        sched = self.present_schedule(wid, now_us, lease)
        weight = st["weights"].get(wid, 1)
        served = st["served"].get(wid, 0)
        budget = st["deadlines"].get(wid)
        since = self._frame_ledger(wid).get("pending_since_us")
        deadline_us = (since + budget if budget is not None
                       and since is not None
                       and sched["pending_damage"] else None)
        out.append({"window": wid, "ready": sched["ready"],
                    "reason": sched["reason"],
                    "retry_after_us": sched["retry_after_us"],
                    "next_present_us": sched["next_present_us"],
                    "pending_damage": sched["pending_damage"],
                    "pending_priority": sched["pending_priority"],
                    "keyframe": sched["keyframe"],
                    # phase10 权重/截止分账
                    "weight": weight, "served": served,
                    "virtual": served / weight,
                    "deadline_budget_us": budget,
                    "deadline_us": deadline_us,
                    "overdue": bool(deadline_us is not None
                                    and now_us >= deadline_us)})
    # phase10 排序: 逾期窗最先 (截止早者先), 其余按虚拟服务量
    # served/weight 升序, 同值按 phase9 游标轮转序 (缺省权重全 1
    # 时与 phase9 轮转同口径)
    out.sort(key=lambda o: (
        0 if o["overdue"] else 1,
        o["deadline_us"] if o["overdue"] else 0,
        o["virtual"], rotation[o["window"]]))
    return out


def _dw_present_fair(self, now_us, lease=None):
    """phase9 公平轮转呈一帧: 按 present_order 序取首个 ready 窗。

    延迟窗跳过不阻塞其余窗 (损伤保留, skipped_deferred 分账);
    无 ready 时回 deferred (带最早 next_present_us) 或 empty,
    不移游标。呈帧成功才移游标至该窗, 防单窗持续损伤独占。
    未绑定 guest 的 ready 窗跳过登记 unbound, 不冒充可呈。
    """
    order = self.present_order(now_us, lease)
    st = self._fair_state()
    skipped, unbound = [], []
    for cand in order:
        # phase10 截止到期强制呈: 越过 low 延迟/pacing 判定,
        # ready 口径本身不改 (present_schedule 分账如实)
        due = cand["overdue"] and cand["pending_damage"] > 0
        if not cand["ready"] and not due:
            if cand["reason"] != "empty":
                skipped.append(cand["window"])
            continue
        if cand["window"] not in getattr(self, "_guest_binds", {}):
            unbound.append(cand["window"])
            continue
        frame = self.guest_present(cand["window"], now_us,
                                   force=due)
        if frame is None:            # 判定后状态变化: 如实继续轮转
            skipped.append(cand["window"])
            continue
        st["last_served"] = cand["window"]
        st["presented"] += 1
        st["served"][cand["window"]] = \
            st["served"].get(cand["window"], 0) + 1
        st["skipped_deferred"] += len(skipped)
        missed = bool(cand["deadline_us"] is not None
                      and now_us > cand["deadline_us"])
        if missed:
            st["deadline_misses"] += 1
        return {"presented": True, "frame": frame,
                "window": cand["window"],
                "skipped_deferred": skipped, "unbound": unbound,
                "deadline_missed": missed,
                "overdue_us": (now_us - cand["deadline_us"]
                               if missed else 0),
                "order": [o["window"] for o in order]}
    st["skipped_deferred"] += len(skipped)
    nxt = [o["next_present_us"] for o in order
           if o["next_present_us"] is not None]
    return {"presented": False,
            "reason": "deferred" if skipped else "empty",
            "next_present_us": min(nxt) if nxt else None,
            "skipped_deferred": skipped, "unbound": unbound,
            "deadline_missed": False, "overdue_us": 0,
            "order": [o["window"] for o in order]}


def _dw_fair_schedule_stats(self):
    st = self._fair_state()
    live = self.windows
    return {"last_served": st["last_served"],
            "presented": st["presented"],
            "skipped_deferred": st["skipped_deferred"],
            # phase10 只报活窗权重/服务/截止 (关窗不留账面)
            "weights": {w: v for w, v in st["weights"].items()
                        if w in live},
            "served": {w: v for w, v in st["served"].items()
                       if w in live},
            "deadlines": {w: v for w, v in st["deadlines"].items()
                          if w in live},
            "deadline_misses": st["deadline_misses"]}


def _dw_guest_damage(self, wid, rect, priority="normal", now_us=None):
    """登记 guest 表面损伤: 裁到表面内, 重叠/相邻矩形合并, 上限合成为包围盒。

    phase6: priority low/normal/high/critical, 合并取最高优先级;
    critical 损伤自动登记关键帧请求 (reason=critical-damage)。
    phase7: now_us 可选登记首个待呈损伤时刻, 供 low 合并延迟起算;
    窗口内后续损伤不重置该时刻。
    """
    win = self.windows.get(wid)
    if win is None:
        _bad("no such window")
    if not isinstance(rect, Rect):
        _bad("damage rect required")
    if priority not in DAMAGE_PRIORITIES:
        _bad("unknown damage priority")
    if now_us is not None and (isinstance(now_us, bool)
                               or not isinstance(now_us, int)
                               or now_us < 0):
        _bad("now_us must be non-negative int")
    led = self._frame_ledger(wid)
    w, h = win.display_size
    clipped = _rect_clip(rect, w, h)
    if clipped is None:
        led["clipped_out"] += 1
        return {"accepted": False, "damage_rects": len(led["damage"])}
    merged = clipped
    merged_prio = priority
    rest, rest_prio = [], []
    for old, old_prio in zip(led["damage"], led["damage_prio"]):
        if _rects_overlap_or_touch(old, merged):
            merged = _rect_union(old, merged)
            if _prio_rank(old_prio) > _prio_rank(merged_prio):
                merged_prio = old_prio
            led["coalesced"] += 1
        else:
            rest.append(old)
            rest_prio.append(old_prio)
    rest.append(merged)
    rest_prio.append(merged_prio)
    if len(rest) > MAX_DAMAGE_RECTS:      # 超限退化为全包围盒, 不丢损伤
        box = rest[0]
        for r in rest[1:]:
            box = _rect_union(box, r)
        rest = [box]
        rest_prio = [max(rest_prio, key=_prio_rank)]
        led["coalesced"] += 1
    if not led["damage"] and now_us is not None:
        led["pending_since_us"] = now_us
    led["damage"] = rest
    led["damage_prio"] = rest_prio
    if priority == "critical":
        self.request_keyframe(wid, "critical-damage")
    return {"accepted": True, "damage_rects": len(rest),
            "damage_area": sum(r.w * r.h for r in rest),
            "priority": merged_prio,
            "pending_priority": max(rest_prio, key=_prio_rank),
            "pending_since_us": led["pending_since_us"],
            "keyframe_requested": led["keyframe_requested"]}


def _dw_guest_present(self, wid, now_us, agreed=None, keyframe=False,
                      force=False):
    """present 一帧: 无损伤且非关键帧跳过计数; 尺寸变化自动全帧损伤。

    agreed 为 CodecNegotiator 协商结果时给出编码帧规格与码率预算估算字节
    (损伤面积占比缩放, 关键帧全预算), 不冒充真编码器输出。
    """
    win = self.windows.get(wid)
    if win is None:
        _bad("no such window")
    bind = getattr(self, "_guest_binds", {}).get(wid)
    if bind is None:
        _bad("window not bound to guest session")
    now_us = int(now_us)
    if now_us < 0:
        _bad("timestamp must be non-negative")
    led = self._frame_ledger(wid)
    if led["last_present_us"] is not None and now_us < led["last_present_us"]:
        _bad("present timestamp went backwards")
    w, h = win.display_size
    if led["size"] is not None and led["size"] != (w, h):
        led["damage"] = [Rect(0, 0, w, h)]   # resize 后旧损伤坐标失效
        led["damage_prio"] = ["critical"]
        keyframe = True
    # phase6: 已登记的关键帧请求使本帧必为关键帧, 无损伤也出全帧
    kf_reason = None
    if led["keyframe_requested"]:
        keyframe = True
        kf_reason = led["keyframe_reason"]
    elif keyframe:
        kf_reason = "explicit"
    # phase7: low-only 损伤未满合并窗口延迟 present, 损伤保留不丢
    # phase10: force (截止到期) 越过延迟强制呈, 缺省口径不变
    if not force and self._damage_defer(
            wid, now_us, keyframe) is not None:
        return None
    if not led["damage"] and not keyframe:
        led["skipped_empty"] += 1
        return None
    damage = led["damage"] or [Rect(0, 0, w, h)]
    prios = list(led["damage_prio"]) if led["damage"] else ["critical"]
    area = sum(r.w * r.h for r in damage)
    ratio = min(1.0, area / float(w * h)) if w * h else 1.0
    frame = {"window": wid, "guest_session": bind["guest_session"],
             "generation": bind["generation"], "seq": led["seq"] + 1,
             "ts_us": now_us, "size": (w, h), "keyframe": bool(keyframe),
             "keyframe_reason": kf_reason,
             "damage": [r.as_tuple() for r in damage],
             "damage_priorities": prios,
             "max_priority": max(prios, key=_prio_rank),
             "damage_ratio_permille": int(round(ratio * 1000))}
    if agreed is not None:
        if agreed.get("codec") not in CODECS:
            _bad("agreed codec required")
        budget = int(agreed["bitrate_kbps"]) * 1000 // 8 \
            // max(1, int(agreed["fps"]))
        frame["codec"] = agreed["codec"]
        frame["encode_size"] = (min(w, int(agreed["w"])),
                                min(h, int(agreed["h"])))
        frame["bytes_estimate"] = budget if keyframe else \
            max(1, int(budget * ratio))
        led["bytes_estimate"] += frame["bytes_estimate"]
    led["seq"] += 1
    led["presented"] += 1
    led["keyframes"] += 1 if keyframe else 0
    led["last_present_us"] = now_us
    led["size"] = (w, h)
    led["damage"] = []
    led["damage_prio"] = []
    led["pending_since_us"] = None
    led["keyframe_requested"] = False
    led["keyframe_reason"] = None
    return frame


def _dw_frame_stats(self, wid):
    if wid not in self.windows:
        _bad("no such window")
    led = self._frame_ledger(wid)
    return {"seq": led["seq"], "presented": led["presented"],
            "skipped_empty": led["skipped_empty"],
            "keyframes": led["keyframes"], "coalesced": led["coalesced"],
            "clipped_out": led["clipped_out"],
            "pending_damage": len(led["damage"]),
            "pending_priority": (max(led["damage_prio"], key=_prio_rank)
                                 if led["damage_prio"] else None),
            "keyframe_requested": led["keyframe_requested"],
            "keyframe_reason": led["keyframe_reason"],
            "keyframe_requests": led["keyframe_requests"],
            "low_delay_us": led.get("low_delay_us", 0),
            "pending_since_us": led.get("pending_since_us"),
            "damage_deferred": led.get("damage_deferred", 0),
            "schedule_merged": led.get("schedule_merged", 0),
            "next_present_us": (led["pending_since_us"]
                                + led["low_delay_us"]
                                if led.get("pending_since_us") is not None
                                and led.get("low_delay_us")
                                and led["damage_prio"]
                                and max(led["damage_prio"],
                                        key=_prio_rank) == "low"
                                else None),
            "bytes_estimate": led["bytes_estimate"],
            "dropped_pacing": led.get("dropped_pacing", 0),
            "adaptive_presented": led.get("adaptive_presented", 0),
            "last_present_us": led["last_present_us"]}


def _dw_clear_frame_ledger(self, wid):
    """真删帧账本 (关窗/解绑后), 之后可重建从 seq=1 起。"""
    return getattr(self, "_frame_ledgers", {}).pop(wid, None) is not None


DesktopWorkstation._frame_ledger = _dw_frame_ledger
DesktopWorkstation.set_damage_schedule = _dw_set_damage_schedule
DesktopWorkstation._damage_defer = _dw_damage_defer
DesktopWorkstation._damage_defer_peek = _dw_damage_defer_peek
DesktopWorkstation.present_schedule = _dw_present_schedule
DesktopWorkstation._fair_state = _dw_fair_state
DesktopWorkstation.present_order = _dw_present_order
DesktopWorkstation.present_fair = _dw_present_fair
DesktopWorkstation.fair_schedule_stats = _dw_fair_schedule_stats
DesktopWorkstation.set_fair_weight = _dw_set_fair_weight
DesktopWorkstation.get_fair_weight = _dw_get_fair_weight
DesktopWorkstation.clear_fair_weight = _dw_clear_fair_weight
DesktopWorkstation.set_present_deadline = _dw_set_present_deadline
DesktopWorkstation.get_present_deadline = _dw_get_present_deadline
DesktopWorkstation.clear_present_deadline = \
    _dw_clear_present_deadline
DesktopWorkstation.request_keyframe = _dw_request_keyframe
DesktopWorkstation.guest_damage = _dw_guest_damage
DesktopWorkstation.guest_present = _dw_guest_present
DesktopWorkstation.frame_stats = _dw_frame_stats
DesktopWorkstation.clear_frame_ledger = _dw_clear_frame_ledger


class MultiOutputDesktop:
    """多输出 (内屏+外屏) 工作区: 每输出一桌面, 窗口/guest 会话可迁移。

    迁移保留包名/分身用户/dpi/组/guest 绑定 (代次递增), 帧账本随窗走
    (seq 不回退); 外屏断开时其窗口迁回主输出, 不丢窗不丢 guest 会话。
    """

    def __init__(self, primary_area, pool_capacity=6):
        self.outputs = {"primary": DesktopWorkstation(primary_area,
                                                      pool_capacity)}
        self.primary = "primary"
        self._pool_capacity = pool_capacity

    def add_output(self, name, area):
        if not name or not isinstance(name, str):
            _bad("output name required")
        if name in self.outputs:
            raise DWError(-16, "output exists")          # -EBUSY
        self.outputs[name] = DesktopWorkstation(area,
                                                self._pool_capacity)
        return name

    def _ws(self, name):
        ws = self.outputs.get(name)
        if ws is None:
            _bad("no such output")
        return ws

    def locate(self, guest_session):
        """按 guest 会话找 (输出名, 窗口号); 未找到回 None。"""
        for name, ws in self.outputs.items():
            for wid, bind in getattr(ws, "_guest_binds", {}).items():
                if bind["guest_session"] == guest_session:
                    return (name, wid)
        return None

    def migrate_window(self, src_name, wid, dst_name):
        if src_name == dst_name:
            _bad("same output")
        src, dst = self._ws(src_name), self._ws(dst_name)
        win = src.windows.get(wid)
        if win is None:
            _bad("no such window")
        bind = getattr(src, "_guest_binds", {}).get(wid)
        if bind is not None and self.locate(bind["guest_session"]) \
                not in (None, (src_name, wid)):
            raise DWError(-16, "guest session bound elsewhere")
        frame = win.frame.clamp_into(dst.area)
        package, user = win.app_key
        # phase5: Stage 组/画布坐标/裁切/状态随迁移保留, 不回默认排布
        keep = {"group": win.group, "canvas_pos": win.canvas_pos,
                "crop": win.crop, "state": win.state,
                "snapshot": win.snapshot,
                "resize_commits": win.resize_commits}
        ledger = getattr(src, "_frame_ledgers", {}).pop(wid, None)
        was_focused = src.focused == wid
        # phase6: 迁移先释放绑定该窗的按下键, 按下态不随窗带到目标
        # 输出 (防粘键/旧输出报文借用), 其余窗的键不动
        released_keys = src.release_window_input(wid)
        src.close_window(wid)
        if keep["group"] is not None \
                and src.active_group == keep["group"] \
                and not any(w.group == keep["group"]
                            for w in src.windows.values()):
            src.active_group = None      # 组全迁走, 源不再留活动组
        new_wid = dst.open_window(package, user, frame, win.dpi_preset,
                                  win.group)
        new_win = dst.windows[new_wid]
        new_win.canvas_pos = keep["canvas_pos"]
        new_win.crop = keep["crop"]
        new_win.resize_commits = keep["resize_commits"]
        if keep["group"] is not None and was_focused:
            dst.active_group = keep["group"]
        if keep["state"] == "minimized":
            dst.minimize(new_wid)
        elif keep["state"] == "sleeping":
            new_win.state = "sleeping"
            new_win.snapshot = True
            dst.pool.release(new_wid)
            if dst.focused == new_wid:
                rest = [w for w in dst.windows.values()
                        if w.state == "active"]
                dst.focused = max(rest, key=lambda w: w.z).wid \
                    if rest else None
        if bind is not None:
            new_bind = dst.bind_guest(new_wid, bind["guest_session"],
                                      bind["distro"])
            # 代次在旧值上递增, 旧输出的帧/输入报文不能借用
            dst._guest_binds[new_wid]["generation"] = \
                bind["generation"] + 1
            new_bind = dict(dst._guest_binds[new_wid])
        else:
            new_bind = None
        if ledger is not None:
            if not hasattr(dst, "_frame_ledgers"):
                dst._frame_ledgers = {}
            dst._frame_ledgers[new_wid] = ledger
        if was_focused and keep["state"] == "active":
            dst.focus(new_wid)
        return {"window": new_wid, "output": dst_name,
                "package": package, "bind": new_bind,
                "frame": dst.windows[new_wid].frame.as_tuple(),
                "group": keep["group"],
                "canvas_pos": keep["canvas_pos"], "crop": keep["crop"],
                "released_keys": released_keys,
                "state": dst.windows[new_wid].state}

    def remove_output(self, name):
        """外屏断开: 窗口全部迁回主输出后真删该输出; 主输出不可删。"""
        if name == self.primary:
            _bad("cannot remove primary output")
        ws = self._ws(name)
        migrated = []
        for wid in list(ws.windows):
            migrated.append(
                self.migrate_window(name, wid, self.primary)["window"])
        del self.outputs[name]
        return migrated

    def window_count(self):
        return {name: len(ws.windows)
                for name, ws in self.outputs.items()}


class TrustedAdmission:
    """信任与准入联动: 未信任 peer 不得拿 desktop/standalone/companion。

    catalog 只读目录可未信任准入 (仅 ping/list_apps); 撤销信任连带
    断开该指纹全部会话并释放桌面所有权; token 轮换不断会话。
    """

    TRUSTED_ROLES = ("desktop", "standalone", "companion")

    def __init__(self, registry=None, trust=None):
        self.registry = registry or SessionRegistry()
        self.trust = trust or SessionTrustStore()
        self._sid_fp = {}       # sid -> fingerprint

    def admit(self, sid, role, fingerprint=None, token=None):
        if role in self.TRUSTED_ROLES:
            if not fingerprint or not self.trust.verify(fingerprint,
                                                        token):
                raise DWError(-13, "untrusted peer")     # -EACCES
        gen = self.registry.admit(sid, role)
        if fingerprint:
            self._sid_fp[sid] = fingerprint
        return gen

    def can(self, sid, action, generation=None):
        return self.registry.can(sid, action, generation)

    def disconnect(self, sid):
        self._sid_fp.pop(sid, None)
        return self.registry.disconnect(sid)

    def revoke_peer(self, fingerprint):
        """撤销信任真删 + 断开其全部会话; 回断开的 sid 列表。"""
        dropped = [sid for sid, fp in list(self._sid_fp.items())
                   if fp == fingerprint]
        for sid in dropped:
            self.disconnect(sid)
        self.trust.revoke(fingerprint)
        return dropped

    def sessions_of(self, fingerprint):
        return sorted(sid for sid, fp in self._sid_fp.items()
                      if fp == fingerprint)


# --- 终端输出流接线: guest 字节流 -> 窗格行缓冲, 信用窗口背压 ---

import codecs as _codecs
import re as _re

_ANSI_CSI = _re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07")


def _term_pane(self, tid, pid):
    pane = self._tab(tid)["panes"].get(pid)
    if pane is None:
        _bad("no such pane")
    return pane


def _term_attach_stream(self, tid, pid, credit_bytes=65536):
    """把窗格接到其 guest 会话输出流; 信用窗口控制背压。"""
    pane = _term_pane(self, tid, pid)
    if credit_bytes <= 0:
        _bad("credit must be positive")
    if pane.get("stream") is not None:
        raise DWError(-16, "stream already attached")    # -EBUSY
    guest = None
    if self.ws is not None and pane["window"] is not None:
        guest = self.ws.guest_surface_spec(
            pane["window"])["guest_session"]
    pane["stream"] = {"guest_session": guest, "credit": int(credit_bytes),
                      "credit_max": int(credit_bytes), "seq": 0,
                      "bytes_in": 0, "lines": 0, "partial": "",
                      "decoder": _codecs.getincrementaldecoder("utf-8")(
                          errors="replace")}
    return {"guest_session": guest, "credit": int(credit_bytes)}


def _term_feed_stream(self, tid, pid, data):
    """喂 guest 输出字节: 只消费信用内字节, 余量回调用方保留 (背压)。

    增量 UTF-8 解码 (跨块多字节不碎), ANSI CSI/OSC 剥除, \\r\\n 与 \\r
    归一为行界, 未满行留 partial 不提前入滚动缓冲。
    """
    pane = _term_pane(self, tid, pid)
    st = pane.get("stream")
    if st is None:
        _bad("stream not attached")
    if not isinstance(data, (bytes, bytearray)):
        _bad("stream data must be bytes")
    inp = pane.get("input")
    if inp is not None:
        _term_inp_defaults(inp)
        if inp["ixon"] and inp["output_stopped"]:
            # phase7 IXON 暂停: 不消费信用/字节, 余量回调用方保留
            return {"consumed": 0, "remaining": len(data),
                    "credit": st["credit"], "lines": 0,
                    "seq": st["seq"], "flow_stopped": True}
    take = min(len(data), st["credit"])
    chunk = bytes(data[:take])
    st["credit"] -= take
    st["bytes_in"] += take
    text = st["decoder"].decode(chunk)
    text = _ANSI_CSI.sub("", text)
    buf = st["partial"] + text.replace("\r\n", "\n").replace("\r", "\n")
    lines = buf.split("\n")
    st["partial"] = lines.pop()
    for line in lines:
        # phase5: 键入回显抑制 — guest 原样回显已键入行只抑制一次
        inp = pane.get("input")
        if inp is not None and inp["echo"] and inp["pending_echo"] \
                and line == inp["pending_echo"][0]:
            inp["pending_echo"].pop(0)
            inp["echo_suppressed"] += 1
            continue
        self.write_output(tid, pid, line)
        st["lines"] += 1
    if take:
        st["seq"] += 1
    return {"consumed": take, "remaining": len(data) - take,
            "credit": st["credit"], "lines": len(lines), "seq": st["seq"]}


def _term_ack_stream(self, tid, pid, nbytes):
    """消费端确认后归还信用, 不超窗口上限。"""
    pane = _term_pane(self, tid, pid)
    st = pane.get("stream")
    if st is None:
        _bad("stream not attached")
    if nbytes <= 0:
        _bad("ack must be positive")
    st["credit"] = min(st["credit_max"], st["credit"] + int(nbytes))
    return st["credit"]


def _term_detach_stream(self, tid, pid, flush=True):
    """断开输出流: flush 把 partial 末行入缓冲; 真删流状态可重接。"""
    pane = _term_pane(self, tid, pid)
    st = pane.pop("stream", None)
    if st is None:
        return False
    tail = st["partial"] + _ANSI_CSI.sub("", st["decoder"].decode(b"",
                                                                   True))
    if flush and tail:
        self.write_output(tid, pid, tail)
    return True


def _term_stream_stats(self, tid, pid):
    pane = _term_pane(self, tid, pid)
    st = pane.get("stream")
    if st is None:
        return None
    return {"guest_session": st["guest_session"], "credit": st["credit"],
            "seq": st["seq"], "bytes_in": st["bytes_in"],
            "lines": st["lines"], "partial_len": len(st["partial"])}


TerminalShell.attach_stream = _term_attach_stream
TerminalShell.feed_stream = _term_feed_stream
TerminalShell.ack_stream = _term_ack_stream
TerminalShell.detach_stream = _term_detach_stream
TerminalShell.stream_stats = _term_stream_stats


# --- phase5: present 码率联动降帧 / 组迁移 / 准入联动 / 终端输入流 ---


def _dw_guest_present_adaptive(self, wid, now_us, lease, now_tick=None,
                               keyframe=False):
    """present 与 FeedbackLease 联动: 码率被反馈压低时按比例降帧。

    有效帧率 = 协商 fps * 当前码率/上限码率 (下限 1); 距上帧不足
    1/有效帧率的非关键帧降帧跳过, 损伤保留不丢、计数登记, 回
    retry_after_us 供调用方重排; 关键帧不降。租约未开/过期响亮拒,
    损伤同样保留。字节估算按当前码率与有效帧率, 非真码流。
    """
    win = self.windows.get(wid)
    if win is None:
        _bad("no such window")
    if not isinstance(lease, FeedbackLease):
        _bad("feedback lease required")
    if lease.expires_at is None:
        _bad("feedback lease not open")
    if now_tick is not None and now_tick > lease.expires_at:
        lease.expired_rejected += 1
        raise DWError(-110, "feedback lease expired")   # -ETIMEDOUT
    now_us = int(now_us)
    led = self._frame_ledger(wid)
    led.setdefault("dropped_pacing", 0)
    led.setdefault("adaptive_presented", 0)
    eff_fps = max(1, lease.fps * lease.bitrate_kbps
                  // max(1, lease.cap_kbps))
    interval_us = -(-1000000 // eff_fps)          # ceil
    last = led["last_present_us"]
    # phase6: 已登记关键帧请求与显式 keyframe 同样不降帧
    if led.get("keyframe_requested"):
        keyframe = True
    # phase8: 损伤延迟与 pacing 合并排程, 两面同时未满取较晚者,
    # reason 分账登记, 调用方按 next_present_us 一次重排即可
    damage_retry = self._damage_defer(wid, now_us, keyframe)
    pacing_retry = None
    if not keyframe and led["damage"] and last is not None \
            and now_us - last < interval_us:
        pacing_retry = interval_us - (now_us - last)
    if damage_retry is not None or pacing_retry is not None:
        if pacing_retry is not None:
            led["dropped_pacing"] += 1
        if damage_retry is not None and pacing_retry is not None:
            led["schedule_merged"] = led.get("schedule_merged", 0) + 1
            reason = "damage-deferred+pacing"
        elif damage_retry is not None:
            reason = "damage-deferred"
        else:
            reason = "pacing"
        retry = max(damage_retry or 0, pacing_retry or 0)
        return {"presented": False, "reason": reason,
                "retry_after_us": retry,
                "damage_retry_after_us": damage_retry,
                "pacing_retry_after_us": pacing_retry,
                "next_present_us": now_us + retry,
                "effective_fps": eff_fps,
                "bitrate_kbps": lease.bitrate_kbps,
                "pending_damage": len(led["damage"]),
                "pending_priority": (max(led["damage_prio"],
                                         key=_prio_rank)
                                     if led["damage_prio"] else None)}
    agreed = {"codec": lease.codec, "w": win.display_size[0],
              "h": win.display_size[1], "fps": eff_fps,
              "bitrate_kbps": lease.bitrate_kbps}
    frame = self.guest_present(wid, now_us, agreed=agreed,
                               keyframe=keyframe)
    if frame is None:
        return {"presented": False, "reason": "empty",
                "effective_fps": eff_fps,
                "bitrate_kbps": lease.bitrate_kbps}
    led["adaptive_presented"] += 1
    frame["presented"] = True
    frame["effective_fps"] = eff_fps
    frame["bitrate_kbps"] = lease.bitrate_kbps
    return frame


DesktopWorkstation.guest_present_adaptive = _dw_guest_present_adaptive


def _mo_migrate_group(self, src_name, group, dst_name):
    """整组迁移: Stage 组全部窗口按 z 序迁到目标输出, 组/画布保留。

    空组响亮拒; 活动组随迁 (源组空后清活动组, 见 migrate_window)。
    """
    if not group:
        _bad("group required")
    src = self._ws(src_name)
    self._ws(dst_name)
    members = sorted((w for w in src.windows.values()
                      if w.group == group), key=lambda w: w.z)
    if not members:
        _bad("no such group on output")
    moved = [self.migrate_window(src_name, w.wid, dst_name)
             for w in members]
    if src.active_group == group:
        src.active_group = None
    dst = self._ws(dst_name)
    if any(m["state"] == "active" for m in moved):
        dst.active_group = group
    return moved


MultiOutputDesktop.migrate_group = _mo_migrate_group


def _adm_linkage(self):
    st = getattr(self, "_linkage", None)
    if st is None:
        st = self._linkage = {"files": None, "clipboard": None,
                              "transfers_cancelled": 0,
                              "clipboard_cleared": 0}
    return st


def _adm_attach_file_ledger(self, ledger):
    if not isinstance(ledger, FileTransferLedger):
        _bad("file ledger required")
    self._linkage_state()["files"] = ledger
    return True


def _adm_attach_clipboard(self, sync):
    if not isinstance(sync, ClipboardSync):
        _bad("clipboard sync required")
    self._linkage_state()["clipboard"] = sync
    return True


def _adm_require(self, sid, action):
    if not self.can(sid, action):
        raise DWError(-13, "session cannot %s" % action)   # -EACCES


def _adm_file_begin(self, sid, name, total, direction="pull"):
    """准入联动文件面: 无 file 能力 (catalog) 响亮拒; peer 绑定 sid。"""
    self._require(sid, "file")
    ledger = self._linkage_state()["files"]
    if ledger is None:
        _bad("file ledger not attached")
    return ledger.begin(sid, name, total, direction)


def _adm_file_owned(self, sid, tid):
    ledger = self._linkage_state()["files"]
    if ledger is None:
        _bad("file ledger not attached")
    t = ledger.transfers.get(tid)
    if t is None:
        _bad("no such transfer")
    if t["peer"] != sid:
        raise DWError(-1, "transfer owned by other session")  # -EPERM
    return ledger


def _adm_file_send(self, sid, tid, offset, data):
    self._require(sid, "file")
    return self._file_owned(sid, tid).send_chunk(tid, offset, data)


def _adm_file_ack(self, sid, tid, upto):
    self._require(sid, "file")
    return self._file_owned(sid, tid).ack(tid, upto)


def _adm_file_result(self, sid, tid):
    self._require(sid, "file")
    return self._file_owned(sid, tid).result(tid)


def _adm_file_cancel(self, sid, tid):
    self._require(sid, "file")
    return self._file_owned(sid, tid).cancel(tid)


def _adm_clipboard_receive(self, sid, seq, content):
    """剪贴板 owner 绑定会话 sid, 调用方不能冒充他人 owner。"""
    self._require(sid, "clipboard")
    sync = self._linkage_state()["clipboard"]
    if sync is None:
        _bad("clipboard not attached")
    return sync.receive(sid, seq, content)


def _adm_clipboard_read(self, sid):
    self._require(sid, "clipboard")
    sync = self._linkage_state()["clipboard"]
    if sync is None:
        _bad("clipboard not attached")
    return sync.read()


def _adm_cancel_session_transfers(self, sid):
    st = self._linkage_state()
    ledger = st["files"]
    n = 0
    if ledger is not None:
        for tid, t in list(ledger.transfers.items()):
            if t["peer"] == sid and t["state"] in ("active", "paused"):
                ledger.cancel(tid)
                n += 1
    st["transfers_cancelled"] += n
    return n


def _adm_disconnect_linked(self, sid):
    """断开会话连带取消其在途传输 (数据真删, 并发槽释放)。"""
    self._cancel_session_transfers(sid)
    self._sid_fp.pop(sid, None)
    return self.registry.disconnect(sid)


def _adm_revoke_peer_linked(self, fingerprint):
    """撤销信任: 断会话+取消传输; 其剪贴板内容清空不留给接管者。"""
    dropped = [sid for sid, fp in list(self._sid_fp.items())
               if fp == fingerprint]
    st = self._linkage_state()
    sync = st["clipboard"]
    if sync is not None and sync.owner in dropped:
        sync.local_clear()
        st["clipboard_cleared"] += 1
    for sid in dropped:
        self.disconnect(sid)
    self.trust.revoke(fingerprint)
    return dropped


def _adm_linkage_stats(self):
    st = self._linkage_state()
    return {"files_attached": st["files"] is not None,
            "clipboard_attached": st["clipboard"] is not None,
            "transfers_cancelled": st["transfers_cancelled"],
            "clipboard_cleared": st["clipboard_cleared"]}


TrustedAdmission._linkage_state = _adm_linkage
TrustedAdmission.attach_file_ledger = _adm_attach_file_ledger
TrustedAdmission.attach_clipboard = _adm_attach_clipboard
TrustedAdmission._require = _adm_require
TrustedAdmission.file_begin = _adm_file_begin
TrustedAdmission._file_owned = _adm_file_owned
TrustedAdmission.file_send = _adm_file_send
TrustedAdmission.file_ack = _adm_file_ack
TrustedAdmission.file_result = _adm_file_result
TrustedAdmission.file_cancel = _adm_file_cancel
TrustedAdmission.clipboard_receive = _adm_clipboard_receive
TrustedAdmission.clipboard_read = _adm_clipboard_read
TrustedAdmission._cancel_session_transfers = \
    _adm_cancel_session_transfers
TrustedAdmission.disconnect = _adm_disconnect_linked
TrustedAdmission.revoke_peer = _adm_revoke_peer_linked
TrustedAdmission.linkage_stats = _adm_linkage_stats


# --- 终端输入流: 键入 -> guest stdin, 行纪律 + 回显抑制 ---

_TERM_KEYS = {
    "enter": b"\r", "tab": b"\t", "backspace": b"\x7f",
    "ctrl-c": b"\x03", "ctrl-d": b"\x04", "ctrl-z": b"\x1a",
    "escape": b"\x1b", "up": b"\x1b[A", "down": b"\x1b[B",
    "right": b"\x1b[C", "left": b"\x1b[D",
    "home": b"\x1b[H", "end": b"\x1b[F",
}


_TERM_CC_DEFAULTS = {"vintr": 0x03, "veof": 0x04, "verase": 0x7f,
                     "vkill": 0x15, "vstart": 0x11, "vstop": 0x13}


def _term_cc_norm(name, value):
    """phase7 控制字符规范化: int/单字节 bytes, None 禁用该字符。

    只收 ASCII (含 DEL), \\r/\\n 是行界不可重映射; 坏值响亮拒。
    """
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)) and len(value) == 1:
        value = value[0]
    if isinstance(value, bool) or not isinstance(value, int) \
            or not 0 <= value <= 0x7f or value in (0x0a, 0x0d):
        _bad("bad control char %s" % name)
    return value


def _term_cc_check(cc):
    seen = {}
    for name, value in cc.items():
        if value is None:
            continue
        if value in seen:
            _bad("control char %s duplicates %s" % (name, seen[value]))
        seen[value] = name
    return cc


def _term_vmin_vtime_norm(vmin, vtime):
    """phase8 VMIN/VTIME 校验: 0..255 整数 (VTIME 单位分秒)。"""
    for name, value in (("vmin", vmin), ("vtime", vtime)):
        if isinstance(value, bool) or not isinstance(value, int) \
                or not 0 <= value <= 255:
            _bad("%s must be int in 0..255" % name)
    return vmin, vtime


def _term_attach_input(self, tid, pid, echo=True, canonical=False,
                       isig=True, ixon=False, ixany=False,
                       opost=False, onlcr=True, ocrnl=False,
                       onocr=False, vmin=1, vtime=0,
                       vtime_interbyte=False, **cc_kw):
    """接输入流到窗格 guest 会话; echo 开时登记回显抑制期望。

    phase6 termios 规格: canonical 行缓冲 (整行才可读, Ctrl-D 刷
    半行), isig 控制 Ctrl-C 是否作中断; 缺省 canonical=False 保
    phase5 立即队列口径, 显式开启才进行纪律。
    phase7: vintr/veof/verase/vkill/vstart/vstop 可重映射或 None
    禁用; ixon 开时 vstop 暂停 guest 输出流、vstart 恢复 (流控
    字符不入 stdin 队列), ixany 开时任意非 vstop 字符亦恢复。
    """
    unknown = set(cc_kw) - set(_TERM_CC_DEFAULTS)
    if unknown:
        _bad("unknown control char %s" % sorted(unknown)[0])
    cc = _term_cc_check({name: _term_cc_norm(
        name, cc_kw.get(name, default))
        for name, default in _TERM_CC_DEFAULTS.items()})
    vmin, vtime = _term_vmin_vtime_norm(vmin, vtime)
    pane = _term_pane(self, tid, pid)
    if pane.get("input") is not None:
        raise DWError(-16, "input already attached")     # -EBUSY
    guest = None
    if self.ws is not None and pane["window"] is not None:
        guest = self.ws.guest_surface_spec(
            pane["window"])["guest_session"]
    pane["input"] = {"guest_session": guest, "echo": bool(echo),
                     "canonical": bool(canonical), "isig": bool(isig),
                     "ixon": bool(ixon), "ixany": bool(ixany), "cc": cc,
                     # phase8 OPOST 输出变换 / VMIN/VTIME 原始读
                     "opost": bool(opost), "onlcr": bool(onlcr),
                     # phase9 OCRNL/ONOCR 列状态 / VTIME 字节间
                     "ocrnl": bool(ocrnl), "onocr": bool(onocr),
                     "output_column": 0,
                     "vtime_interbyte": bool(vtime_interbyte),
                     "last_input_us": None,
                     "vmin": vmin, "vtime": vtime,
                     "queue_since_us": None, "opost_transformed": 0,
                     "output_stopped": False, "flow_stops": 0,
                     "flow_starts": 0, "killed_lines": 0,
                     "queue": bytearray(), "canon": bytearray(),
                     "eof_pending": False, "line": "",
                     "pending_echo": [], "seq": 0, "bytes_in": 0,
                     "lines_sent": 0, "echo_suppressed": 0,
                     "interrupts": 0}
    return {"guest_session": guest, "echo": bool(echo),
            "canonical": bool(canonical), "isig": bool(isig),
            "ixon": bool(ixon), "ixany": bool(ixany), "cc": dict(cc),
            "opost": bool(opost), "onlcr": bool(onlcr),
            "ocrnl": bool(ocrnl), "onocr": bool(onocr),
            "vtime_interbyte": bool(vtime_interbyte),
            "vmin": vmin, "vtime": vtime}


def _term_inp_defaults(inp):
    inp.setdefault("ixon", False)
    inp.setdefault("ixany", False)
    inp.setdefault("cc", dict(_TERM_CC_DEFAULTS))
    inp.setdefault("output_stopped", False)
    inp.setdefault("flow_stops", 0)
    inp.setdefault("flow_starts", 0)
    inp.setdefault("killed_lines", 0)
    inp.setdefault("opost", False)
    inp.setdefault("onlcr", True)
    inp.setdefault("vmin", 1)
    inp.setdefault("vtime", 0)
    inp.setdefault("queue_since_us", None)
    inp.setdefault("opost_transformed", 0)
    inp.setdefault("ocrnl", False)
    inp.setdefault("onocr", False)
    inp.setdefault("output_column", 0)
    inp.setdefault("vtime_interbyte", False)
    inp.setdefault("last_input_us", None)
    return inp


def _term_set_termios(self, tid, pid, echo=None, canonical=None,
                      isig=None, ixon=None, ixany=None,
                      opost=None, onlcr=None, ocrnl=None,
                      onocr=None, vmin=None, vtime=None,
                      vtime_interbyte=None, **cc_kw):
    """切换 termios 模式; echo 关清回显期望 (密码输入不留痕),
    canonical 关把行缓冲刷入可读队列不丢字节。

    phase7: ixon 关连带恢复被暂停的输出流 (不留死停状态);
    控制字符重映射整表校验后才生效, 坏值不半改。
    """
    unknown = set(cc_kw) - set(_TERM_CC_DEFAULTS)
    if unknown:
        _bad("unknown control char %s" % sorted(unknown)[0])
    pane = _term_pane(self, tid, pid)
    inp = pane.get("input")
    if inp is None:
        _bad("input not attached")
    _term_inp_defaults(inp)
    if vmin is not None or vtime is not None:
        # phase8 整对校验后才生效, 坏值不半改
        new_vmin, new_vtime = _term_vmin_vtime_norm(
            inp["vmin"] if vmin is None else vmin,
            inp["vtime"] if vtime is None else vtime)
        inp["vmin"], inp["vtime"] = new_vmin, new_vtime
    if cc_kw:
        cc = dict(inp["cc"])
        for name, value in cc_kw.items():
            cc[name] = _term_cc_norm(name, value)
        inp["cc"] = _term_cc_check(cc)
    if echo is not None:
        inp["echo"] = bool(echo)
        if not inp["echo"]:
            inp["pending_echo"] = []
    if canonical is not None:
        if inp["canonical"] and not canonical and inp["canon"]:
            inp["queue"].extend(inp["canon"])
            inp["canon"] = bytearray()
        inp["canonical"] = bool(canonical)
    if isig is not None:
        inp["isig"] = bool(isig)
    if ixon is not None:
        inp["ixon"] = bool(ixon)
        if not inp["ixon"] and inp["output_stopped"]:
            inp["output_stopped"] = False
            inp["flow_starts"] += 1
    if ixany is not None:
        inp["ixany"] = bool(ixany)
    if opost is not None:
        inp["opost"] = bool(opost)
    if onlcr is not None:
        inp["onlcr"] = bool(onlcr)
    if ocrnl is not None:
        inp["ocrnl"] = bool(ocrnl)
    if onocr is not None:
        inp["onocr"] = bool(onocr)
    if vtime_interbyte is not None:
        inp["vtime_interbyte"] = bool(vtime_interbyte)
    return {"echo": inp["echo"], "canonical": inp["canonical"],
            "isig": inp["isig"], "ixon": inp["ixon"],
            "ixany": inp["ixany"], "cc": dict(inp["cc"]),
            "opost": inp["opost"], "onlcr": inp["onlcr"],
            "ocrnl": inp["ocrnl"], "onocr": inp["onocr"],
            "vtime_interbyte": inp["vtime_interbyte"],
            "vmin": inp["vmin"], "vtime": inp["vtime"]}


def _term_get_termios(self, tid, pid):
    pane = _term_pane(self, tid, pid)
    inp = pane.get("input")
    if inp is None:
        return None
    return {"echo": inp["echo"], "canonical": inp["canonical"],
            "isig": inp["isig"]}


def _term_get_termios_cc(self, tid, pid):
    """phase7 全量 termios 面 (含 ixon/ixany/控制字符表)。"""
    pane = _term_pane(self, tid, pid)
    inp = pane.get("input")
    if inp is None:
        return None
    _term_inp_defaults(inp)
    return {"echo": inp["echo"], "canonical": inp["canonical"],
            "isig": inp["isig"], "ixon": inp["ixon"],
            "ixany": inp["ixany"], "cc": dict(inp["cc"]),
            "opost": inp["opost"], "onlcr": inp["onlcr"],
            "ocrnl": inp["ocrnl"], "onocr": inp["onocr"],
            "vtime_interbyte": inp["vtime_interbyte"],
            "vmin": inp["vmin"], "vtime": inp["vtime"],
            "output_stopped": inp["output_stopped"]}


def _term_send_input(self, tid, pid, data, now_us=None):
    """键入字节入 guest stdin 队列; 行尾登记回显期望, Ctrl-C 清行。

    文本按 UTF-8 编码; \\r 与 \\n 均作行尾 (队列保留原字节);
    退格回删行缓冲末字; 未接输入流响亮拒。
    """
    pane = _term_pane(self, tid, pid)
    inp = pane.get("input")
    if inp is None:
        _bad("input not attached")
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, (bytes, bytearray)):
        _bad("input data must be bytes or str")
    data = bytes(data)
    if now_us is not None and (isinstance(now_us, bool)
                               or not isinstance(now_us, int)
                               or now_us < 0):
        _bad("now_us must be non-negative int")
    _term_inp_defaults(inp)
    queue_was_empty = not inp["queue"]
    cc = inp["cc"]
    inp["bytes_in"] += len(data)
    if data:
        inp["seq"] += 1
    if not inp["canonical"]:
        queued = data
        if inp["ixon"]:
            # phase7 流控字符被行纪律消费, 不进 guest stdin 队列
            flow = {v for v in (cc["vstart"], cc["vstop"])
                    if v is not None}
            queued = bytes(b for b in data if b not in flow)
        inp["queue"].extend(queued)
    text = data.decode("utf-8", errors="replace")
    for ch in text:
        code = ord(ch) if len(ch) == 1 else None
        # phase7 IXON 流控优先: vstop 暂停输出, vstart/ixany 恢复
        if inp["ixon"] and code is not None \
                and code == cc["vstop"]:
            if not inp["output_stopped"]:
                inp["output_stopped"] = True
                inp["flow_stops"] += 1
            continue
        if inp["ixon"] and code is not None \
                and code == cc["vstart"]:
            if inp["output_stopped"]:
                inp["output_stopped"] = False
                inp["flow_starts"] += 1
            continue
        if inp["ixon"] and inp["ixany"] and inp["output_stopped"]:
            inp["output_stopped"] = False
            inp["flow_starts"] += 1
        if ch in ("\r", "\n"):
            if inp["canonical"]:
                inp["queue"].extend(inp["canon"])
                inp["queue"].extend(b"\n")
                inp["canon"] = bytearray()
            if inp["echo"] and inp["line"]:
                inp["pending_echo"].append(inp["line"])
            inp["line"] = ""
            inp["lines_sent"] += 1
        elif code is not None and code == cc["vintr"] \
                and inp["isig"]:    # 中断当前行 (可重映射)
            inp["line"] = ""
            inp["canon"] = bytearray()        # canonical 半行真删
            inp["interrupts"] += 1
        elif code is not None and code == cc["veof"] \
                and inp["canonical"]:   # EOF 刷半行/一次 EOF
            if inp["canon"]:
                inp["queue"].extend(inp["canon"])
                inp["canon"] = bytearray()
            else:
                inp["eof_pending"] = True
        elif code is not None and code == cc["vkill"] \
                and inp["canonical"]:   # phase7 整行真删
            inp["line"] = ""
            inp["canon"] = bytearray()
            inp["killed_lines"] += 1
        elif code is not None and code == cc["verase"]:
            inp["line"] = inp["line"][:-1]
            if inp["canonical"] and inp["canon"]:
                # 回删末个 UTF-8 字符的字节, 不碎多字节
                del inp["canon"][len(
                    bytes(inp["canon"]).decode(
                        "utf-8", errors="replace")[:-1]
                    .encode("utf-8")):]
        elif ch >= " " and ch != "\x7f":
            inp["line"] += ch
            if inp["canonical"]:
                inp["canon"].extend(ch.encode("utf-8"))
        elif inp["canonical"] and code != cc["veof"]:
            # isig 关/重映射后旧 Ctrl-C 等作普通字节进行缓冲
            inp["canon"].extend(ch.encode("utf-8"))
    if queue_was_empty and inp["queue"] and now_us is not None:
        # phase8 首字节时刻供 VTIME 计时, 后续字节不重置
        inp["queue_since_us"] = now_us
    if inp["queue"] and now_us is not None:
        # phase9 字节间计时基准: 每批新字节更新末字节时刻
        inp["last_input_us"] = now_us
    return {"queued": len(inp["queue"]), "staged": len(inp["canon"]),
            "seq": inp["seq"], "lines_sent": inp["lines_sent"],
            "output_stopped": inp["output_stopped"]}


def _term_send_key(self, tid, pid, key):
    seq = _TERM_KEYS.get(key)
    if seq is None:
        _bad("unknown key")
    return self.send_input(tid, pid, seq)


def _term_input_readable(self, tid, pid, now_us=None):
    """phase8 VMIN/VTIME 可读判定 (raw 面; canonical 整行即读)。

    VMIN=0 立即可读 (含空); 队列 >= VMIN 可读; VTIME>0 且首字节
    已等待满 VTIME 分秒时部分可读; 无时刻登记不编造超时。
    """
    pane = _term_pane(self, tid, pid)
    inp = pane.get("input")
    if inp is None:
        _bad("input not attached")
    _term_inp_defaults(inp)
    queued = len(inp["queue"])
    if inp["canonical"]:
        return {"readable": bool(queued or inp["eof_pending"]),
                "queued": queued, "reason": "canonical"}
    if inp["vmin"] == 0:
        return {"readable": True, "queued": queued, "reason": "vmin0"}
    if queued >= inp["vmin"]:
        return {"readable": True, "queued": queued, "reason": "vmin"}
    # phase9 字节间模式以末字节时刻起算 (每字节重置), 缺省首字节
    since = inp["last_input_us"] if inp.get("vtime_interbyte") \
        else inp["queue_since_us"]
    if queued and inp["vtime"] and now_us is not None \
            and since is not None \
            and now_us - since >= inp["vtime"] * 100000:
        return {"readable": True, "queued": queued, "reason": "vtime"}
    return {"readable": False, "queued": queued,
            "reason": "waiting", "vmin": inp["vmin"],
            "vtime": inp["vtime"]}


def _term_read_input(self, tid, pid, max_bytes=None, now_us=None):
    """guest 侧读 stdin: 取走队列字节 (真删), 空队列回 b''。

    phase8 raw 面 VMIN/VTIME: 未达可读条件回 b'' 不消费队列
    (非阻塞模型口径); canonical 与缺省 VMIN=1 旧口径不变。
    """
    pane = _term_pane(self, tid, pid)
    inp = pane.get("input")
    if inp is None:
        _bad("input not attached")
    if max_bytes is not None and max_bytes <= 0:
        _bad("max_bytes must be positive")
    _term_inp_defaults(inp)
    if not inp["queue"] and inp.get("eof_pending"):
        inp["eof_pending"] = False    # canonical 空行 Ctrl-D: 一次 EOF
        return b""
    if not self.input_readable(tid, pid, now_us)["readable"]:
        return b""
    if max_bytes is None:
        out = bytes(inp["queue"])
        inp["queue"].clear()
    else:
        out = bytes(inp["queue"][:max_bytes])
        del inp["queue"][:max_bytes]
    if not inp["queue"]:
        inp["queue_since_us"] = None
        inp["last_input_us"] = None
    elif now_us is not None:
        inp["queue_since_us"] = now_us   # 余量首字节重新计时
        inp["last_input_us"] = now_us
    return out


def _term_transform_output(self, tid, pid, data):
    """phase8/9 OPOST 输出变换 (列状态跨调用保留)。

    ONLCR: 裸 \\n 扩 \\r\\n (已有 \\r\\n 不重复扩);
    OCRNL: \\r 映射 \\n; ONOCR: 行首 (列 0) 的 \\r 丢弃,
    行中保留。opost 关原样回且不改列状态; 变换/丢弃计数登记。
    模型面非真 PTY 输出队列 (无填充延迟/ONLRET)。
    """
    pane = _term_pane(self, tid, pid)
    inp = pane.get("input")
    if inp is None:
        _bad("input not attached")
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, (bytes, bytearray)):
        _bad("output data must be bytes or str")
    data = bytes(data)
    _term_inp_defaults(inp)
    if not inp["opost"]:
        return data
    out = bytearray()
    prev = None
    for byte in data:
        if byte == 0x0d:                       # CR
            if inp["onocr"] and inp["output_column"] == 0:
                inp["opost_transformed"] += 1  # 行首 CR 真丢
            elif inp["ocrnl"]:
                out.append(0x0a)
                inp["opost_transformed"] += 1
                inp["output_column"] = 0
            else:
                out.append(byte)
                inp["output_column"] = 0
        elif byte == 0x0a:                     # NL
            if inp["onlcr"] and prev != 0x0d:
                out.append(0x0d)
                inp["opost_transformed"] += 1
            out.append(byte)
            inp["output_column"] = 0
        else:
            out.append(byte)
            inp["output_column"] += 1
        prev = byte
    return bytes(out)


def _term_detach_input(self, tid, pid):
    """真删输入流状态 (队列/回显期望一并删), 之后可重接。"""
    pane = _term_pane(self, tid, pid)
    return pane.pop("input", None) is not None


def _term_input_stats(self, tid, pid):
    pane = _term_pane(self, tid, pid)
    inp = pane.get("input")
    if inp is None:
        return None
    _term_inp_defaults(inp)
    return {"guest_session": inp["guest_session"], "echo": inp["echo"],
            "canonical": inp["canonical"], "isig": inp["isig"],
            "ixon": inp["ixon"], "ixany": inp["ixany"],
            "cc": dict(inp["cc"]),
            "output_stopped": inp["output_stopped"],
            "opost": inp["opost"], "onlcr": inp["onlcr"],
            "ocrnl": inp["ocrnl"], "onocr": inp["onocr"],
            "vtime_interbyte": inp["vtime_interbyte"],
            "last_input_us": inp["last_input_us"],
            "output_column": inp["output_column"],
            "vmin": inp["vmin"], "vtime": inp["vtime"],
            "queue_since_us": inp["queue_since_us"],
            "opost_transformed": inp["opost_transformed"],
            "flow_stops": inp["flow_stops"],
            "flow_starts": inp["flow_starts"],
            "killed_lines": inp["killed_lines"],
            "staged": len(inp["canon"]),
            "eof_pending": inp["eof_pending"],
            "queued": len(inp["queue"]), "seq": inp["seq"],
            "bytes_in": inp["bytes_in"],
            "lines_sent": inp["lines_sent"],
            "pending_echo": len(inp["pending_echo"]),
            "echo_suppressed": inp["echo_suppressed"],
            "interrupts": inp["interrupts"]}


TerminalShell.attach_input = _term_attach_input
TerminalShell.set_termios = _term_set_termios
TerminalShell.get_termios = _term_get_termios
TerminalShell.get_termios_cc = _term_get_termios_cc
TerminalShell.send_input = _term_send_input
TerminalShell.send_key = _term_send_key
TerminalShell.read_input = _term_read_input
TerminalShell.input_readable = _term_input_readable
TerminalShell.transform_output = _term_transform_output
TerminalShell.detach_input = _term_detach_input
TerminalShell.input_stats = _term_input_stats


# --- phase6: 准入与通知面联动 ---

MAX_NOTIFICATIONS = 64


def _adm_notify_state(self):
    st = getattr(self, "_notifications", None)
    if st is None:
        st = self._notifications = {"queues": {}, "seq": 0, "sent": 0,
                                    "dropped": 0, "suppress": 0,
                                    "file_notified": set(),
                                    # phase7 订阅过滤
                                    "filters": {}, "filtered": 0,
                                    # phase8 迁移定向订阅/优先级队列
                                    "migration_subs": {},
                                    "migration_filtered": 0,
                                    # phase9 迁移输出/组范围
                                    "migration_scopes": {}}
    st.setdefault("filters", {})
    st.setdefault("filtered", 0)
    st.setdefault("migration_subs", {})
    st.setdefault("migration_filtered", 0)
    st.setdefault("migration_scopes", {})
    return st


NOTIFICATION_PRIORITIES = ("low", "normal", "high", "critical")


def _adm_kind_match(pattern, kind):
    if pattern.endswith("*"):
        return kind.startswith(pattern[:-1])
    return pattern == kind


def _adm_notification_filtered(self, sid, kind):
    filt = self._notify_state()["filters"].get(sid)
    if not filt:
        return False
    kinds, exclude = filt["kinds"], filt["exclude_kinds"]
    if kinds is not None and not any(
            _adm_kind_match(p, kind) for p in kinds):
        return True
    return any(_adm_kind_match(p, kind) for p in exclude)


def _adm_notify(self, sid, kind, payload=None, priority="normal",
                now_us=None, aging_us=None):
    """给已准入且有 notification 能力的会话投通知 (catalog 拒)。

    phase8 优先级队列: low/normal/high/critical, 读取按优先级降序
    (同级 seq 升序); 队列上限 64, 满时淘汰最低优先级最旧一条,
    入队者低于队列最低级则自身被丢 (delivered=False 如实回报)。
    payload 只存副本, 不带 token/指纹由调用方保证。
    """
    if not kind or not isinstance(kind, str):
        _bad("notification kind required")
    if payload is not None and not isinstance(payload, dict):
        _bad("notification payload must be dict")
    if priority not in NOTIFICATION_PRIORITIES:
        _bad("unknown notification priority")
    for _name, _val in (("now_us", now_us), ("aging_us", aging_us)):
        if _val is not None and (isinstance(_val, bool)
                                 or not isinstance(_val, int)
                                 or _val < 0
                                 or (_name == "aging_us" and _val == 0)):
            _bad("%s must be positive int" % _name)
    if sid not in self.registry.sessions:
        _bad("no such session")
    if not self.can(sid, "notification"):
        raise DWError(-13, "session cannot notification")   # -EACCES
    st = self._notify_state()
    if self._notification_filtered(sid, kind):
        # phase7 订阅过滤: 不入队不占 seq, 计数登记如实回报
        st["filtered"] += 1
        return {"delivered": False, "filtered": True,
                "sid": sid, "kind": kind, "priority": priority}
    queue = st["queues"].setdefault(sid, [])
    rank = NOTIFICATION_PRIORITIES.index(priority)
    if len(queue) >= MAX_NOTIFICATIONS:
        # phase9 淘汰认老化有效级: 久等低级已升不被新通知挤掉
        victim = min(queue, key=lambda n: (
            _adm_effective_rank(n, now_us, aging_us), n["seq"]))
        if rank < _adm_effective_rank(victim, now_us, aging_us):
            st["dropped"] += 1
            return {"delivered": False, "filtered": False,
                    "reason": "queue-full", "sid": sid,
                    "kind": kind, "priority": priority}
        queue.remove(victim)
        st["dropped"] += 1
    st["seq"] += 1
    note = {"seq": st["seq"], "kind": kind, "priority": priority,
            "enqueued_us": now_us,
            "payload": dict(payload or {})}
    queue.append(note)
    st["sent"] += 1
    return dict(note, payload=dict(note["payload"]), delivered=True)


def _adm_broadcast(self, kind, payload=None, exclude=None,
                   priority="normal", now_us=None, aging_us=None):
    """广播给全部有 notification 能力的已准入会话, 回投达 sid 表。"""
    delivered = []
    for sid in sorted(self.registry.sessions):
        if sid == exclude or not self.can(sid, "notification"):
            continue
        if self.notify(sid, kind, payload, priority=priority,
                       now_us=now_us,
                       aging_us=aging_us).get("delivered"):
            delivered.append(sid)
    return delivered


def _adm_effective_rank(note, now_us=None, aging_us=None):
    """phase9 老化有效级: 每等满 aging_us 升一级, 封顶 critical。

    无入队时刻/无查询时刻/未给 aging_us 不老化 (旧口径);
    时刻倒退不降级。"""
    rank = NOTIFICATION_PRIORITIES.index(note.get("priority", "normal"))
    enq = note.get("enqueued_us")
    if now_us is None or not aging_us or enq is None \
            or now_us <= enq:
        return rank
    return min(len(NOTIFICATION_PRIORITIES) - 1,
               rank + (now_us - enq) // aging_us)


def _adm_notifications(self, sid, now_us=None, aging_us=None):
    """按有效优先级降序读队列 (同级 seq 升序), 不消费。

    phase9: 给 now_us+aging_us 时久等通知老化升级防饿死,
    回 effective_priority/aged_levels 分账; 缺省旧口径不变。
    """
    if sid not in self.registry.sessions:
        _bad("no such session")
    for _name, _val in (("now_us", now_us), ("aging_us", aging_us)):
        if _val is not None and (isinstance(_val, bool)
                                 or not isinstance(_val, int)
                                 or _val < 0
                                 or (_name == "aging_us" and _val == 0)):
            _bad("%s must be positive int" % _name)
    queue = sorted(
        self._notify_state()["queues"].get(sid, []),
        key=lambda n: (-_adm_effective_rank(n, now_us, aging_us),
                       n["seq"]))
    out = []
    for n in queue:
        eff = _adm_effective_rank(n, now_us, aging_us)
        base = NOTIFICATION_PRIORITIES.index(
            n.get("priority", "normal"))
        out.append({"seq": n["seq"], "kind": n["kind"],
                    "priority": n.get("priority", "normal"),
                    "effective_priority":
                        NOTIFICATION_PRIORITIES[eff],
                    "aged_levels": eff - base,
                    "enqueued_us": n.get("enqueued_us"),
                    "payload": dict(n["payload"])})
    return out


def _adm_ack_notifications(self, sid, upto_seq=None):
    """确认并真删通知 (upto_seq 缺省全删), 回删除数。"""
    if sid not in self.registry.sessions:
        _bad("no such session")
    queue = self._notify_state()["queues"].get(sid, [])
    if upto_seq is None:
        n = len(queue)
        queue.clear()
        return n
    keep = [x for x in queue if x["seq"] > upto_seq]
    n = len(queue) - len(keep)
    queue[:] = keep
    return n


_adm_admit_orig = TrustedAdmission.admit
_adm_disconnect_orig = TrustedAdmission.disconnect
_adm_revoke_orig = TrustedAdmission.revoke_peer
_adm_clipboard_receive_orig = TrustedAdmission.clipboard_receive
_adm_file_result_orig = TrustedAdmission.file_result
_adm_linkage_stats_orig = TrustedAdmission.linkage_stats


def _adm_admit_notify(self, sid, role, fingerprint=None, token=None):
    gen = _adm_admit_orig(self, sid, role, fingerprint, token)
    if self.can(sid, "notification"):
        self.notify(sid, "admitted", {"sid": sid, "role": role,
                                      "generation": gen})
    self.broadcast("session_admitted", {"sid": sid, "role": role},
                   exclude=sid)
    return gen


def _adm_disconnect_notify(self, sid):
    was = sid in self.registry.sessions
    role = self.registry.sessions.get(sid, {}).get("role")
    out = _adm_disconnect_orig(self, sid)
    if was:
        self._notify_state()["queues"].pop(sid, None)
        self._notify_state()["filters"].pop(sid, None)
        self._notify_state()["migration_subs"].pop(sid, None)
        self._notify_state()["migration_scopes"].pop(sid, None)
        if not self._notify_state()["suppress"]:
            self.broadcast("session_disconnected",
                           {"sid": sid, "role": role})
    return out


def _adm_revoke_notify(self, fingerprint):
    st = self._notify_state()
    st["suppress"] += 1
    try:
        dropped = _adm_revoke_orig(self, fingerprint)
    finally:
        st["suppress"] -= 1
    if dropped:
        self.broadcast("peer_revoked", {"sessions": list(dropped)},
                       priority="critical")
    return dropped


def _adm_clipboard_receive_notify(self, sid, seq, content):
    out = _adm_clipboard_receive_orig(self, sid, seq, content)
    if out.get("applied"):
        # 只通知 owner/序号/尺寸, 内容本身不进通知面
        self.broadcast("clipboard_updated",
                       {"owner": sid, "seq": seq,
                        "size": len(content)}, exclude=sid)
    return out


def _adm_file_result_notify(self, sid, tid):
    out = _adm_file_result_orig(self, sid, tid)
    st = self._notify_state()
    if tid not in st["file_notified"]:
        st["file_notified"].add(tid)
        self.broadcast("file_completed",
                       {"owner": sid, "transfer": tid,
                        "size": len(out)}, exclude=sid)
    return out


def _adm_linkage_stats_notify(self):
    out = _adm_linkage_stats_orig(self)
    st = self._notify_state()
    out["notifications_sent"] = st["sent"]
    out["notifications_dropped"] = st["dropped"]
    out["notifications_queued"] = sum(
        len(q) for q in st["queues"].values())
    out["notifications_filtered"] = st.get("filtered", 0)
    out["migration_notifications_filtered"] = st.get(
        "migration_filtered", 0)
    by_prio = {p: 0 for p in NOTIFICATION_PRIORITIES}
    for queue in st["queues"].values():
        for note in queue:
            by_prio[note.get("priority", "normal")] += 1
    out["notifications_by_priority"] = by_prio
    return out


TrustedAdmission._notify_state = _adm_notify_state
TrustedAdmission.notify = _adm_notify
TrustedAdmission.broadcast = _adm_broadcast
TrustedAdmission.notifications = _adm_notifications
TrustedAdmission.ack_notifications = _adm_ack_notifications
TrustedAdmission.admit = _adm_admit_notify
TrustedAdmission.disconnect = _adm_disconnect_notify
TrustedAdmission.revoke_peer = _adm_revoke_notify
TrustedAdmission.clipboard_receive = _adm_clipboard_receive_notify
TrustedAdmission.file_result = _adm_file_result_notify
TrustedAdmission.linkage_stats = _adm_linkage_stats_notify


# --- phase7: 准入通知订阅过滤 / 迁移通知面联动 ---


def _adm_filter_patterns(value, name):
    if value is None:
        return None
    if isinstance(value, str) or not hasattr(value, "__iter__"):
        _bad("%s must be iterable of kinds" % name)
    out = []
    for pat in value:
        if not isinstance(pat, str) or not pat \
                or "*" in pat[:-1]:
            _bad("bad notification kind pattern")
        if pat not in out:
            out.append(pat)
    return out


def _adm_set_notification_filter(self, sid, kinds=None,
                                 exclude_kinds=None):
    """设置会话通知订阅过滤: kinds 白名单 (None 全收, [] 全拒),
    exclude_kinds 黑名单在其后扣减; 模式支持尾随 * 前缀匹配。

    只有已准入且有 notification 能力会话可设 (catalog -EACCES);
    过滤只影响其后投递, 已入队通知不追溯删除。
    """
    if sid not in self.registry.sessions:
        _bad("no such session")
    if not self.can(sid, "notification"):
        raise DWError(-13, "session cannot notification")   # -EACCES
    filt = {"kinds": _adm_filter_patterns(kinds, "kinds"),
            "exclude_kinds": _adm_filter_patterns(
                exclude_kinds, "exclude_kinds") or []}
    self._notify_state()["filters"][sid] = filt
    return {"kinds": (list(filt["kinds"])
                      if filt["kinds"] is not None else None),
            "exclude_kinds": list(filt["exclude_kinds"])}


def _adm_get_notification_filter(self, sid):
    if sid not in self.registry.sessions:
        _bad("no such session")
    filt = self._notify_state()["filters"].get(sid)
    if filt is None:
        return None
    return {"kinds": (list(filt["kinds"])
                      if filt["kinds"] is not None else None),
            "exclude_kinds": list(filt["exclude_kinds"])}


def _adm_clear_notification_filter(self, sid):
    """真删订阅过滤恢复全收; 无过滤回 False。"""
    if sid not in self.registry.sessions:
        _bad("no such session")
    return self._notify_state()["filters"].pop(sid, None) is not None


TrustedAdmission._notification_filtered = _adm_notification_filtered
TrustedAdmission.set_notification_filter = \
    _adm_set_notification_filter
TrustedAdmission.get_notification_filter = \
    _adm_get_notification_filter
TrustedAdmission.clear_notification_filter = \
    _adm_clear_notification_filter


# --- phase8: 迁移定向订阅 / 通知状态持久化 ---


def _adm_guest_sessions_norm(value):
    if value is None:
        return None
    if isinstance(value, str) or not hasattr(value, "__iter__"):
        _bad("guest_sessions must be iterable of names")
    out = []
    for name in value:
        if not isinstance(name, str) or not name:
            _bad("bad guest session name")
        if name not in out:
            out.append(name)
    return out


def _adm_set_migration_subscription(self, sid, guest_sessions=None):
    """迁移事件定向订阅: None 全收 (缺省), [] 全拒, 表内只收
    归属该 guest 会话的窗口迁移; 无 guest 绑定窗口只投全收者。
    catalog -EACCES; 断开真删不继承。"""
    if sid not in self.registry.sessions:
        _bad("no such session")
    if not self.can(sid, "notification"):
        raise DWError(-13, "session cannot notification")   # -EACCES
    subs = _adm_guest_sessions_norm(guest_sessions)
    self._notify_state()["migration_subs"][sid] = subs
    return {"guest_sessions": (list(subs) if subs is not None
                               else None)}


def _adm_get_migration_subscription(self, sid):
    if sid not in self.registry.sessions:
        _bad("no such session")
    subs = self._notify_state()["migration_subs"].get(sid)
    return {"guest_sessions": (list(subs) if subs is not None
                               else None)}


def _adm_clear_migration_subscription(self, sid):
    """真删定向订阅恢复全收; 无订阅回 False。"""
    if sid not in self.registry.sessions:
        _bad("no such session")
    return self._notify_state()["migration_subs"].pop(
        sid, None) is not None


def _adm_scope_view(scope):
    if scope is None:
        scope = {}
    return {k: (list(scope[k]) if scope.get(k) is not None else None)
            for k in ("outputs", "groups", "src_outputs",
                      "packages")}


def _adm_set_migration_scope(self, sid, outputs=None, groups=None,
                             src_outputs=None, packages=None):
    """phase9/10 迁移范围订阅: 按目标输出/窗口组/源输出/包名
    过滤 (与 guest 会话订阅 AND)。None 全收, [] 全拒, 表内
    只收命中者; 无组窗口只投 groups=None 者。catalog
    -EACCES, 断开真删。"""
    if sid not in self.registry.sessions:
        _bad("no such session")
    if not self.can(sid, "notification"):
        raise DWError(-13, "session cannot notification")   # -EACCES
    scope = {"outputs": _adm_guest_sessions_norm(outputs),
             "groups": _adm_guest_sessions_norm(groups),
             "src_outputs": _adm_guest_sessions_norm(src_outputs),
             "packages": _adm_guest_sessions_norm(packages)}
    self._notify_state()["migration_scopes"][sid] = scope
    return _adm_scope_view(scope)


def _adm_get_migration_scope(self, sid):
    if sid not in self.registry.sessions:
        _bad("no such session")
    return _adm_scope_view(
        self._notify_state()["migration_scopes"].get(sid))


def _adm_clear_migration_scope(self, sid):
    """真删范围订阅恢复全收; 无范围回 False。"""
    if sid not in self.registry.sessions:
        _bad("no such session")
    return self._notify_state()["migration_scopes"].pop(
        sid, None) is not None


def _adm_migration_subscribed(self, sid, guest_session,
                              dst_output=None, group=None,
                              src_output=None, package=None):
    subs = self._notify_state()["migration_subs"].get(sid)
    if subs is not None and not (
            guest_session is not None and guest_session in subs):
        return False
    scope = self._notify_state()["migration_scopes"].get(sid)
    if scope is None:
        return True
    if scope.get("outputs") is not None and \
            dst_output not in scope["outputs"]:
        return False
    if scope.get("groups") is not None and \
            group not in scope["groups"]:
        return False
    if scope.get("src_outputs") is not None and \
            src_output not in scope["src_outputs"]:
        return False
    if scope.get("packages") is not None and \
            package not in scope["packages"]:
        return False
    return True


def _adm_state_checksum(state):
    """phase10 状态校验和: 去 checksum 字段后规范 JSON 的
    sha256; 不可 JSON 化 (payload 含非 JSON 值) 回 None 不冒充。"""
    import hashlib as _hashlib
    import json as _json
    body = {k: v for k, v in state.items() if k != "checksum"}
    try:
        blob = _json.dumps(body, ensure_ascii=False, sort_keys=True,
                           separators=(",", ":"))
    except (TypeError, ValueError):
        return None
    return _hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _adm_export_notification_state(self, include_queues=False):
    """phase8/10 导出订阅过滤+迁移订阅 (JSON 可序列化副本)。

    只导出仍在册会话的设置; 缺省队列内容不导出 (通知非持久
    账本), include_queues=True 时连队列与入队时刻一并导出,
    老化跨会话恢复。导出带 sha256 校验和, 导入篡改响亮拒。
    """
    st = self._notify_state()
    filters = {}
    for sid, filt in st["filters"].items():
        if sid in self.registry.sessions:
            filters[sid] = {
                "kinds": (list(filt["kinds"])
                          if filt["kinds"] is not None else None),
                "exclude_kinds": list(filt["exclude_kinds"])}
    subs = {}
    for sid, names in st["migration_subs"].items():
        if sid in self.registry.sessions:
            subs[sid] = list(names) if names is not None else None
    scopes = {}
    for sid, scope in st["migration_scopes"].items():
        if sid in self.registry.sessions:
            scopes[sid] = _adm_scope_view(scope)
    state = {"version": 1, "filters": filters,
             "migration_subscriptions": subs,
             "migration_scopes": scopes}
    if include_queues:
        queues = {}
        for sid, queue in st["queues"].items():
            if sid in self.registry.sessions:
                queues[sid] = [
                    {"seq": n["seq"], "kind": n["kind"],
                     "priority": n["priority"],
                     "enqueued_us": n.get("enqueued_us"),
                     "payload": dict(n["payload"])}
                    for n in queue]
        state["queues"] = queues
        state["seq"] = st["seq"]
    state["checksum"] = _adm_state_checksum(state)
    return state


def _adm_import_notification_state(self, data, replace=False):
    """导入导出面: 整表先校验后生效, 坏表不半改。

    replace=False 合并覆盖同 sid 设置; True 先真删全部现设置。
    目标会话须在册且有 notification 能力, 否则响亮拒整表。
    """
    if not isinstance(data, dict) or data.get("version") != 1:
        _bad("bad notification state")
    # phase10 校验和: 在场必核 (篡改整表拒不半改), 缺席旧档兼容
    if data.get("checksum") is not None and \
            data["checksum"] != _adm_state_checksum(data):
        _bad("notification state checksum mismatch")
    filters_in = data.get("filters") or {}
    subs_in = data.get("migration_subscriptions") or {}
    scopes_in = data.get("migration_scopes") or {}
    if not isinstance(filters_in, dict) \
            or not isinstance(subs_in, dict) \
            or not isinstance(scopes_in, dict):
        _bad("bad notification state")
    filters = {}
    for sid, filt in filters_in.items():
        if sid not in self.registry.sessions \
                or not self.can(sid, "notification") \
                or not isinstance(filt, dict):
            _bad("bad notification filter target")
        filters[sid] = {
            "kinds": _adm_filter_patterns(filt.get("kinds"), "kinds"),
            "exclude_kinds": _adm_filter_patterns(
                filt.get("exclude_kinds"), "exclude_kinds") or []}
    subs = {}
    for sid, names in subs_in.items():
        if sid not in self.registry.sessions \
                or not self.can(sid, "notification"):
            _bad("bad migration subscription target")
        subs[sid] = _adm_guest_sessions_norm(names)
    scopes = {}
    for sid, scope in scopes_in.items():
        if sid not in self.registry.sessions \
                or not self.can(sid, "notification") \
                or not isinstance(scope, dict):
            _bad("bad migration scope target")
        scopes[sid] = {
            "outputs": _adm_guest_sessions_norm(scope.get("outputs")),
            "groups": _adm_guest_sessions_norm(scope.get("groups")),
            "src_outputs": _adm_guest_sessions_norm(
                scope.get("src_outputs")),
            "packages": _adm_guest_sessions_norm(
                scope.get("packages"))}
    # phase10 队列恢复整表校验 (老化入队时刻随行)
    queues_in = data.get("queues") or {}
    if not isinstance(queues_in, dict):
        _bad("bad notification state")
    queues, seen_seq, queued = {}, set(), 0
    for sid, notes in queues_in.items():
        if sid not in self.registry.sessions \
                or not self.can(sid, "notification") \
                or not isinstance(notes, list) \
                or len(notes) > MAX_NOTIFICATIONS:
            _bad("bad notification queue target")
        restored = []
        for n in notes:
            if not isinstance(n, dict) \
                    or not isinstance(n.get("kind"), str) \
                    or not n["kind"] \
                    or n.get("priority") not in \
                    NOTIFICATION_PRIORITIES \
                    or isinstance(n.get("seq"), bool) \
                    or not isinstance(n.get("seq"), int) \
                    or n["seq"] <= 0 or n["seq"] in seen_seq \
                    or not (n.get("enqueued_us") is None
                            or (isinstance(n["enqueued_us"], int)
                                and not isinstance(
                                    n["enqueued_us"], bool)
                                and n["enqueued_us"] >= 0)) \
                    or not isinstance(n.get("payload") or {}, dict):
                _bad("bad queued notification")
            seen_seq.add(n["seq"])
            restored.append(
                {"seq": n["seq"], "kind": n["kind"],
                 "priority": n["priority"],
                 "enqueued_us": n.get("enqueued_us"),
                 "payload": dict(n.get("payload") or {})})
        queues[sid] = restored
        queued += len(restored)
    st = self._notify_state()
    if replace:
        st["filters"] = {}
        st["migration_subs"] = {}
        st["migration_scopes"] = {}
        if "queues" in data:
            st["queues"] = {}
    st["filters"].update(filters)
    st["migration_subs"].update(subs)
    st["migration_scopes"].update(scopes)
    for sid, restored in queues.items():   # 同 sid 整队替换不叠加
        st["queues"][sid] = restored
    if seen_seq:
        st["seq"] = max(st["seq"], max(seen_seq),
                        data.get("seq") or 0)
    return {"filters": len(filters), "migration_subscriptions":
            len(subs), "migration_scopes": len(scopes),
            "queued_notifications": queued,
            "replace": bool(replace)}


TrustedAdmission.set_migration_subscription = \
    _adm_set_migration_subscription
TrustedAdmission.get_migration_subscription = \
    _adm_get_migration_subscription
TrustedAdmission.clear_migration_subscription = \
    _adm_clear_migration_subscription
TrustedAdmission._migration_subscribed = _adm_migration_subscribed
TrustedAdmission.export_notification_state = \
    _adm_export_notification_state
TrustedAdmission.import_notification_state = \
    _adm_import_notification_state
TrustedAdmission.set_migration_scope = _adm_set_migration_scope
TrustedAdmission.get_migration_scope = _adm_get_migration_scope
TrustedAdmission.clear_migration_scope = _adm_clear_migration_scope


def _adm_save_notification_state(self, path, include_queues=False):
    """phase9/10 通知状态落盘: JSON 原子写 (同目录临时+替换)。

    父目录不存在回 -ENOENT 不自建目录; 空路径 -EINVAL。
    缺省只落订阅设置, include_queues=True 连队列/入队时刻
    落盘供老化跨会话恢复; 文件带 sha256 校验和。"""
    import json as _json
    import os as _os
    if not path or not isinstance(path, str):
        _bad("state path required")
    parent = _os.path.dirname(_os.path.abspath(path))
    if not _os.path.isdir(parent):
        raise DWError(-2, "no such directory")       # -ENOENT
    state = self.export_notification_state(
        include_queues=include_queues)
    blob = _json.dumps(state, ensure_ascii=False, sort_keys=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(blob)
    _os.replace(tmp, path)                           # 原子替换真写
    return {"path": path, "bytes": len(blob.encode("utf-8")),
            "filters": len(state["filters"]),
            "migration_subscriptions":
                len(state["migration_subscriptions"]),
            "migration_scopes": len(state["migration_scopes"]),
            "queued_notifications": sum(
                len(q) for q in state.get("queues", {}).values()),
            "checksum": state.get("checksum") is not None}


def _adm_load_notification_state(self, path, replace=False):
    """phase9 自文件恢复通知状态: 缺档 -ENOENT, 坏 JSON/坏表
    -EINVAL 且不半改 (整表校验在 import 内)。"""
    import json as _json
    import os as _os
    if not path or not isinstance(path, str):
        _bad("state path required")
    if not _os.path.isfile(path):
        raise DWError(-2, "no such state file")      # -ENOENT
    try:
        with open(path, encoding="utf-8") as fh:
            data = _json.load(fh)
    except (ValueError, UnicodeDecodeError):
        _bad("bad notification state file")
    return self.import_notification_state(data, replace=replace)


TrustedAdmission.save_notification_state = \
    _adm_save_notification_state
TrustedAdmission.load_notification_state = \
    _adm_load_notification_state


def _mo_attach_admission(self, admission):
    """挂准入通知面: 其后窗口迁移广播 window_migrated 事件。"""
    if not isinstance(admission, TrustedAdmission):
        _bad("trusted admission required")
    self._admission = admission
    return True


def _mo_detach_admission(self):
    """真删迁移通知挂接; 未挂回 False。"""
    had = getattr(self, "_admission", None) is not None
    self._admission = None
    return had


_mo_migrate_window_orig = MultiOutputDesktop.migrate_window


def _mo_migrate_window_notify(self, src_name, wid, dst_name):
    """迁移成功后广播 window_migrated (订阅过滤/能力面同口径)。

    payload 只带输出/窗口/组/guest 会话名与释放键数, 不带
    token/指纹/剪贴板内容; 迁移本身失败不发事件。
    """
    out = _mo_migrate_window_orig(self, src_name, wid, dst_name)
    admission = getattr(self, "_admission", None)
    delivered = []
    if admission is not None:
        bind = out.get("bind") or {}
        guest_session = bind.get("guest_session")
        payload = {
            "src_output": src_name, "dst_output": dst_name,
            "window": wid, "new_window": out["window"],
            "group": out.get("group"),
            "package": out.get("package"),
            "guest_session": guest_session,
            "generation": bind.get("generation"),
            "released_keys": len(out.get("released_keys") or []),
            "state": out.get("state")}
        # phase8 定向投递: 迁移订阅按 guest 会话归属过滤,
        # 订阅过滤 (kind) 仍同口径; 未订阅者计数不入队
        for sid in sorted(admission.registry.sessions):
            if not admission.can(sid, "notification"):
                continue
            if not admission._migration_subscribed(
                    sid, guest_session, dst_name,
                    out.get("group"), src_name,
                    out.get("package")):
                admission._notify_state()[
                    "migration_filtered"] += 1
                continue
            if admission.notify(sid, "window_migrated", payload,
                                priority="high").get("delivered"):
                delivered.append(sid)
        self._migration_notifications = getattr(
            self, "_migration_notifications", 0) + 1
    out["notification_delivered"] = delivered
    return out


MultiOutputDesktop.attach_admission = _mo_attach_admission
MultiOutputDesktop.detach_admission = _mo_detach_admission
MultiOutputDesktop.migrate_window = _mo_migrate_window_notify

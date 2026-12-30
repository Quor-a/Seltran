/* uk_input.inc - InputFlinger 面 (完整安卓对齐 phase4, P0)
 * SPDX-License-Identifier: GPL-3.0-or-later
 * clean-room 按公开 Input 架构: InputReader 读 evdev 归一化事件,
 * InputDispatcher 按焦点/触摸命中分发到窗口 InputChannel, 策略
 * (PhoneWindowManager) 可拦截按键, 消费者 ack 超时报 ANR。
 * 资料分离 research/android-completeness/input-input.html 只读
 * (input-reader/input-dispatcher 子页 404 如实剔除)。
 * phase6 扩多指与注入权限: pointer id 跨事件稳定 (首指 down/
 * 后续 pointer_down, 末指 up/其余 pointer_up, cancel 全指
 * ACTION_CANCEL), 每指目标粘滞、窗口移除只取消该窗指针;
 * inject 须 INJECT_EVENTS (guest uid0/system1000/shell2000
 * 或 grant inject 授权), 无权限框架面拒 (SELinux 门仍只
 * 放行出证明)。资料 research/android-completeness/
 * input-motionevent.html 等只读 clean-room, 注入 API 未见
 * 公开页如实标注未原文对拍。
 * phase7 扩手势拆分与遮挡标志: window no-split (无
 * FLAG_SPLIT_TOUCH) 时后续指 retarget 到首指窗口; window
 * not-touchable 不参与命中, 覆盖落点出 FLAG_WINDOW_IS_
 * OBSCURED、仅重叠目标矩形出 PARTIALLY_OBSCURED, 以独立
 * input_flags 行出 (旧分发行逐字不变)。资料沿用已分离
 * input-motionevent.html 只读 clean-room。
 * phase8: pointer pressure/size/tool type (unknown0/finger1/
 * stylus2/mouse3/eraser4) sticky per pointer, move/up may
 * override; pointer index ranks active set by down order (id
 * stable, index mutable); masked action ACTION_* encoding
 * (pointer_down 5/pointer_up 6 plus index<<8) on independent
 * input_pointer line, legacy dispatch lines unchanged.
 * Material: input-motionevent.html getPressure/TOOL_TYPE_x
 * ACTION_POINTER_INDEX_x clean-room.
 * phase20: layout field-level merge face (overlay
 * resolution merges per field, not whole-entry: each entry
 * records specified fields base/shift/alt/ctrl/dead/
 * fallback, effective entry takes per field the highest
 * layer specifying it; absent fields inherit, explicit
 * shift/alt/ctrl/base=none, fallback=0 and nodead block
 * inheritance; layout-key `partial` form may omit base=
 * (at least one field or scan), specifying base= also
 * specifies dead default 0; scan stays a lookup key, not
 * a merged field; .kcm entries specify only present
 * properties; independent input_layout_merge line names
 * per-field supplier while overlays exist, legacy lines
 * unchanged).
 * phase19: layout descriptor association / persistence
 * face (keyboard device may carry descriptor=<token>;
 * layout-assign/layout-overlay changes on it persist as a
 * descriptor->base+overlays association surviving
 * device-remove, re-applied to a keyboard reappearing with
 * the same descriptor under any id/name; layout-associate
 * pre-registers/updates (applied live to a matching
 * keyboard), layout-associations lists, layout-assoc-remove
 * deletes and unassigns a matching live device;
 * layout-remove loud while an association references the
 * layout; overlay type must match base type except alpha
 * overlay on full/special-function base; duplicate alive
 * descriptor rc2; legacy lines unchanged, association
 * lines independent).
 * phase18: multi-layout overlay face (keyboard device
 * keeps assigned base layout plus overlay stack max 4,
 * layout-overlay/-remove/layout-overlays; keychar/keyscan
 * resolve entry-wise top overlay first then lower overlays
 * then base, whole entry overrides no per-field merge;
 * independent input_layout_source line names supplying
 * layout/depth only while overlays exist, legacy lines
 * same; layout-assign clears stack, layout-remove loud
 * while base or overlay in use, duplicate/base-equal/
 * unknown/no-base overlay rc2).
 * phase17: getEvents batch face (dispatched events also
 * queue per target window with global seq/event_time;
 * get-events <window> [max=N] [peek] drains FIFO in one
 * batch, events-pending reports depth, ack-events
 * upto=<seq> finished-signal for drained seqs only,
 * monotonic; intercepted/dropped never queue, full
 * queue (64) drops oldest counted queue_dropped,
 * window remove clears its queue; legacy lines same).
 * phase16: .kl/.kcm file parse face (layout-file
 * kl=/kcm= merged by keycode, atomic rc2 on bad file;
 * see parser comment below).
 * phase15: key long-press / repeat timing face
 * (key-timing [long_press_ms=] [repeat_delay_ms=]
 * [repeat_interval_ms=] defaults 400/400/50 model
 * caliber, key down/up optional time= monotonic,
 * key-tick time= synthesizes due long-press once at
 * down+threshold and repeat downs at delay+interval
 * dispatched/intercepted like real downs, manual
 * repeat down increments repeat_count, up past the
 * threshold emits the long-press first; repeats are
 * not synthesized on up, inject key timing untracked).
 * phase14: keyboard layout face (layout <name>
 * type=alpha|full|numeric|special-function, layout-key
 * keycode base=/shift=/alt=/ctrl= codepoints [scan=]
 * [dead] [fallback=], layout-assign to a keyboard device
 * with changed callback, layout-remove loud while in
 * use, keychar resolution ctrl>alt>shift/capslock with
 * capslock letter-only/cancels shift and per-device
 * dead-key compose, keyscan scan->keycode). Model
 * caliber: no .kl/.kcm file parse, no getEvents batch.
 * phase13: InputDevice listener callbacks (listener/
 * listener-remove, added/changed/removed per alive
 * listener in registration order, no replay of existing
 * devices on register) + per-device vibrator (device
 * vibrator/amplitude flags, vibrate <id> <ms>
 * [amplitude=1..255], vibrate-cancel, device-change
 * source/virtual/vibrator/amplitude). Model caliber:
 * no Handler/looper timing, no waveform/effect face.
 * phase12: motion range flat/fuzz/resolution filtering
 * (model caliber, MotionRange page not in separated material,
 * no numeric byte-compare claimed): raw value range-checked
 * loud first, then flat dead-zone snap to center
 * (|v-center| <= flat/2), resolution quantization anchored
 * at min (clamped to max), fuzz noise suppression vs last
 * reported value per pointer+axis+device (change <= fuzz
 * keeps last reported; down resets baseline). Filtered
 * values feed dispatch/history/axis lines; summary tail
 * filtered= counts changed values. Range declaration with
 * flat/fuzz/resolution wider than span rejected rc2.
 * phase11: InputDevice sources (device <id> <name>
 * source=<name> [virtual], source class pointer/button/
 * trackball/joystick/none), motion ranges grouped per
 * device (range ... device=<id>, device range overrides
 * global for events tagged device=<id>), device-remove
 * drops the device and its ranges, devices lists alive ids.
 * phase10: history samples carry full fields (size/minor/tool/
 * orientation/axis, getHistoricalSize/ToolMajor/Orientation/
 * AxisValue shape), InputDevice motion range declaration
 * (range <axis> min max flat=/fuzz=/resolution=) validated
 * loud rc2 on axis/pressure/size/geometry violation, generic
 * axis-generic-1..16 (AXIS_GENERIC_1..16 = 32..47).
 * phase9: touch/tool major-minor + orientation sticky props,
 * generic axis-<name>= values (AXIS_* codes, per-event not
 * sticky), MOVE batching: batch on queues moves as history
 * samples, flush/up/cancel/batch off emits input_history
 * lines (getHistoricalX/Y/Pressure/TouchMajor/EventTime
 * shape) before the triggering event. Material same page
 * AXIS_TOUCH_MAJOR..AXIS_SCROLL/getHistorical* clean-room.
 * 本面为事件脚本模型 (--input-dispatch SCRIPT): window/focus/
 * remove/key/touch/pointer/cancel/inject/grant/policy 行驱动
 * 分发判定, 非真 evdev/真 InputChannel socket。root 口径:
 * guest root 为完整安卓12-17
 * 系统内 uid0, 非宿主真 root; 只读判定不削弱写入/读取/删除。
 * 退出码 0 完成/2 格式/4 缺失。 */
#ifndef UK_INPUT_INC
#define UK_INPUT_INC
#define UK_INPUT_MAX_WIN 32
#define UK_INPUT_MAX_PTR 16
#define UK_INPUT_ANR_MS 5000
typedef struct {
    char name[64]; int x, y, w, h, layer, focusable, ack_ms, alive;
    int no_split, not_touchable;
} uk_input_win;
typedef struct {
    uk_input_win win[UK_INPUT_MAX_WIN]; int n;
    int focused;          /* index or -1 */
    int touch_target;     /* gesture stream sticks until up */
    int intercept_key[64]; int n_intercept;
    struct { int id, target, x, y, active;
             int pressure_milli, size_milli, tool, seq;
             int major_milli, minor_milli, tool_major_milli,
                 tool_minor_milli, orientation_milli; } ptr[UK_INPUT_MAX_PTR];
    int ptr_seq, pointer_props;
    int batch, batched, history_flushed, axis_events;
    long last_time;
    struct { int id, x, y, pressure_milli, major_milli; long time;
             int size_milli, minor_milli, tool_major_milli,
                 tool_minor_milli, orientation_milli, tool, n_axis;
             struct { const char *name; int code, value_milli; }
                 axis[4]; } hist[64]; int n_hist;
    struct { char name[24]; int min_milli, max_milli, flat_milli,
             fuzz_milli, resolution_milli, device_id; } range[64];
    int n_range;
    struct { int id, alive, is_virtual; char name[64];
             char source[24]; char cls[16];
             int has_vibrator, amplitude_control,
                 vibrating_ms;
             char layout[64]; int dead_pending;
             char overlay[4][64]; int n_overlay;
             char descriptor[64]; } device[16];
    int n_device;
    struct { char descriptor[64]; char layout[64];
             char overlay[4][64]; int n_overlay;
             int alive; } assoc[16];
    int n_assoc;
    struct { char name[64]; char type[20]; int alive; } layout[16];
    int n_layout;
    struct { char layout[64]; int keycode, scan, base, shift,
             alt, ctrl, dead, fallback, fields; } keymap[256];
    /* fields: specified-field mask (phase20 merge):
     * 1 base, 2 shift, 4 alt, 8 ctrl, 16 dead, 32 fallback */
    int n_keymap, keychars, dead_composed;
    int key_long_ms, key_repeat_delay_ms, key_repeat_interval_ms;
    struct { int code, active, repeat_count, synth_count,
             long_emitted; long down_time; } held_key[32];
    int key_long_presses, key_repeats;
    struct { char name[64]; int alive; } listener[16];
    int n_listener, listener_events;
    int vibrate_events, vibrate_cancelled;
    int grant_uid[32]; int n_grant;
    struct { char name[24]; int device_id, pointer_id,
             value_milli, valid; } filt[128];
    int filtered;
    struct { long seq; char kind[8]; char detail[128];
             long event_time; } evq[UK_INPUT_MAX_WIN][64];
    int evq_head[UK_INPUT_MAX_WIN], evq_count[UK_INPUT_MAX_WIN];
    long evq_seq, evq_acked[UK_INPUT_MAX_WIN];
    long evq_drained[UK_INPUT_MAX_WIN];
    int events_read, queue_dropped;
    int dispatched, dropped, intercepted, anr, cancels;
    int injected, inject_rejected, obscured, split_retargeted;
} uk_input_state;
static uk_input_win *uk_input_find(uk_input_state *s, const char *name) {
    int i; for (i = 0; i < s->n; i++)
        if (s->win[i].alive && !strcmp(s->win[i].name, name)) return &s->win[i];
    return NULL;
}
static int uk_input_topmost(uk_input_state *s, int x, int y) {
    int i, best = -1;
    for (i = 0; i < s->n; i++) { uk_input_win *w = &s->win[i];
        if (!w->alive || w->not_touchable) continue;
        if (x >= w->x && x < w->x + w->w && y >= w->y && y < w->y + w->h)
            if (best < 0 || w->layer >= s->win[best].layer) best = i; }
    return best;
}
static void uk_input_refocus(uk_input_state *s) {
    int i, best = -1;
    for (i = 0; i < s->n; i++) if (s->win[i].alive && s->win[i].focusable)
        if (best < 0 || s->win[i].layer >= s->win[best].layer) best = i;
    s->focused = best;
}
static void uk_input_deliver(uk_input_state *s, const char *kind,
                             const char *detail, int idx) {
    uk_input_win *w = &s->win[idx];
    printf("input_dispatch kind=%s %s target=%s ack_ms=%d\n",
           kind, detail, w->name, w->ack_ms);
    s->dispatched++;
    { int slot;
      if (s->evq_count[idx] >= 64) {
          s->evq_head[idx] = (s->evq_head[idx] + 1) % 64;
          s->evq_count[idx]--; s->queue_dropped++;
      }
      slot = (s->evq_head[idx] + s->evq_count[idx]) % 64;
      s->evq[idx][slot].seq = ++s->evq_seq;
      snprintf(s->evq[idx][slot].kind,
               sizeof(s->evq[idx][slot].kind), "%s", kind);
      snprintf(s->evq[idx][slot].detail,
               sizeof(s->evq[idx][slot].detail), "%s", detail);
      s->evq[idx][slot].event_time = s->last_time;
      s->evq_count[idx]++;
    }
    if (w->ack_ms > UK_INPUT_ANR_MS) {
        printf("input_anr target=%s ack_ms=%d threshold_ms=%d\n",
               w->name, w->ack_ms, UK_INPUT_ANR_MS);
        s->anr++;
    }
}
static int uk_input_ptr_count(uk_input_state *s) {
    int i, n = 0;
    for (i = 0; i < UK_INPUT_MAX_PTR; i++) if (s->ptr[i].active) n++;
    return n;
}
static int uk_input_ptr_find(uk_input_state *s, int id) {
    int i;
    for (i = 0; i < UK_INPUT_MAX_PTR; i++)
        if (s->ptr[i].active && s->ptr[i].id == id) return i;
    return -1;
}
static const char *uk_input_obscured_flag(uk_input_state *s, int target,
                                          int x, int y) {
    int i, partial = 0; uk_input_win *t = &s->win[target];
    for (i = 0; i < s->n; i++) { uk_input_win *w = &s->win[i];
        if (!w->alive || !w->not_touchable || w->layer <= t->layer) continue;
        if (x >= w->x && x < w->x + w->w && y >= w->y && y < w->y + w->h)
            return "window-is-obscured";
        if (w->x < t->x + t->w && t->x < w->x + w->w &&
            w->y < t->y + t->h && t->y < w->y + w->h) partial = 1; }
    return partial ? "window-is-partially-obscured" : NULL;
}
static const char *uk_input_tool_name(int tool) {
    static const char *names[] = {"unknown","finger","stylus","mouse","eraser"};
    return (tool >= 0 && tool <= 4) ? names[tool] : "unknown";
}
typedef struct {
    int pressure, size, tool, major, minor, tool_major, tool_minor;
    int orientation, has_orientation; long time; int has_time;
    int device_id, has_device;
    struct { const char *name; int code, value_milli; } axis[4];
    int n_axis;
} uk_input_props;
static const struct { const char *name; int code; } uk_input_axes[] = {
    {"vscroll",9},{"hscroll",10},{"z",11},{"rx",12},{"ry",13},
    {"rz",14},{"hat-x",15},{"hat-y",16},{"ltrigger",17},
    {"rtrigger",18},{"throttle",19},{"rudder",20},{"wheel",21},
    {"gas",22},{"brake",23},{"distance",24},{"tilt",25},
    {"scroll",26},{"relative-x",27},{"relative-y",28},
    {"generic-1",32},{"generic-2",33},{"generic-3",34},
    {"generic-4",35},{"generic-5",36},{"generic-6",37},
    {"generic-7",38},{"generic-8",39},{"generic-9",40},
    {"generic-10",41},{"generic-11",42},{"generic-12",43},
    {"generic-13",44},{"generic-14",45},{"generic-15",46},
    {"generic-16",47},{NULL,0}};
static int uk_input_parse_milli(const char *line, const char *key,
                                double lo, double hi, int *out) {
    const char *p = strstr(line, key); char *end; double v;
    *out = -1;
    if (!p) return 0;
    v = strtod(p + strlen(key), &end);
    if (end == p + strlen(key) || v < lo || v > hi) return -1;
    *out = (int)(v * 1000 + (v >= 0 ? 0.5 : -0.5));
    return 0;
}
static int uk_input_parse_props(const char *line, uk_input_props *pr) {
    const char *p;
    memset(pr, 0, sizeof(*pr));
    pr->pressure = pr->size = pr->tool = pr->major = pr->minor = -1;
    pr->tool_major = pr->tool_minor = -1;
    if (uk_input_parse_milli(line, "pressure=", 0, 10, &pr->pressure) ||
        uk_input_parse_milli(line, "size=", 0, 1, &pr->size) ||
        uk_input_parse_milli(line, "major=", 0, 10000, &pr->major) ||
        uk_input_parse_milli(line, "minor=", 0, 10000, &pr->minor) ||
        uk_input_parse_milli(line, "tool-major=", 0, 10000,
                             &pr->tool_major) ||
        uk_input_parse_milli(line, "tool-minor=", 0, 10000,
                             &pr->tool_minor) ||
        uk_input_parse_milli(line, "orientation=", -3.142, 3.142,
                             &pr->orientation)) return -1;
    /* major= also matches inside tool-major=; tool- form wins there */
    if (pr->tool_major >= 0 && !strstr(line, " major=") &&
        strncmp(line, "major=", 6)) pr->major = -1;
    if (pr->tool_minor >= 0 && !strstr(line, " minor=") &&
        strncmp(line, "minor=", 6)) pr->minor = -1;
    pr->has_orientation = strstr(line, "orientation=") != NULL;
    if ((p = strstr(line, "tool=")) != NULL) {
        char name[16]; int i;
        if (sscanf(p + 5, "%15[a-z]", name) != 1) return -1;
        for (i = 0; i <= 4; i++)
            if (!strcmp(name, uk_input_tool_name(i))) pr->tool = i;
        if (pr->tool < 0) return -1;
    }
    if ((p = strstr(line, "time=")) != NULL) {
        char *end; long v = strtol(p + 5, &end, 10);
        if (end == p + 5 || v < 0) return -1;
        pr->time = v; pr->has_time = 1;
    }
    if ((p = strstr(line, "device=")) != NULL) {
        char *end; long v = strtol(p + 7, &end, 10);
        if (end == p + 7 || v < 0 || v > 1000000) return -1;
        pr->device_id = (int)v; pr->has_device = 1;
    }
    p = line;
    while ((p = strstr(p, "axis-")) != NULL) {
        char name[24]; int i, code = -1; const char *eq;
        if (pr->n_axis >= 4) return -1;
        if (sscanf(p + 5, "%23[a-z0-9-]", name) != 1) return -1;
        eq = p + 5 + strlen(name);
        if (*eq != '=') return -1;
        for (i = 0; uk_input_axes[i].name; i++)
            if (!strcmp(name, uk_input_axes[i].name)) {
                code = uk_input_axes[i].code;
                pr->axis[pr->n_axis].name = uk_input_axes[i].name; }
        if (code < 0) return -1;
        { char *end; double v = strtod(eq + 1, &end);
          if (end == eq + 1 || v < -10000 || v > 10000) return -1;
          pr->axis[pr->n_axis].code = code;
          pr->axis[pr->n_axis].value_milli =
              (int)(v * 1000 + (v >= 0 ? 0.5 : -0.5)); }
        pr->n_axis++; p = eq + 1;
    }
    return 0;
}
static int uk_input_device_count(uk_input_state *s) {
    int i, n = 0;
    for (i = 0; i < s->n_device; i++) if (s->device[i].alive) n++;
    return n;
}
static int uk_input_device_alive(uk_input_state *s, int id) {
    int i;
    for (i = 0; i < s->n_device; i++)
        if (s->device[i].alive && s->device[i].id == id) return 1;
    return 0;
}
static int uk_input_device_slot(uk_input_state *s, int id) {
    int i;
    for (i = 0; i < s->n_device; i++)
        if (s->device[i].alive && s->device[i].id == id) return i;
    return -1;
}
static const char *uk_input_source_class(const char *src) {
    static const struct { const char *src, *cls; } sources[] = {
        {"unknown","none"},{"keyboard","button"},
        {"dpad","button"},{"gamepad","button"},
        {"touchscreen","pointer"},{"mouse","pointer"},
        {"stylus","pointer"},{"bluetooth-stylus","pointer"},
        {"touchpad","pointer"},{"trackball","trackball"},
        {"joystick","joystick"},{NULL,NULL}};
    int i;
    for (i = 0; sources[i].src; i++)
        if (!strcmp(src, sources[i].src)) return sources[i].cls;
    return NULL;
}
static void uk_input_notify(uk_input_state *s, const char *event,
                            int device_id) {
    int i;
    for (i = 0; i < s->n_listener; i++) if (s->listener[i].alive) {
        printf("input_device_listener listener=%s event=%s "
               "device_id=%d\n", s->listener[i].name, event,
               device_id);
        s->listener_events++;
    }
}
static int uk_input_range_slot(uk_input_state *s, const char *name,
                               int device_id) {
    int i, pass;
    for (pass = 0; pass < 2; pass++)
        for (i = 0; i < s->n_range; i++)
            if (!strcmp(s->range[i].name, name) &&
                s->range[i].device_id ==
                    (pass == 0 ? device_id : -1) &&
                (pass == 1 || device_id >= 0))
                return i;
    return -1;
}
/* phase12 filter: raw range check loud, then flat snap,
 * resolution quantize, fuzz suppression. Mutates *value. */
static int uk_input_range_filter(uk_input_state *s, const char *name,
                                 int *value, int device_id,
                                 int pointer_id, int is_down) {
    int slot = uk_input_range_slot(s, name, device_id), v = *value;
    int lo, hi, i, fslot = -1;
    if (slot < 0) return 0;
    lo = s->range[slot].min_milli; hi = s->range[slot].max_milli;
    if (v < lo || v > hi) return -1;
    if (s->range[slot].flat_milli > 0 &&
        abs(2 * v - (lo + hi)) <= s->range[slot].flat_milli)
        v = (lo + hi) / 2;
    if (s->range[slot].resolution_milli > 0) {
        int res = s->range[slot].resolution_milli;
        v = lo + ((v - lo + res / 2) / res) * res;
        if (v > hi) v = hi;
    }
    if (s->range[slot].fuzz_milli > 0) {
        for (i = 0; i < 128; i++)
            if (s->filt[i].valid &&
                !strcmp(s->filt[i].name, name) &&
                s->filt[i].device_id == s->range[slot].device_id &&
                s->filt[i].pointer_id == pointer_id) fslot = i;
        if (fslot >= 0 && !is_down &&
            abs(v - s->filt[fslot].value_milli) <=
                s->range[slot].fuzz_milli)
            v = s->filt[fslot].value_milli;
        else {
            if (fslot < 0)
                for (i = 0; i < 128; i++)
                    if (!s->filt[i].valid) { fslot = i; break; }
            if (fslot >= 0) {
                strcpy(s->filt[fslot].name, name);
                s->filt[fslot].device_id = s->range[slot].device_id;
                s->filt[fslot].pointer_id = pointer_id;
                s->filt[fslot].value_milli = v;
                s->filt[fslot].valid = 1;
            }
        }
    }
    if (v != *value) s->filtered++;
    *value = v;
    return 0;
}
static void uk_input_filt_drop(uk_input_state *s, const char *name,
                               int device_id) {
    int i;
    for (i = 0; i < 128; i++)
        if (s->filt[i].valid && s->filt[i].device_id == device_id &&
            (!name || !strcmp(s->filt[i].name, name)))
            s->filt[i].valid = 0;
}
static int uk_input_range_check(uk_input_state *s, uk_input_props *pr,
                                int pointer_id, int is_down) {
    int i, dev = pr->has_device ? pr->device_id : -1;
    if (pr->has_device && !uk_input_device_alive(s, pr->device_id))
        return -1;
    if ((pr->pressure >= 0 &&
         uk_input_range_filter(s, "pressure", &pr->pressure, dev,
                               pointer_id, is_down)) ||
        (pr->size >= 0 &&
         uk_input_range_filter(s, "size", &pr->size, dev,
                               pointer_id, is_down)) ||
        (pr->major >= 0 &&
         uk_input_range_filter(s, "major", &pr->major, dev,
                               pointer_id, is_down)) ||
        (pr->minor >= 0 &&
         uk_input_range_filter(s, "minor", &pr->minor, dev,
                               pointer_id, is_down)) ||
        (pr->tool_major >= 0 &&
         uk_input_range_filter(s, "tool-major", &pr->tool_major, dev,
                               pointer_id, is_down)) ||
        (pr->tool_minor >= 0 &&
         uk_input_range_filter(s, "tool-minor", &pr->tool_minor, dev,
                               pointer_id, is_down)) ||
        (pr->has_orientation &&
         uk_input_range_filter(s, "orientation", &pr->orientation,
                               dev, pointer_id, is_down)))
        return -1;
    for (i = 0; i < pr->n_axis; i++)
        if (uk_input_range_filter(s, pr->axis[i].name,
                                  &pr->axis[i].value_milli, dev,
                                  pointer_id, is_down))
            return -1;
    return 0;
}
static void uk_input_emit_axes(uk_input_state *s, int id,
                               const uk_input_props *pr) {
    int i;
    for (i = 0; i < pr->n_axis; i++) {
        int v = pr->axis[i].value_milli;
        printf("input_axis pointer=%d axis=%s axis_code=%d "
               "value=%s%d.%03d\n", id, pr->axis[i].name,
               pr->axis[i].code, v < 0 ? "-" : "",
               (v < 0 ? -v : v) / 1000, (v < 0 ? -v : v) % 1000);
        s->axis_events++;
    }
}
static void uk_input_flush_history(uk_input_state *s) {
    int i;
    if (!s->n_hist) return;
    for (i = 0; i < s->n_hist; i++) { int j, o;
        printf("input_history pos=%d pointer=%d x=%d y=%d "
               "pressure=%d.%03d touch_major=%d.%03d time=%ld "
               "size=%d.%03d touch_minor=%d.%03d "
               "tool_major=%d.%03d tool_minor=%d.%03d "
               "orientation=%s%d.%03d tool=%s axis_count=%d\n",
               i, s->hist[i].id, s->hist[i].x, s->hist[i].y,
               s->hist[i].pressure_milli / 1000,
               s->hist[i].pressure_milli % 1000,
               s->hist[i].major_milli / 1000,
               s->hist[i].major_milli % 1000, s->hist[i].time,
               s->hist[i].size_milli / 1000,
               s->hist[i].size_milli % 1000,
               s->hist[i].minor_milli / 1000,
               s->hist[i].minor_milli % 1000,
               s->hist[i].tool_major_milli / 1000,
               s->hist[i].tool_major_milli % 1000,
               s->hist[i].tool_minor_milli / 1000,
               s->hist[i].tool_minor_milli % 1000,
               (o = s->hist[i].orientation_milli) < 0 ? "-" : "",
               (o < 0 ? -o : o) / 1000, (o < 0 ? -o : o) % 1000,
               uk_input_tool_name(s->hist[i].tool), s->hist[i].n_axis);
        for (j = 0; j < s->hist[i].n_axis; j++) { int v =
            s->hist[i].axis[j].value_milli;
            printf("input_history_axis pos=%d pointer=%d axis=%s "
                   "axis_code=%d value=%s%d.%03d\n", i,
                   s->hist[i].id, s->hist[i].axis[j].name,
                   s->hist[i].axis[j].code, v < 0 ? "-" : "",
                   (v < 0 ? -v : v) / 1000, (v < 0 ? -v : v) % 1000); }
    }
    printf("input_batch_flush samples=%d\n", s->n_hist);
    s->history_flushed += s->n_hist; s->n_hist = 0;
}
static int uk_input_ptr_index(uk_input_state *s, int slot) {
    int i, idx = 0;
    for (i = 0; i < UK_INPUT_MAX_PTR; i++)
        if (s->ptr[i].active && s->ptr[i].seq < s->ptr[slot].seq) idx++;
    return idx;
}
static void uk_input_emit_props(uk_input_state *s, int slot, int masked) {
    printf("input_pointer index=%d id=%d tool=%s tool_type=%d "
           "pressure=%d.%03d size=%d.%03d masked_action=%d "
           "touch_major=%d.%03d touch_minor=%d.%03d "
           "tool_major=%d.%03d tool_minor=%d.%03d "
           "orientation=%s%d.%03d\n",
           uk_input_ptr_index(s, slot), s->ptr[slot].id,
           uk_input_tool_name(s->ptr[slot].tool), s->ptr[slot].tool,
           s->ptr[slot].pressure_milli / 1000,
           s->ptr[slot].pressure_milli % 1000,
           s->ptr[slot].size_milli / 1000, s->ptr[slot].size_milli % 1000,
           masked,
           s->ptr[slot].major_milli / 1000,
           s->ptr[slot].major_milli % 1000,
           s->ptr[slot].minor_milli / 1000,
           s->ptr[slot].minor_milli % 1000,
           s->ptr[slot].tool_major_milli / 1000,
           s->ptr[slot].tool_major_milli % 1000,
           s->ptr[slot].tool_minor_milli / 1000,
           s->ptr[slot].tool_minor_milli % 1000,
           s->ptr[slot].orientation_milli < 0 ? "-" : "",
           (s->ptr[slot].orientation_milli < 0 ?
            -s->ptr[slot].orientation_milli :
            s->ptr[slot].orientation_milli) / 1000,
           (s->ptr[slot].orientation_milli < 0 ?
            -s->ptr[slot].orientation_milli :
            s->ptr[slot].orientation_milli) % 1000);
    s->pointer_props++;
}
/* legacy=1: touch 行形 (pointer 0, 旧输出); 否则 pointer 行形 */
static void uk_input_pointer_event(uk_input_state *s, int id, int x, int y,
                                   const char *act, int legacy,
                                   const uk_input_props *pr) {
    int pressure = pr->pressure, size = pr->size, tool = pr->tool;
    char detail[128]; int slot = uk_input_ptr_find(s, id);
    if (!strcmp(act, "down")) {
        int target, i;
        if (slot >= 0) {
            printf("input_drop kind=touch pointer=%d x=%d y=%d "
                   "action=down reason=duplicate-pointer\n", id, x, y);
            s->dropped++; return;
        }
        target = uk_input_topmost(s, x, y);
        if (target < 0) {
            if (legacy) snprintf(detail, sizeof(detail),
                                 "x=%d y=%d action=down", x, y);
            else snprintf(detail, sizeof(detail),
                          "pointer=%d x=%d y=%d action=down", id, x, y);
            printf("input_drop kind=touch %s reason=no-window\n", detail);
            s->dropped++; return;
        }
        for (i = 0; i < UK_INPUT_MAX_PTR; i++) if (!s->ptr[i].active) break;
        if (i >= UK_INPUT_MAX_PTR) {
            printf("input_drop kind=touch pointer=%d x=%d y=%d "
                   "action=down reason=pointer-limit\n", id, x, y);
            s->dropped++; return;
        }
        { int j, first = -1;
          for (j = 0; j < UK_INPUT_MAX_PTR; j++)
              if (s->ptr[j].active) { first = s->ptr[j].target; break; }
          if (first >= 0 && first != target && s->win[first].no_split) {
              printf("input_split pointer=%d from=%s to=%s "
                     "reason=no-split-touch\n", id,
                     s->win[target].name, s->win[first].name);
              s->split_retargeted++; target = first; } }
        s->ptr[i].id = id; s->ptr[i].target = target;
        s->ptr[i].x = x; s->ptr[i].y = y; s->ptr[i].active = 1;
        s->ptr[i].pressure_milli = pressure >= 0 ? pressure : 1000;
        s->ptr[i].size_milli = size >= 0 ? size : 0;
        s->ptr[i].tool = tool >= 0 ? tool : 1;
        s->ptr[i].major_milli = pr->major >= 0 ? pr->major : 0;
        s->ptr[i].minor_milli = pr->minor >= 0 ? pr->minor : 0;
        s->ptr[i].tool_major_milli =
            pr->tool_major >= 0 ? pr->tool_major : 0;
        s->ptr[i].tool_minor_milli =
            pr->tool_minor >= 0 ? pr->tool_minor : 0;
        s->ptr[i].orientation_milli =
            pr->has_orientation ? pr->orientation : 0;
        s->ptr[i].seq = s->ptr_seq++;
        if (legacy) {
            s->touch_target = target;
            snprintf(detail, sizeof(detail), "x=%d y=%d action=down", x, y);
        } else snprintf(detail, sizeof(detail),
                        "pointer=%d x=%d y=%d action=%s pointers=%d",
                        id, x, y,
                        uk_input_ptr_count(s) > 1 ? "pointer_down" : "down",
                        uk_input_ptr_count(s));
        uk_input_deliver(s, "touch", detail, target);
        uk_input_emit_props(s, i, uk_input_ptr_count(s) > 1 ?
            5 | (uk_input_ptr_index(s, i) << 8) : 0);
        uk_input_emit_axes(s, id, pr);
        { const char *fl = uk_input_obscured_flag(s, target, x, y);
          if (fl) { printf("input_flags target=%s pointer=%d flags=%s\n",
                           s->win[target].name, id, fl); s->obscured++; } }
        return;
    }
    if (slot < 0) {
        if (legacy) snprintf(detail, sizeof(detail),
                             "x=%d y=%d action=%s", x, y, act);
        else snprintf(detail, sizeof(detail),
                      "pointer=%d x=%d y=%d action=%s", id, x, y, act);
        printf("input_drop kind=touch %s reason=%s\n", detail,
               legacy ? "no-window" : "unknown-pointer");
        s->dropped++; return;
    }
    s->ptr[slot].x = x; s->ptr[slot].y = y;
    if (pressure >= 0) s->ptr[slot].pressure_milli = pressure;
    if (size >= 0) s->ptr[slot].size_milli = size;
    if (tool >= 0) s->ptr[slot].tool = tool;
    if (pr->major >= 0) s->ptr[slot].major_milli = pr->major;
    if (pr->minor >= 0) s->ptr[slot].minor_milli = pr->minor;
    if (pr->tool_major >= 0) s->ptr[slot].tool_major_milli = pr->tool_major;
    if (pr->tool_minor >= 0) s->ptr[slot].tool_minor_milli = pr->tool_minor;
    if (pr->has_orientation)
        s->ptr[slot].orientation_milli = pr->orientation;
    if (s->batch && !strcmp(act, "move")) {
        if (s->n_hist >= 64) uk_input_flush_history(s);
        s->hist[s->n_hist].id = id; s->hist[s->n_hist].x = x;
        s->hist[s->n_hist].y = y;
        s->hist[s->n_hist].pressure_milli = s->ptr[slot].pressure_milli;
        s->hist[s->n_hist].major_milli = s->ptr[slot].major_milli;
        s->hist[s->n_hist].size_milli = s->ptr[slot].size_milli;
        s->hist[s->n_hist].minor_milli = s->ptr[slot].minor_milli;
        s->hist[s->n_hist].tool_major_milli =
            s->ptr[slot].tool_major_milli;
        s->hist[s->n_hist].tool_minor_milli =
            s->ptr[slot].tool_minor_milli;
        s->hist[s->n_hist].orientation_milli =
            s->ptr[slot].orientation_milli;
        s->hist[s->n_hist].tool = s->ptr[slot].tool;
        s->hist[s->n_hist].n_axis = pr->n_axis;
        { int j; for (j = 0; j < pr->n_axis; j++) {
            s->hist[s->n_hist].axis[j].name = pr->axis[j].name;
            s->hist[s->n_hist].axis[j].code = pr->axis[j].code;
            s->hist[s->n_hist].axis[j].value_milli =
                pr->axis[j].value_milli; } }
        s->hist[s->n_hist].time = pr->has_time ? pr->time : s->last_time;
        s->n_hist++; s->batched++;
        printf("input_batched pointer=%d x=%d y=%d action=move "
               "history_size=%d\n", id, x, y, s->n_hist);
        uk_input_emit_axes(s, id, pr);
        return;
    }
    if (!strcmp(act, "up")) uk_input_flush_history(s);
    if (legacy) snprintf(detail, sizeof(detail),
                         "x=%d y=%d action=%s", x, y, act);
    else if (!strcmp(act, "up"))
        snprintf(detail, sizeof(detail),
                 "pointer=%d x=%d y=%d action=%s pointers=%d",
                 id, x, y,
                 uk_input_ptr_count(s) > 1 ? "pointer_up" : "up",
                 uk_input_ptr_count(s) - 1);
    else snprintf(detail, sizeof(detail),
                  "pointer=%d x=%d y=%d action=move pointers=%d",
                  id, x, y, uk_input_ptr_count(s));
    uk_input_deliver(s, "touch", detail, s->ptr[slot].target);
    uk_input_emit_props(s, slot, !strcmp(act, "up") ?
        (uk_input_ptr_count(s) > 1 ?
            6 | (uk_input_ptr_index(s, slot) << 8) : 1) : 2);
    uk_input_emit_axes(s, id, pr);
    if (!strcmp(act, "up")) {
        s->ptr[slot].active = 0;
        if (legacy) s->touch_target = -1;
    }
}
static void uk_input_key_event(uk_input_state *s, int code,
                               const char *act) {
    int i, hit = 0; char detail[64];
    for (i = 0; i < s->n_intercept; i++)
        if (s->intercept_key[i] == code) hit = 1;
    snprintf(detail, sizeof(detail), "code=%d action=%s", code, act);
    if (hit) { printf("input_intercept kind=key %s by=policy\n", detail);
        s->intercepted++; }
    else if (s->focused < 0) {
        printf("input_drop kind=key %s reason=no-focus\n", detail);
        s->dropped++; }
    else uk_input_deliver(s, "key", detail, s->focused);
}
/* phase15 held-key timing helpers */
static int uk_input_held_slot(uk_input_state *s, int code) {
    int i;
    for (i = 0; i < 32; i++)
        if (s->held_key[i].active && s->held_key[i].code == code)
            return i;
    return -1;
}
static int uk_input_held_count(uk_input_state *s) {
    int i, n = 0;
    for (i = 0; i < 32; i++) if (s->held_key[i].active) n++;
    return n;
}
/* emit the long-press once when due at event_time;
 * returns 1 when this call emitted it */
static int uk_input_key_long_due(uk_input_state *s, int slot,
                                 long event_time) {
    if (s->held_key[slot].long_emitted ||
        event_time - s->held_key[slot].down_time < s->key_long_ms)
        return 0;
    s->held_key[slot].long_emitted = 1;
    s->key_long_presses++;
    printf("input_key_long_press code=%d down_time=%ld "
           "event_time=%ld held_ms=%d\n", s->held_key[slot].code,
           s->held_key[slot].down_time,
           s->held_key[slot].down_time + s->key_long_ms,
           s->key_long_ms);
    return 1;
}
/* synthesized repeats due by event_time for one held key */
static long uk_input_key_repeats_due(uk_input_state *s, int slot,
                                     long event_time) {
    long first = s->held_key[slot].down_time +
                 s->key_repeat_delay_ms;
    if (event_time < first) return 0;
    return 1 + (event_time - first) / s->key_repeat_interval_ms;
}
/* " time=<ms>" token: absent -1, bad -2, else value */
static long uk_input_parse_time(const char *line) {
    const char *p = strstr(line, " time="); char *end; long v;
    if (!p) return -1;
    v = strtol(p + 6, &end, 10);
    if (end == p + 6 || v < 0 ||
        (*end && *end != ' ' && *end != '\t')) return -2;
    return v;
}
static int uk_input_inject_allowed(uk_input_state *s, int uid) {
    int i;
    if (uid == 0 || uid == 1000 || uid == 2000) return 1;
    for (i = 0; i < s->n_grant; i++) if (s->grant_uid[i] == uid) return 1;
    return 0;
}
static int uk_input_layout_slot(uk_input_state *s, const char *name) {
    int i;
    for (i = 0; i < s->n_layout; i++)
        if (s->layout[i].alive && !strcmp(s->layout[i].name, name))
            return i;
    return -1;
}
static int uk_input_layout_count(uk_input_state *s) {
    int i, n = 0;
    for (i = 0; i < s->n_layout; i++) if (s->layout[i].alive) n++;
    return n;
}
/* phase18: overlay resolution. Entry-wise: top overlay
 * (last pushed) first, then lower overlays, then base;
 * whole entry wins, no per-field merge. is_scan selects
 * scan->keycode lookup instead of keycode lookup. On hit
 * *src_layout/*src_depth name the supplier (depth 0=base,
 * 1..n_overlay overlay position); on miss depth=-1. */
static int uk_input_resolve_key(uk_input_state *s, int slot,
                                int code, int is_scan,
                                const char **src_layout,
                                int *src_depth) {
    int d, i;
    for (d = s->device[slot].n_overlay; d >= 0; d--) {
        const char *lname = d ? s->device[slot].overlay[d - 1]
                              : s->device[slot].layout;
        if (!lname[0]) continue;
        for (i = 0; i < s->n_keymap; i++)
            if (!strcmp(s->keymap[i].layout, lname) &&
                (is_scan ? s->keymap[i].scan == code
                         : s->keymap[i].keycode == code)) {
                *src_layout = lname; *src_depth = d;
                return i;
            }
    }
    *src_layout = "none"; *src_depth = -1;
    return -1;
}
/* phase20: field-level merge. Effective entry for a keycode
 * merges base then overlays bottom-to-top; per field the
 * highest layer specifying it wins, unspecified fields
 * inherit. src[] names the supplying layout per field
 * (index 0 base,1 shift,2 alt,3 ctrl,4 dead,5 fallback),
 * "none" when no layer specifies it. Returns layer count
 * carrying an entry for the keycode (0 = unmapped), and
 * *top_layout/*top_depth name the highest such layer. */
typedef struct { int base, shift, alt, ctrl, dead, fallback;
                 const char *src[6]; } uk_input_merged;
static int uk_input_resolve_merged(uk_input_state *s, int slot,
                                   int keycode,
                                   uk_input_merged *m,
                                   const char **top_layout,
                                   int *top_depth) {
    static const int bit[6] = {1, 2, 4, 8, 16, 32};
    int d, i, f, layers = 0;
    m->base = 0; m->shift = m->alt = m->ctrl = -1;
    m->dead = 0; m->fallback = 0;
    for (f = 0; f < 6; f++) m->src[f] = "none";
    *top_layout = "none"; *top_depth = -1;
    for (d = 0; d <= s->device[slot].n_overlay; d++) {
        const char *lname = d ? s->device[slot].overlay[d - 1]
                              : s->device[slot].layout;
        if (!lname[0]) continue;
        for (i = 0; i < s->n_keymap; i++) {
            int *dst[6];
            if (strcmp(s->keymap[i].layout, lname) ||
                s->keymap[i].keycode != keycode) continue;
            layers++;
            *top_layout = lname; *top_depth = d;
            dst[0] = &m->base; dst[1] = &m->shift;
            dst[2] = &m->alt; dst[3] = &m->ctrl;
            dst[4] = &m->dead; dst[5] = &m->fallback;
            { int val[6];
              val[0] = s->keymap[i].base;
              val[1] = s->keymap[i].shift;
              val[2] = s->keymap[i].alt;
              val[3] = s->keymap[i].ctrl;
              val[4] = s->keymap[i].dead;
              val[5] = s->keymap[i].fallback;
              for (f = 0; f < 6; f++)
                  if (s->keymap[i].fields & bit[f]) {
                      *dst[f] = val[f]; m->src[f] = lname;
                  } }
            break;
        }
    }
    return layers;
}
static void uk_input_print_overlays(uk_input_state *s, int slot) {
    int i;
    if (!s->device[slot].n_overlay) { printf("none"); return; }
    for (i = 0; i < s->device[slot].n_overlay; i++)
        printf("%s%s", i ? "," : "", s->device[slot].overlay[i]);
}
/* phase19: descriptor association helpers. Descriptor is a
 * stable device identity token ([A-Za-z0-9._-]{1,63}); the
 * association table is the persisted settings face, keyed
 * by descriptor, independent of device id/name/liveness. */
static int uk_input_descriptor_ok(const char *d) {
    size_t i, n = strlen(d);
    if (!n || n >= 64) return 0;
    for (i = 0; i < n; i++) {
        char c = d[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' ||
              c == '-')) return 0;
    }
    return 1;
}
static int uk_input_overlay_type_ok(uk_input_state *s,
                                    const char *base,
                                    const char *overlay) {
    int b = uk_input_layout_slot(s, base);
    int o = uk_input_layout_slot(s, overlay);
    if (b < 0 || o < 0) return 0;
    if (!strcmp(s->layout[b].type, s->layout[o].type)) return 1;
    return !strcmp(s->layout[o].type, "alpha") &&
           (!strcmp(s->layout[b].type, "full") ||
            !strcmp(s->layout[b].type, "special-function"));
}
static int uk_input_assoc_slot(uk_input_state *s, const char *d) {
    int i;
    for (i = 0; i < s->n_assoc; i++)
        if (s->assoc[i].alive &&
            !strcmp(s->assoc[i].descriptor, d)) return i;
    return -1;
}
static int uk_input_assoc_count(uk_input_state *s) {
    int i, n = 0;
    for (i = 0; i < s->n_assoc; i++) if (s->assoc[i].alive) n++;
    return n;
}
static int uk_input_assoc_store(uk_input_state *s, const char *d,
                                const char *layout,
                                char overlay[4][64], int n_overlay) {
    int i, slot = uk_input_assoc_slot(s, d);
    if (slot < 0) {
        if (s->n_assoc >= 16) return -1;
        slot = s->n_assoc++;
        strcpy(s->assoc[slot].descriptor, d);
    }
    strcpy(s->assoc[slot].layout, layout);
    s->assoc[slot].n_overlay = n_overlay;
    for (i = 0; i < n_overlay; i++)
        strcpy(s->assoc[slot].overlay[i], overlay[i]);
    s->assoc[slot].alive = 1;
    return slot;
}
static void uk_input_assoc_sync_device(uk_input_state *s, int slot) {
    if (s->device[slot].descriptor[0] && s->device[slot].layout[0])
        uk_input_assoc_store(s, s->device[slot].descriptor,
                             s->device[slot].layout,
                             s->device[slot].overlay,
                             s->device[slot].n_overlay);
}
static void uk_input_print_assoc_overlays(uk_input_state *s, int a) {
    int i;
    if (!s->assoc[a].n_overlay) { printf("none"); return; }
    for (i = 0; i < s->assoc[a].n_overlay; i++)
        printf("%s%s", i ? "," : "", s->assoc[a].overlay[i]);
}
static int uk_input_assoc_applied_id(uk_input_state *s, int a) {
    int i;
    for (i = 0; i < s->n_device; i++)
        if (s->device[i].alive &&
            !strcmp(s->device[i].source, "keyboard") &&
            !strcmp(s->device[i].descriptor,
                    s->assoc[a].descriptor) &&
            !strcmp(s->device[i].layout, s->assoc[a].layout))
            return s->device[i].id;
    return -1;
}
static int uk_input_assoc_apply(uk_input_state *s, int slot) {
    int a, i;
    if (strcmp(s->device[slot].source, "keyboard") ||
        !s->device[slot].descriptor[0]) return 0;
    a = uk_input_assoc_slot(s, s->device[slot].descriptor);
    if (a < 0) return 0;
    strcpy(s->device[slot].layout, s->assoc[a].layout);
    s->device[slot].n_overlay = s->assoc[a].n_overlay;
    for (i = 0; i < s->assoc[a].n_overlay; i++)
        strcpy(s->device[slot].overlay[i], s->assoc[a].overlay[i]);
    s->device[slot].dead_pending = 0;
    printf("input_layout_association_applied device_id=%d "
           "descriptor=%s layout=%s overlays=",
           s->device[slot].id, s->assoc[a].descriptor,
           s->assoc[a].layout);
    uk_input_print_assoc_overlays(s, a);
    printf(" count=%d\n", s->assoc[a].n_overlay);
    return 1;
}
/* codepoint token after key=: none -> 0, decimal/0x/U+XXXX;
 * absent -> -1 (only when required=0); bad -> -2. */
static int uk_input_parse_cp(const char *line, const char *key,
                             int required) {
    const char *p = strstr(line, key); char *end; long v;
    if (!p) return required ? -2 : -1;
    p += strlen(key);
    if (!strncmp(p, "none", 4) &&
        (p[4] == 0 || p[4] == ' ' || p[4] == '\t')) return 0;
    if (p[0] == 'U' && p[1] == '+') v = strtol(p + 2, &end, 16);
    else v = strtol(p, &end, 0);
    if (end == p || v < 1 || v > 0x10FFFF ||
        (v >= 0xD800 && v <= 0xDFFF)) return -2;
    return (int)v;
}
static int uk_input_dead_combine(int dead, int cp) {
    static const struct { int dead, from, to; } tab[] = {
        {94,'a',226},{94,'e',234},{94,'i',238},{94,'o',244},
        {94,'u',251},{94,'A',194},{94,'E',202},{94,'I',206},
        {94,'O',212},{94,'U',219},{94,'y',375},
        {96,'a',224},{96,'e',232},{96,'i',236},{96,'o',242},
        {96,'u',249},{96,'A',192},{96,'E',200},{96,'I',204},
        {96,'O',210},{96,'U',217},
        {180,'a',225},{180,'e',233},{180,'i',237},{180,'o',243},
        {180,'u',250},{180,'y',253},{180,'A',193},{180,'E',201},
        {180,'I',205},{180,'O',211},{180,'U',218},
        {126,'a',227},{126,'n',241},{126,'o',245},
        {126,'A',195},{126,'N',209},{126,'O',213},
        {168,'a',228},{168,'e',235},{168,'i',239},{168,'o',246},
        {168,'u',252},{168,'y',255},{168,'A',196},{168,'E',203},
        {168,'I',207},{168,'O',214},{168,'U',220},
        {184,'c',231},{184,'C',199},{0,0,0}};
    int i;
    if (cp == ' ') return dead;
    for (i = 0; tab[i].dead; i++)
        if (tab[i].dead == dead && tab[i].from == cp) return tab[i].to;
    return 0;
}
/* phase16: .kl/.kcm file parse face. layout-file loads a
 * key layout (.kl: key <scan> <NAME> [flags]; usage/axis/
 * led lines counted skipped) and/or a key character map
 * (.kcm: type ALPHA|FULL|NUMERIC|SPECIAL_FUNCTION, key
 * NAME { label:/base:/shift:/alt:/ctrl:/capslock: value,
 * fallback: NAME }; value is a char literal, none, or
 * dead 'c' on base) merged by keycode into the phase14
 * layout face. Parse is atomic into a temp table: unknown
 * key name, duplicate scan/keycode, bad literal, missing
 * brace or type conflict rejects the whole load rc2 with
 * no partial layout. Model caliber: keycode name table is
 * the common KeyEvent subset, combo props (shift+alt...)
 * validated but not stored, capslock derives in keychar. */
typedef struct { int keycode, scan, base, shift, alt, ctrl,
                 dead, fallback, has_kl, has_kcm, fields; }
    uk_input_lf_ent;
static int uk_input_keycode_of(const char *name) {
    static const struct { const char *name; int code; } tab[] = {
        {"UNKNOWN",0},{"SOFT_LEFT",1},{"SOFT_RIGHT",2},{"HOME",3},
        {"BACK",4},{"CALL",5},{"ENDCALL",6},{"STAR",17},{"POUND",18},
        {"DPAD_UP",19},{"DPAD_DOWN",20},{"DPAD_LEFT",21},
        {"DPAD_RIGHT",22},{"DPAD_CENTER",23},{"VOLUME_UP",24},
        {"VOLUME_DOWN",25},{"POWER",26},{"CAMERA",27},{"CLEAR",28},
        {"COMMA",55},{"PERIOD",56},{"ALT_LEFT",57},{"ALT_RIGHT",58},
        {"SHIFT_LEFT",59},{"SHIFT_RIGHT",60},{"TAB",61},{"SPACE",62},
        {"SYM",63},{"EXPLORER",64},{"ENVELOPE",65},{"ENTER",66},
        {"DEL",67},{"GRAVE",68},{"MINUS",69},{"EQUALS",70},
        {"LEFT_BRACKET",71},{"RIGHT_BRACKET",72},{"BACKSLASH",73},
        {"SEMICOLON",74},{"APOSTROPHE",75},{"SLASH",76},{"AT",77},
        {"NUM",78},{"HEADSETHOOK",79},{"FOCUS",80},{"PLUS",81},
        {"MENU",82},{"NOTIFICATION",83},{"SEARCH",84},
        {"MEDIA_PLAY_PAUSE",85},{"MEDIA_STOP",86},{"MEDIA_NEXT",87},
        {"MEDIA_PREVIOUS",88},{"MEDIA_REWIND",89},
        {"MEDIA_FAST_FORWARD",90},{"MUTE",91},{"PAGE_UP",92},
        {"PAGE_DOWN",93},{"PICTSYMBOLS",94},{"SWITCH_CHARSET",95},
        {"BUTTON_A",96},{"BUTTON_B",97},{"BUTTON_C",98},
        {"BUTTON_X",99},{"BUTTON_Y",100},{"BUTTON_Z",101},
        {"BUTTON_L1",102},{"BUTTON_R1",103},{"BUTTON_L2",104},
        {"BUTTON_R2",105},{"BUTTON_THUMBL",106},
        {"BUTTON_THUMBR",107},{"BUTTON_START",108},
        {"BUTTON_SELECT",109},{"BUTTON_MODE",110},{"ESCAPE",111},
        {"FORWARD_DEL",112},{"CTRL_LEFT",113},{"CTRL_RIGHT",114},
        {"CAPS_LOCK",115},{"SCROLL_LOCK",116},{"META_LEFT",117},
        {"META_RIGHT",118},{"FUNCTION",119},{"SYSRQ",120},
        {"BREAK",121},{"MOVE_HOME",122},{"MOVE_END",123},
        {"INSERT",124},{"FORWARD",125},{"MEDIA_PLAY",126},
        {"MEDIA_PAUSE",127},{"MEDIA_CLOSE",128},{"MEDIA_EJECT",129},
        {"MEDIA_RECORD",130},{"NUM_LOCK",143},
        {"NUMPAD_DIVIDE",154},{"NUMPAD_MULTIPLY",155},
        {"NUMPAD_SUBTRACT",156},{"NUMPAD_ADD",157},{"NUMPAD_DOT",158},
        {"NUMPAD_COMMA",159},{"NUMPAD_ENTER",160},
        {"NUMPAD_EQUALS",161},{"NUMPAD_LEFT_PAREN",162},
        {"NUMPAD_RIGHT_PAREN",163},{NULL,0}};
    int i;
    if (!name[0]) return -1;
    if (!name[1] && name[0] >= 'A' && name[0] <= 'Z')
        return 29 + name[0] - 'A';
    if (!name[1] && name[0] >= '0' && name[0] <= '9')
        return 7 + name[0] - '0';
    if (name[0] == 'F' && name[1] >= '1' && name[1] <= '9' &&
        (!name[2] || (name[2] >= '0' && name[2] <= '9' && !name[3]))) {
        int n = atoi(name + 1);
        if (n >= 1 && n <= 12) return 130 + n;
    }
    if (!strncmp(name, "NUMPAD_", 7) && name[7] >= '0' &&
        name[7] <= '9' && !name[8])
        return 144 + name[7] - '0';
    for (i = 0; tab[i].name; i++)
        if (!strcmp(name, tab[i].name)) return tab[i].code;
    return -1;
}
static char *uk_input_read_file(const char *path) {
    FILE *f = fopen(path, "rb"); char *buf; long sz;
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz <= 0 || sz > (1 << 18)) { fclose(f); return NULL; }
    buf = malloc((size_t)sz + 1);
    if (!buf || fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        fclose(f); free(buf); return NULL; }
    fclose(f); buf[sz] = 0; return buf;
}
static int uk_input_lf_find(uk_input_lf_ent *ent, int n, int keycode) {
    int i;
    for (i = 0; i < n; i++) if (ent[i].keycode == keycode) return i;
    return -1;
}
static int uk_input_lf_add(uk_input_lf_ent *ent, int *n, int keycode) {
    int i = uk_input_lf_find(ent, *n, keycode);
    if (i >= 0) return i;
    if (*n >= 256) return -1;
    i = (*n)++;
    memset(&ent[i], 0, sizeof(ent[i]));
    ent[i].keycode = keycode; ent[i].scan = -1;
    ent[i].shift = ent[i].alt = ent[i].ctrl = -1;
    return i;
}
static int uk_input_parse_kl(const char *path, uk_input_lf_ent *ent,
                             int *n, int *skipped) {
    char *buf = uk_input_read_file(path), *save = NULL, *line;
    int bad = !buf;
    if (!buf) return -1;
    for (line = strtok_r(buf, "\n", &save); line && !bad;
         line = strtok_r(NULL, "\n", &save)) {
        char *hash = strchr(line, '#'), *save2 = NULL, *tok[8];
        int nt = 0; char *t;
        if (hash) *hash = 0;
        for (t = strtok_r(line, " \t\r", &save2); t && nt < 8;
             t = strtok_r(NULL, " \t\r", &save2)) tok[nt++] = t;
        if (!nt) continue;
        if (t) { bad = 1; break; } /* overlong line */
        if (!strcmp(tok[0], "axis") || !strcmp(tok[0], "led")) {
            (*skipped)++; continue; }
        if (strcmp(tok[0], "key") || nt < 3) { bad = 1; break; }
        if (!strcmp(tok[1], "usage") || !strcmp(tok[1], "consumer")) {
            (*skipped)++; continue; }
        { char *end; long scan = strtol(tok[1], &end, 0);
          int code, i, idx;
          if (*end || scan < 0 || scan > 100000) { bad = 1; break; }
          code = uk_input_keycode_of(tok[2]);
          if (code < 0) { bad = 1; break; }
          for (i = 3; i < nt && !bad; i++) { const char *p;
              for (p = tok[i]; *p; p++)
                  if (!((*p >= 'A' && *p <= 'Z') ||
                        (*p >= '0' && *p <= '9') || *p == '_'))
                      bad = 1; }
          if (bad) break;
          idx = uk_input_lf_find(ent, *n, code);
          if (idx >= 0 && ent[idx].has_kl) { bad = 1; break; }
          for (i = 0; i < *n; i++)
              if (ent[i].has_kl && ent[i].scan == (int)scan)
                  bad = 1;
          if (bad) break;
          idx = uk_input_lf_add(ent, n, code);
          if (idx < 0) { bad = 1; break; }
          ent[idx].scan = (int)scan; ent[idx].has_kl = 1; }
    }
    free(buf);
    return bad ? -1 : 0;
}
static void uk_input_kcm_skip(char **pp) {
    for (;;) {
        while (**pp == ' ' || **pp == '\t' || **pp == '\r' ||
               **pp == '\n') (*pp)++;
        if (**pp == '#') { while (**pp && **pp != '\n') (*pp)++;
            continue; }
        break;
    }
}
static int uk_input_kcm_word(char **pp, char *out, int cap) {
    int n = 0;
    uk_input_kcm_skip(pp);
    while ((**pp >= 'A' && **pp <= 'Z') ||
           (**pp >= 'a' && **pp <= 'z') ||
           (**pp >= '0' && **pp <= '9') ||
           **pp == '_' || **pp == '+' || **pp == '-') {
        if (n >= cap - 1) return -1;
        out[n++] = *(*pp)++;
    }
    out[n] = 0;
    return n ? 0 : -1;
}
/* decode one char (escape or UTF-8) at *pp, no quotes */
static int uk_input_kcm_decode(char **pp) {
    char *p = *pp; int cp;
    if (*p == '\\') {
        p++;
        if (*p == 'n') cp = '\n';
        else if (*p == 't') cp = '\t';
        else if (*p == 'r') cp = '\r';
        else if (*p == '\\') cp = '\\';
        else if (*p == '\'') cp = '\'';
        else if (*p == 'u') { char *end;
            cp = (int)strtol(p + 1, &end, 16);
            if (end != p + 5 || cp < 1 || cp > 0x10FFFF ||
                (cp >= 0xD800 && cp <= 0xDFFF)) return -1;
            p = end - 1; }
        else return -1;
        p++;
    } else if ((unsigned char)*p < 0x80) {
        if (*p == '\'' || !*p) return -1;
        cp = (unsigned char)*p++;
    } else { /* one UTF-8 sequence */
        unsigned char c = (unsigned char)*p; int len, i;
        if ((c & 0xE0) == 0xC0) { len = 2; cp = c & 0x1F; }
        else if ((c & 0xF0) == 0xE0) { len = 3; cp = c & 0x0F; }
        else if ((c & 0xF8) == 0xF0) { len = 4; cp = c & 0x07; }
        else return -1;
        for (i = 1; i < len; i++) {
            unsigned char d = (unsigned char)p[i];
            if ((d & 0xC0) != 0x80) return -1;
            cp = (cp << 6) | (d & 0x3F);
        }
        if (cp < 0x80 || cp > 0x10FFFF ||
            (cp >= 0xD800 && cp <= 0xDFFF)) return -1;
        p += len;
    }
    *pp = p;
    return cp;
}
/* char literal 'c': exactly one char */
static int uk_input_kcm_char(char **pp) {
    char *p = *pp; int cp;
    if (*p != '\'') return -1;
    p++;
    cp = uk_input_kcm_decode(&p);
    if (cp < 0 || *p != '\'') return -1;
    *pp = p + 1;
    return cp;
}
/* label/number value: quoted string, may be multi-char
 * (label: 'Shift'); one-char string returns its
 * codepoint, longer returns 0; -1 bad. */
static int uk_input_kcm_label(char **pp) {
    char *p = *pp; int first = 0, n = 0;
    if (*p != '\'') return -1;
    p++;
    while (*p && *p != '\'') {
        int cp = uk_input_kcm_decode(&p);
        if (cp < 0) return -1;
        if (!n) first = cp;
        n++;
    }
    if (*p != '\'' || !n) return -1;
    *pp = p + 1;
    return n == 1 ? first : 0;
}
static int uk_input_parse_kcm(const char *path, uk_input_lf_ent *ent,
                              int *n, char *type_out) {
    char *buf = uk_input_read_file(path), *p = buf;
    int bad = !buf;
    type_out[0] = 0;
    if (!buf) return -1;
    for (;;) {
        char word[64];
        uk_input_kcm_skip(&p);
        if (!*p) break;
        if (uk_input_kcm_word(&p, word, sizeof(word))) { bad = 1; break; }
        if (!strcmp(word, "type")) {
            char t[64]; const char *mapped = NULL;
            if (type_out[0] ||
                uk_input_kcm_word(&p, t, sizeof(t))) { bad = 1; break; }
            if (!strcmp(t, "ALPHA")) mapped = "alpha";
            else if (!strcmp(t, "FULL")) mapped = "full";
            else if (!strcmp(t, "NUMERIC")) mapped = "numeric";
            else if (!strcmp(t, "SPECIAL_FUNCTION"))
                mapped = "special-function";
            if (!mapped) { bad = 1; break; }
            strcpy(type_out, mapped);
        } else if (!strcmp(word, "key")) {
            char name[64]; int code, idx, label = 0, has_base = 0;
            int seen = 0; /* label/base/shift/alt/ctrl/fallback */
            if (uk_input_kcm_word(&p, name, sizeof(name)) ||
                (code = uk_input_keycode_of(name)) < 0) {
                bad = 1; break; }
            idx = uk_input_lf_find(ent, *n, code);
            if (idx >= 0 && ent[idx].has_kcm) { bad = 1; break; }
            idx = uk_input_lf_add(ent, n, code);
            if (idx < 0) { bad = 1; break; }
            uk_input_kcm_skip(&p);
            if (*p != '{') { bad = 1; break; }
            p++;
            for (;;) {
                char prop[64]; int bit, cp, dead = 0;
                uk_input_kcm_skip(&p);
                if (*p == '}') { p++; break; }
                if (!*p ||
                    uk_input_kcm_word(&p, prop, sizeof(prop))) {
                    bad = 1; break; }
                uk_input_kcm_skip(&p);
                if (*p != ':') { bad = 1; break; }
                p++;
                if (!strcmp(prop, "fallback")) {
                    char fb[64]; int fcode;
                    if (seen & 32) { bad = 1; break; }
                    seen |= 32;
                    if (uk_input_kcm_word(&p, fb, sizeof(fb)) ||
                        (fcode = uk_input_keycode_of(fb)) < 0) {
                        bad = 1; break; }
                    ent[idx].fallback = fcode;
                    continue;
                }
                bit = !strcmp(prop, "label") ? 1 :
                      !strcmp(prop, "base") ? 2 :
                      !strcmp(prop, "shift") ? 4 :
                      !strcmp(prop, "alt") ? 8 :
                      !strcmp(prop, "ctrl") ? 16 : 0;
                if (bit && (seen & bit)) { bad = 1; break; }
                seen |= bit;
                { char w[16]; char *q = p;
                  if (!uk_input_kcm_word(&q, w, sizeof(w)) &&
                      !strcmp(w, "dead")) { dead = 1; p = q; }
                  else if (q = p,
                           !uk_input_kcm_word(&q, w, sizeof(w)) &&
                           !strcmp(w, "none")) {
                      p = q; cp = 0; goto have_cp; }
                  uk_input_kcm_skip(&p);
                  cp = (bit == 1 || !strcmp(prop, "number")) ?
                       uk_input_kcm_label(&p) :
                       uk_input_kcm_char(&p);
                  if (cp < 0) { bad = 1; break; }
                }
              have_cp:
                if (dead && bit != 2) { bad = 1; break; }
                if (bit == 1) label = cp;
                else if (bit == 2) { ent[idx].base = cp;
                    ent[idx].dead = dead && cp > 0; has_base = 1; }
                else if (bit == 4) ent[idx].shift = cp;
                else if (bit == 8) ent[idx].alt = cp;
                else if (bit == 16) ent[idx].ctrl = cp;
                /* capslock/number/combo props validated only */
            }
            if (bad) break;
            if (!has_base) ent[idx].base = label;
            /* phase20: specify only present properties;
             * base (or label-derived base) also specifies
             * dead, default 0 */
            if (has_base || (seen & 1))
                ent[idx].fields |= 1 | 16;
            if (seen & 4) ent[idx].fields |= 2;
            if (seen & 8) ent[idx].fields |= 4;
            if (seen & 16) ent[idx].fields |= 8;
            if (seen & 32) ent[idx].fields |= 32;
            ent[idx].has_kcm = 1;
        } else { bad = 1; break; }
    }
    free(buf);
    return bad ? -1 : 0;
}
static int uk_input_cmd(const char *path) {
    FILE *f = fopen(path, "rb"); char *buf; long sz; char *save = NULL, *line;
    uk_input_state s; int rc = 0;
    if (!f) { printf("input_missing file=%s\n", path); return 4; }
    fseek(f, 0, SEEK_END); sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz < 0 || sz > (1 << 20)) { fclose(f);
        printf("input_invalid reason=size\n"); return 2; }
    buf = malloc((size_t)sz + 1);
    if (!buf || fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        fclose(f); free(buf); printf("input_invalid reason=read\n"); return 2; }
    fclose(f); buf[sz] = 0;
    memset(&s, 0, sizeof(s)); s.focused = -1; s.touch_target = -1;
    s.key_long_ms = 400; s.key_repeat_delay_ms = 400;
    s.key_repeat_interval_ms = 50;
    printf("input_model=reader-dispatcher-policy "
           "root_model=guest-uid0-android12-17 host_root=no\n");
    for (line = strtok_r(buf, "\n", &save); line && !rc;
         line = strtok_r(NULL, "\n", &save)) {
        char *hash = strchr(line, '#'); char cmd[32] = "";
        if (hash) *hash = 0;
        if (sscanf(line, "%31s", cmd) != 1) continue;
        if (!strcmp(cmd, "window")) {
            char name[64]; int x, y, w, h, layer, off = 0;
            uk_input_win *win; char *p;
            if (sscanf(line, "%*s %63s %d %d %d %d %d%n",
                       name, &x, &y, &w, &h, &layer, &off) != 6 ||
                w <= 0 || h <= 0 || uk_input_find(&s, name) ||
                s.n >= UK_INPUT_MAX_WIN) { rc = 2; break; }
            win = &s.win[s.n]; memset(win, 0, sizeof(*win));
            strcpy(win->name, name); win->x = x; win->y = y;
            win->w = w; win->h = h; win->layer = layer;
            win->focusable = 1; win->alive = 1;
            p = line + off;
            if (strstr(p, "no-focus")) win->focusable = 0;
            if (strstr(p, "no-split")) win->no_split = 1;
            if (strstr(p, "not-touchable")) win->not_touchable = 1;
            { char *a = strstr(p, "ack="); if (a) win->ack_ms = atoi(a + 4); }
            s.n++;
            printf("input_window name=%s layer=%d focusable=%d\n",
                   name, layer, win->focusable);
            if (s.focused < 0) uk_input_refocus(&s);
        } else if (!strcmp(cmd, "focus")) {
            char name[64]; uk_input_win *w;
            if (sscanf(line, "%*s %63s", name) != 1 ||
                !(w = uk_input_find(&s, name)) || !w->focusable) { rc = 2; break; }
            s.focused = (int)(w - s.win);
            printf("input_focus target=%s\n", name);
        } else if (!strcmp(cmd, "remove")) {
            char name[64]; uk_input_win *w; int idx;
            if (sscanf(line, "%*s %63s", name) != 1 ||
                !(w = uk_input_find(&s, name))) { rc = 2; break; }
            idx = (int)(w - s.win); w->alive = 0;
            s.queue_dropped += s.evq_count[idx];
            s.evq_count[idx] = 0; s.evq_head[idx] = 0;
            printf("input_remove name=%s\n", name);
            { int i; for (i = 0; i < UK_INPUT_MAX_PTR; i++)
                if (s.ptr[i].active && s.ptr[i].target == idx) {
                    printf("input_cancel target=%s "
                           "reason=window-removed pointer=%d\n",
                           name, s.ptr[i].id);
                    s.cancels++; s.ptr[i].active = 0;
                    if (s.ptr[i].id == 0) s.touch_target = -1;
                } }
            if (s.focused == idx) { s.focused = -1; uk_input_refocus(&s);
                printf("input_focus target=%s\n", s.focused >= 0 ?
                       s.win[s.focused].name : "none"); }
        } else if (!strcmp(cmd, "policy")) {
            char sub[32]; int code;
            if (sscanf(line, "%*s %31s %d", sub, &code) != 2) { rc = 2; break; }
            if (!strcmp(sub, "intercept-key")) {
                if (s.n_intercept < 64) s.intercept_key[s.n_intercept++] = code;
                printf("input_policy intercept-key=%d\n", code);
            } else if (!strcmp(sub, "pass-key")) {
                int i, j = 0;
                for (i = 0; i < s.n_intercept; i++)
                    if (s.intercept_key[i] != code)
                        s.intercept_key[j++] = s.intercept_key[i];
                s.n_intercept = j;
                printf("input_policy pass-key=%d\n", code);
            } else rc = 2;
        } else if (!strcmp(cmd, "key-timing")) {
            /* partial update; every token must be a known
             * name=<1..10000> pair, validated before apply */
            char *save2 = NULL, *tok, *copy = strdup(line);
            int vals[3] = {0, 0, 0}, bad = !copy;
            static const char *names[3] = {"long_press_ms=",
                "repeat_delay_ms=", "repeat_interval_ms="};
            if (copy) {
                tok = strtok_r(copy, " \t", &save2); /* cmd */
                while (!bad && (tok = strtok_r(NULL, " \t", &save2))) {
                    int i, hit = -1; char *end; long v;
                    for (i = 0; i < 3; i++)
                        if (!strncmp(tok, names[i], strlen(names[i])))
                            hit = i;
                    if (hit < 0) { bad = 1; break; }
                    v = strtol(tok + strlen(names[hit]), &end, 10);
                    if (*end || v < 1 || v > 10000) { bad = 1; break; }
                    vals[hit] = (int)v;
                }
                free(copy);
            }
            if (bad) { rc = 2; break; }
            if (vals[0]) s.key_long_ms = vals[0];
            if (vals[1]) s.key_repeat_delay_ms = vals[1];
            if (vals[2]) s.key_repeat_interval_ms = vals[2];
            printf("input_key_timing_config long_press_ms=%d "
                   "repeat_delay_ms=%d repeat_interval_ms=%d\n",
                   s.key_long_ms, s.key_repeat_delay_ms,
                   s.key_repeat_interval_ms);
        } else if (!strcmp(cmd, "key-tick")) {
            long t = uk_input_parse_time(line);
            int i, longs = 0, reps = 0;
            if (t < 0 || t < s.last_time) { rc = 2; break; }
            /* validate the whole tick before emitting:
             * one tick synthesizes at most 1000 repeats */
            { long total = 0;
              for (i = 0; i < 32; i++) if (s.held_key[i].active) {
                  long due = uk_input_key_repeats_due(&s, i, t);
                  if (due > s.held_key[i].synth_count)
                      total += due - s.held_key[i].synth_count;
              }
              if (total > 1000) { rc = 2; break; } }
            s.last_time = t;
            for (i = 0; i < 32; i++) if (s.held_key[i].active) {
                long due;
                longs += uk_input_key_long_due(&s, i, t);
                due = uk_input_key_repeats_due(&s, i, t);
                while (s.held_key[i].synth_count < due) {
                    long et = s.held_key[i].down_time +
                        s.key_repeat_delay_ms +
                        (long)s.held_key[i].synth_count *
                        s.key_repeat_interval_ms;
                    s.held_key[i].synth_count++;
                    s.held_key[i].repeat_count++;
                    s.key_repeats++; reps++;
                    printf("input_key_repeat code=%d "
                           "repeat_count=%d event_time=%ld "
                           "down_time=%ld\n", s.held_key[i].code,
                           s.held_key[i].repeat_count, et,
                           s.held_key[i].down_time);
                    uk_input_key_event(&s, s.held_key[i].code,
                                       "down");
                }
            }
            printf("input_key_tick event_time=%ld held_keys=%d "
                   "long_presses=%d repeats=%d\n", t,
                   uk_input_held_count(&s), longs, reps);
        } else if (!strcmp(cmd, "key")) {
            int code, slot; char act[16]; long t;
            if (sscanf(line, "%*s %d %15s", &code, act) != 2 ||
                (strcmp(act, "down") && strcmp(act, "up"))) { rc = 2; break; }
            t = uk_input_parse_time(line);
            if (t == -2 || (t >= 0 && t < s.last_time)) {
                rc = 2; break; }
            if (t < 0) t = s.last_time; else s.last_time = t;
            slot = uk_input_held_slot(&s, code);
            if (!strcmp(act, "down") && slot < 0) {
                int i;
                for (i = 0; i < 32; i++)
                    if (!s.held_key[i].active) { slot = i; break; }
                if (slot < 0) { rc = 2; break; }
                s.held_key[slot].code = code;
                s.held_key[slot].active = 1;
                s.held_key[slot].repeat_count = 0;
                s.held_key[slot].synth_count = 0;
                s.held_key[slot].long_emitted = 0;
                s.held_key[slot].down_time = t;
                uk_input_key_event(&s, code, act);
                printf("input_key_timing code=%d action=down "
                       "down_time=%ld event_time=%ld held_ms=0 "
                       "repeat_count=0 long_press=0 tracked=1\n",
                       code, t, t);
            } else if (!strcmp(act, "down")) {
                /* manual repeat down while held */
                uk_input_key_long_due(&s, slot, t);
                s.held_key[slot].repeat_count++;
                s.key_repeats++;
                uk_input_key_event(&s, code, act);
                printf("input_key_timing code=%d action=down "
                       "down_time=%ld event_time=%ld held_ms=%ld "
                       "repeat_count=%d long_press=%d tracked=1\n",
                       code, s.held_key[slot].down_time, t,
                       t - s.held_key[slot].down_time,
                       s.held_key[slot].repeat_count,
                       s.held_key[slot].long_emitted);
            } else if (slot >= 0) {
                long down = s.held_key[slot].down_time;
                int reps = s.held_key[slot].repeat_count;
                uk_input_key_long_due(&s, slot, t);
                printf("input_key_timing code=%d action=up "
                       "down_time=%ld event_time=%ld held_ms=%ld "
                       "repeat_count=%d long_press=%d tracked=1\n",
                       code, down, t, t - down, reps,
                       s.held_key[slot].long_emitted);
                s.held_key[slot].active = 0;
                uk_input_key_event(&s, code, act);
            } else {
                /* up without down: legacy dispatch, untracked */
                uk_input_key_event(&s, code, act);
                printf("input_key_timing code=%d action=up "
                       "down_time=%ld event_time=%ld held_ms=0 "
                       "repeat_count=0 long_press=0 tracked=0\n",
                       code, t, t);
            }
        } else if (!strcmp(cmd, "touch")) {
            int x, y; char act[16];
            if (sscanf(line, "%*s %d %d %15s", &x, &y, act) != 3 ||
                (strcmp(act, "down") && strcmp(act, "move") &&
                 strcmp(act, "up"))) { rc = 2; break; }
            { uk_input_props pr;
              if (uk_input_parse_props(line, &pr) ||
                  uk_input_range_check(&s, &pr, 0, !strcmp(act, "down")) ||
                  (pr.has_time && pr.time < s.last_time)) { rc = 2; break; }
              if (pr.has_time) s.last_time = pr.time;
              uk_input_pointer_event(&s, 0, x, y, act, 1, &pr); }
        } else if (!strcmp(cmd, "pointer")) {
            int id, x, y; char act[16];
            if (sscanf(line, "%*s %d %d %d %15s", &id, &x, &y, act) != 4 ||
                id < 0 || (strcmp(act, "down") && strcmp(act, "move") &&
                 strcmp(act, "up"))) { rc = 2; break; }
            { uk_input_props pr;
              if (uk_input_parse_props(line, &pr) ||
                  uk_input_range_check(&s, &pr, id, !strcmp(act, "down")) ||
                  (pr.has_time && pr.time < s.last_time)) { rc = 2; break; }
              if (pr.has_time) s.last_time = pr.time;
              uk_input_pointer_event(&s, id, x, y, act, 0, &pr); }
        } else if (!strcmp(cmd, "device")) {
            int id; char name[64], src[24] = ""; const char *cls;
            char *sp = strstr(line, "source=");
            char *dp = strstr(line, " descriptor=");
            char descriptor[64] = "";
            int vib = strstr(line, " vibrator") != NULL;
            int amp = strstr(line, " amplitude") != NULL;
            if (dp) {
                char extra;
                if (sscanf(dp + 12, "%63s %c", descriptor,
                           &extra) < 1 ||
                    !uk_input_descriptor_ok(descriptor)) {
                    rc = 2; break; }
            }
            if (sscanf(line, "%*s %d %63s", &id, name) != 2 || id < 0 ||
                !sp || sscanf(sp + 7, "%23[a-z-]", src) != 1 ||
                (amp && !vib) ||
                uk_input_device_alive(&s, id) || s.n_device >= 16) {
                rc = 2; break; }
            if (descriptor[0]) {
                int i;
                for (i = 0; i < s.n_device; i++)
                    if (s.device[i].alive &&
                        !strcmp(s.device[i].descriptor, descriptor)) {
                        rc = 2; break; }
                if (rc) break;
            }
            cls = uk_input_source_class(src);
            if (!cls) { rc = 2; break; }
            s.device[s.n_device].id = id;
            s.device[s.n_device].alive = 1;
            s.device[s.n_device].is_virtual =
                strstr(line, " virtual") != NULL;
            s.device[s.n_device].has_vibrator = vib;
            s.device[s.n_device].amplitude_control = amp;
            s.device[s.n_device].vibrating_ms = 0;
            s.device[s.n_device].layout[0] = 0;
            s.device[s.n_device].dead_pending = 0;
            s.device[s.n_device].n_overlay = 0;
            strcpy(s.device[s.n_device].descriptor, descriptor);
            strcpy(s.device[s.n_device].name, name);
            strcpy(s.device[s.n_device].source, src);
            strcpy(s.device[s.n_device].cls, cls);
            printf("input_device id=%d name=%s source=%s "
                   "source_class=%s virtual=%d vibrator=%d "
                   "amplitude_control=%d\n", id, name, src, cls,
                   s.device[s.n_device].is_virtual, vib, amp);
            s.n_device++;
            uk_input_assoc_apply(&s, s.n_device - 1);
            uk_input_notify(&s, "added", id);
        } else if (!strcmp(cmd, "device-remove")) {
            int id, i, slot, dropped_ranges = 0;
            if (sscanf(line, "%*s %d", &id) != 1 || id < 0 ||
                (slot = uk_input_device_slot(&s, id)) < 0) {
                rc = 2; break; }
            if (s.device[slot].vibrating_ms > 0) {
                s.device[slot].vibrating_ms = 0;
                s.vibrate_cancelled++;
            }
            s.device[slot].alive = 0;
            s.device[slot].layout[0] = 0;
            s.device[slot].dead_pending = 0;
            s.device[slot].n_overlay = 0;
            { int j = 0;
              for (i = 0; i < s.n_range; i++)
                  if (s.range[i].device_id == id) dropped_ranges++;
                  else s.range[j++] = s.range[i];
              s.n_range = j; }
            uk_input_filt_drop(&s, NULL, id);
            printf("input_device_removed id=%d ranges_dropped=%d\n",
                   id, dropped_ranges);
            uk_input_notify(&s, "removed", id);
        } else if (!strcmp(cmd, "device-change")) {
            int id, slot, changed = 0; char src[24] = "";
            char *sp = strstr(line, "source=");
            if (sscanf(line, "%*s %d", &id) != 1 || id < 0 ||
                (slot = uk_input_device_slot(&s, id)) < 0) {
                rc = 2; break; }
            if (sp) {
                const char *cls;
                if (sscanf(sp + 7, "%23[a-z-]", src) != 1 ||
                    !(cls = uk_input_source_class(src))) {
                    rc = 2; break; }
                strcpy(s.device[slot].source, src);
                strcpy(s.device[slot].cls, cls);
                if (strcmp(src, "keyboard")) {
                    s.device[slot].layout[0] = 0;
                    s.device[slot].dead_pending = 0;
                    s.device[slot].n_overlay = 0;
                }
                changed = 1;
            }
            if (strstr(line, " non-virtual")) {
                s.device[slot].is_virtual = 0; changed = 1;
            } else if (strstr(line, " virtual")) {
                s.device[slot].is_virtual = 1; changed = 1;
            }
            if (strstr(line, " no-vibrator")) {
                if (s.device[slot].vibrating_ms > 0) {
                    s.device[slot].vibrating_ms = 0;
                    s.vibrate_cancelled++;
                }
                s.device[slot].has_vibrator = 0;
                s.device[slot].amplitude_control = 0;
                changed = 1;
            } else if (strstr(line, " vibrator")) {
                s.device[slot].has_vibrator = 1; changed = 1;
            }
            if (strstr(line, " no-amplitude")) {
                s.device[slot].amplitude_control = 0; changed = 1;
            } else if (strstr(line, " amplitude")) {
                if (!s.device[slot].has_vibrator) { rc = 2; break; }
                s.device[slot].amplitude_control = 1; changed = 1;
            }
            if (!changed) { rc = 2; break; }
            printf("input_device_changed id=%d source=%s "
                   "source_class=%s virtual=%d vibrator=%d "
                   "amplitude_control=%d\n", id,
                   s.device[slot].source, s.device[slot].cls,
                   s.device[slot].is_virtual,
                   s.device[slot].has_vibrator,
                   s.device[slot].amplitude_control);
            if (!s.device[slot].layout[0])
                uk_input_assoc_apply(&s, slot);
            uk_input_notify(&s, "changed", id);
        } else if (!strcmp(cmd, "listener") ||
                   !strcmp(cmd, "listener-remove")) {
            char name[64]; int i, slot = -1, alive = 0;
            if (sscanf(line, "%*s %63s", name) != 1) { rc = 2; break; }
            for (i = 0; i < s.n_listener; i++)
                if (s.listener[i].alive &&
                    !strcmp(s.listener[i].name, name)) slot = i;
            if (!strcmp(cmd, "listener")) {
                if (slot >= 0 || s.n_listener >= 16) { rc = 2; break; }
                strcpy(s.listener[s.n_listener].name, name);
                s.listener[s.n_listener].alive = 1;
                s.n_listener++;
            } else {
                if (slot < 0) { rc = 2; break; }
                s.listener[slot].alive = 0;
            }
            for (i = 0; i < s.n_listener; i++)
                if (s.listener[i].alive) alive++;
            printf("input_listener name=%s registered=%d "
                   "listeners=%d\n", name,
                   !strcmp(cmd, "listener") ? 1 : 0, alive);
        } else if (!strcmp(cmd, "vibrate")) {
            int id, ms, slot, amplitude = -1, replaced;
            char *ap = strstr(line, "amplitude=");
            if (sscanf(line, "%*s %d %d", &id, &ms) != 2 ||
                id < 0 || ms < 1 || ms > 60000 ||
                (slot = uk_input_device_slot(&s, id)) < 0 ||
                !s.device[slot].has_vibrator) { rc = 2; break; }
            if (ap) {
                char *end; long v = strtol(ap + 10, &end, 10);
                if (end == ap + 10 || v < 1 || v > 255 ||
                    !s.device[slot].amplitude_control) {
                    rc = 2; break; }
                amplitude = (int)v;
            }
            replaced = s.device[slot].vibrating_ms > 0;
            s.device[slot].vibrating_ms = ms;
            s.vibrate_events++;
            printf("input_vibrate device_id=%d duration_ms=%d "
                   "amplitude=%d replaced=%d\n",
                   id, ms, amplitude, replaced);
        } else if (!strcmp(cmd, "vibrate-cancel")) {
            int id, slot, was;
            if (sscanf(line, "%*s %d", &id) != 1 || id < 0 ||
                (slot = uk_input_device_slot(&s, id)) < 0 ||
                !s.device[slot].has_vibrator) { rc = 2; break; }
            was = s.device[slot].vibrating_ms > 0;
            s.device[slot].vibrating_ms = 0;
            if (was) s.vibrate_cancelled++;
            printf("input_vibrate_cancel device_id=%d "
                   "was_vibrating=%d\n", id, was);
        } else if (!strcmp(cmd, "layout")) {
            char name[64], type[20] = ""; char *tp = strstr(line, "type=");
            if (sscanf(line, "%*s %63s", name) != 1 || !tp ||
                sscanf(tp + 5, "%19[a-z-]", type) != 1 ||
                (strcmp(type, "alpha") && strcmp(type, "full") &&
                 strcmp(type, "numeric") &&
                 strcmp(type, "special-function")) ||
                uk_input_layout_slot(&s, name) >= 0 ||
                s.n_layout >= 16) { rc = 2; break; }
            strcpy(s.layout[s.n_layout].name, name);
            strcpy(s.layout[s.n_layout].type, type);
            s.layout[s.n_layout].alive = 1;
            s.n_layout++;
            printf("input_layout name=%s type=%s layouts=%d\n",
                   name, type, uk_input_layout_count(&s));
        } else if (!strcmp(cmd, "layout-key")) {
            char name[64]; int keycode, i, scan = -1, fallback = 0;
            int base, shift, alt, ctrl, dead, nodead, partial;
            int fields = 0, has_fallback = 0;
            char *sp = strstr(line, "scan="), *fp;
            if (sscanf(line, "%*s %63s %d", name, &keycode) != 2 ||
                keycode < 0 || keycode > 100000 ||
                uk_input_layout_slot(&s, name) < 0 ||
                s.n_keymap >= 256) { rc = 2; break; }
            /* phase20: partial entries may omit base= and
             * specify any subset of fields for merging */
            partial = strstr(line, " partial") != NULL;
            base = uk_input_parse_cp(line, "base=", !partial);
            shift = uk_input_parse_cp(line, "shift=", 0);
            alt = uk_input_parse_cp(line, "alt=", 0);
            ctrl = uk_input_parse_cp(line, "ctrl=", 0);
            dead = strstr(line, " dead") != NULL;
            nodead = strstr(line, " nodead") != NULL;
            if (sp) { char *end; long v = strtol(sp + 5, &end, 10);
                if (end == sp + 5 || v < 0 || v > 100000) {
                    rc = 2; break; }
                scan = (int)v; }
            if ((fp = strstr(line, "fallback=")) != NULL) {
                char *end; long v = strtol(fp + 9, &end, 10);
                if (end == fp + 9 || v < 0 || v > 100000) {
                    rc = 2; break; }
                fallback = (int)v; has_fallback = 1; }
            if (base == -2 || shift == -2 || alt == -2 || ctrl == -2 ||
                (dead && nodead) ||
                (dead && base == 0) ||
                (!partial && nodead)) { rc = 2; break; }
            /* specified-field mask; base= also specifies
             * dead (default 0) so a base override does not
             * inherit a stale dead flag */
            if (base >= 0) fields |= 1 | 16;
            if (shift >= 0) fields |= 2;
            if (alt >= 0) fields |= 4;
            if (ctrl >= 0) fields |= 8;
            if (dead || nodead) fields |= 16;
            if (has_fallback) fields |= 32;
            if (partial && !fields && scan < 0) { rc = 2; break; }
            for (i = 0; i < s.n_keymap; i++)
                if (!strcmp(s.keymap[i].layout, name) &&
                    (s.keymap[i].keycode == keycode ||
                     (scan >= 0 && s.keymap[i].scan == scan))) {
                    rc = 2; break; }
            if (rc) break;
            strcpy(s.keymap[s.n_keymap].layout, name);
            s.keymap[s.n_keymap].keycode = keycode;
            s.keymap[s.n_keymap].scan = scan;
            s.keymap[s.n_keymap].base = base;
            s.keymap[s.n_keymap].shift = shift;
            s.keymap[s.n_keymap].alt = alt;
            s.keymap[s.n_keymap].ctrl = ctrl;
            s.keymap[s.n_keymap].dead = dead;
            s.keymap[s.n_keymap].fallback = fallback;
            s.keymap[s.n_keymap].fields = fields;
            s.n_keymap++;
            printf("input_layout_key layout=%s keycode=%d scan=%d "
                   "base=%d shift=%d alt=%d ctrl=%d dead=%d "
                   "fallback_keycode=%d partial=%d\n",
                   name, keycode, scan,
                   base, shift, alt, ctrl, dead, fallback,
                   partial);
        } else if (!strcmp(cmd, "layout-file")) {
            char name[64], kl[512] = "", kcm[512] = "", type[20] = "";
            char kcm_type[20] = ""; uk_input_lf_ent ent[256];
            int n_ent = 0, skipped = 0, kl_keys = 0, kcm_keys = 0, i;
            char *save2 = NULL, *tok, *copy = strdup(line);
            int bad = !copy, ntok = 0;
            if (copy) {
                tok = strtok_r(copy, " \t", &save2); /* cmd */
                while (!bad && (tok = strtok_r(NULL, " \t", &save2))) {
                    ntok++;
                    if (ntok == 1) {
                        if (strlen(tok) >= sizeof(name)) bad = 1;
                        else strcpy(name, tok);
                    } else if (!strncmp(tok, "kl=", 3) && !kl[0] &&
                               strlen(tok + 3) < sizeof(kl))
                        strcpy(kl, tok + 3);
                    else if (!strncmp(tok, "kcm=", 4) && !kcm[0] &&
                             strlen(tok + 4) < sizeof(kcm))
                        strcpy(kcm, tok + 4);
                    else if (!strncmp(tok, "type=", 5) && !type[0] &&
                             strlen(tok + 5) < sizeof(type))
                        strcpy(type, tok + 5);
                    else bad = 1;
                }
                free(copy);
            }
            if (bad || ntok < 2 || (!kl[0] && !kcm[0]) ||
                (type[0] && strcmp(type, "alpha") &&
                 strcmp(type, "full") && strcmp(type, "numeric") &&
                 strcmp(type, "special-function")) ||
                uk_input_layout_slot(&s, name) >= 0 ||
                s.n_layout >= 16) { rc = 2; break; }
            if ((kl[0] && uk_input_parse_kl(kl, ent, &n_ent,
                                            &skipped)) ||
                (kcm[0] && uk_input_parse_kcm(kcm, ent, &n_ent,
                                              kcm_type)) ||
                (type[0] && kcm_type[0] &&
                 strcmp(type, kcm_type)) ||
                s.n_keymap + n_ent > 256) { rc = 2; break; }
            if (!type[0])
                strcpy(type, kcm_type[0] ? kcm_type : "full");
            strcpy(s.layout[s.n_layout].name, name);
            strcpy(s.layout[s.n_layout].type, type);
            s.layout[s.n_layout].alive = 1;
            s.n_layout++;
            for (i = 0; i < n_ent; i++) {
                if (ent[i].has_kl) kl_keys++;
                if (ent[i].has_kcm) kcm_keys++;
                strcpy(s.keymap[s.n_keymap].layout, name);
                s.keymap[s.n_keymap].keycode = ent[i].keycode;
                s.keymap[s.n_keymap].scan = ent[i].scan;
                s.keymap[s.n_keymap].base = ent[i].base;
                s.keymap[s.n_keymap].shift = ent[i].shift;
                s.keymap[s.n_keymap].alt = ent[i].alt;
                s.keymap[s.n_keymap].ctrl = ent[i].ctrl;
                s.keymap[s.n_keymap].dead = ent[i].dead;
                s.keymap[s.n_keymap].fallback = ent[i].fallback;
                s.keymap[s.n_keymap].fields = ent[i].fields;
                s.n_keymap++;
            }
            printf("input_layout_file name=%s type=%s keys=%d "
                   "kl_keys=%d kcm_keys=%d skipped=%d layouts=%d\n",
                   name, type, n_ent, kl_keys, kcm_keys, skipped,
                   uk_input_layout_count(&s));
        } else if (!strcmp(cmd, "layout-assign")) {
            int id, slot; char name[64];
            if (sscanf(line, "%*s %d %63s", &id, name) != 2 ||
                (slot = uk_input_device_slot(&s, id)) < 0 ||
                uk_input_layout_slot(&s, name) < 0 ||
                strcmp(s.device[slot].source, "keyboard") ||
                (s.device[slot].descriptor[0] &&
                 uk_input_assoc_slot(&s,
                     s.device[slot].descriptor) < 0 &&
                 s.n_assoc >= 16)) {
                rc = 2; break; }
            strcpy(s.device[slot].layout, name);
            s.device[slot].dead_pending = 0;
            s.device[slot].n_overlay = 0; /* phase18: assign
                                           * clears overlays */
            uk_input_assoc_sync_device(&s, slot);
            printf("input_layout_assign device_id=%d layout=%s\n",
                   id, name);
            uk_input_notify(&s, "changed", id);
        } else if (!strcmp(cmd, "layout-remove")) {
            char name[64]; int i, slot, dropped = 0, j = 0;
            if (sscanf(line, "%*s %63s", name) != 1 ||
                (slot = uk_input_layout_slot(&s, name)) < 0) {
                rc = 2; break; }
            for (i = 0; i < s.n_device && !rc; i++) {
                int d;
                if (!s.device[i].alive) continue;
                if (!strcmp(s.device[i].layout, name)) rc = 2;
                for (d = 0; d < s.device[i].n_overlay; d++)
                    if (!strcmp(s.device[i].overlay[d], name))
                        rc = 2;
            }
            for (i = 0; i < s.n_assoc && !rc; i++) {
                int d;
                if (!s.assoc[i].alive) continue;
                if (!strcmp(s.assoc[i].layout, name)) rc = 2;
                for (d = 0; d < s.assoc[i].n_overlay; d++)
                    if (!strcmp(s.assoc[i].overlay[d], name))
                        rc = 2;
            }
            if (rc) break;
            s.layout[slot].alive = 0;
            for (i = 0; i < s.n_keymap; i++)
                if (!strcmp(s.keymap[i].layout, name)) dropped++;
                else s.keymap[j++] = s.keymap[i];
            s.n_keymap = j;
            printf("input_layout_removed name=%s entries_dropped=%d "
                   "layouts=%d\n", name, dropped,
                   uk_input_layout_count(&s));
        } else if (!strcmp(cmd, "layout-overlay") ||
                   !strcmp(cmd, "layout-overlay-remove") ||
                   !strcmp(cmd, "layout-overlays")) {
            int id, slot, i, pos = -1; char name[64] = "", extra;
            int is_list = !strcmp(cmd, "layout-overlays");
            int is_remove = !strcmp(cmd, "layout-overlay-remove");
            if (is_list) {
                if (sscanf(line, "%*s %d %c", &id, &extra) != 1 ||
                    (slot = uk_input_device_slot(&s, id)) < 0) {
                    rc = 2; break; }
                printf("input_layout_overlays device_id=%d base=%s "
                       "overlays=", id,
                       s.device[slot].layout[0]
                           ? s.device[slot].layout : "none");
                uk_input_print_overlays(&s, slot);
                printf(" count=%d\n", s.device[slot].n_overlay);
                continue;
            }
            if (sscanf(line, "%*s %d %63s %c", &id, name, &extra) != 2 ||
                (slot = uk_input_device_slot(&s, id)) < 0 ||
                uk_input_layout_slot(&s, name) < 0 ||
                strcmp(s.device[slot].source, "keyboard") ||
                !s.device[slot].layout[0]) { rc = 2; break; }
            for (i = 0; i < s.device[slot].n_overlay; i++)
                if (!strcmp(s.device[slot].overlay[i], name)) pos = i;
            if (is_remove) {
                if (pos < 0) { rc = 2; break; }
                for (i = pos + 1; i < s.device[slot].n_overlay; i++)
                    strcpy(s.device[slot].overlay[i - 1],
                           s.device[slot].overlay[i]);
                s.device[slot].n_overlay--;
                uk_input_assoc_sync_device(&s, slot);
                printf("input_layout_overlay_removed device_id=%d "
                       "layout=%s overlays=", id, name);
                uk_input_print_overlays(&s, slot);
                printf(" count=%d\n", s.device[slot].n_overlay);
            } else {
                if (pos >= 0 ||
                    !strcmp(s.device[slot].layout, name) ||
                    s.device[slot].n_overlay >= 4 ||
                    !uk_input_overlay_type_ok(&s,
                        s.device[slot].layout, name)) {
                    rc = 2; break; }
                strcpy(s.device[slot].overlay
                           [s.device[slot].n_overlay++], name);
                uk_input_assoc_sync_device(&s, slot);
                printf("input_layout_overlay device_id=%d layout=%s "
                       "depth=%d overlays=", id, name,
                       s.device[slot].n_overlay);
                uk_input_print_overlays(&s, slot);
                printf("\n");
            }
        } else if (!strcmp(cmd, "layout-associate") ||
                   !strcmp(cmd, "layout-associations") ||
                   !strcmp(cmd, "layout-assoc-remove")) {
            /* phase19: persisted descriptor association face */
            if (!strcmp(cmd, "layout-associations")) {
                char extra; int i;
                if (sscanf(line, "%*s %c", &extra) == 1) {
                    rc = 2; break; }
                for (i = 0; i < s.n_assoc; i++) {
                    if (!s.assoc[i].alive) continue;
                    printf("input_layout_association descriptor=%s "
                           "layout=%s overlays=",
                           s.assoc[i].descriptor, s.assoc[i].layout);
                    uk_input_print_assoc_overlays(&s, i);
                    printf(" count=%d applied=%d\n",
                           s.assoc[i].n_overlay,
                           uk_input_assoc_applied_id(&s, i));
                }
                printf("input_layout_associations count=%d\n",
                       uk_input_assoc_count(&s));
            } else if (!strcmp(cmd, "layout-assoc-remove")) {
                char descriptor[64], extra; int a, i;
                if (sscanf(line, "%*s %63s %c", descriptor,
                           &extra) != 1 ||
                    !uk_input_descriptor_ok(descriptor) ||
                    (a = uk_input_assoc_slot(&s, descriptor)) < 0) {
                    rc = 2; break; }
                s.assoc[a].alive = 0;
                for (i = 0; i < s.n_device; i++)
                    if (s.device[i].alive &&
                        !strcmp(s.device[i].descriptor, descriptor)) {
                        s.device[i].layout[0] = 0;
                        s.device[i].n_overlay = 0;
                        s.device[i].dead_pending = 0;
                    }
                printf("input_layout_association_removed "
                       "descriptor=%s associations=%d\n", descriptor,
                       uk_input_assoc_count(&s));
            } else {
                char descriptor[64], name[64];
                char overlay[4][64]; int n_overlay = 0, bad = 0;
                char *copy = strdup(line), *save2 = NULL, *tok;
                int ntok = 0, a, i, applied = -1;
                if (!copy) { rc = 2; break; }
                tok = strtok_r(copy, " \t", &save2); /* cmd */
                while (!bad && (tok = strtok_r(NULL, " \t", &save2))) {
                    ntok++;
                    if (ntok == 1) {
                        if (strlen(tok) >= sizeof(descriptor))
                            bad = 1;
                        else strcpy(descriptor, tok);
                    } else if (ntok == 2) {
                        if (strlen(tok) >= sizeof(name)) bad = 1;
                        else strcpy(name, tok);
                    } else if (!strncmp(tok, "overlay=", 8) &&
                               n_overlay < 4 &&
                               strlen(tok + 8) < 64)
                        strcpy(overlay[n_overlay++], tok + 8);
                    else bad = 1;
                }
                free(copy);
                if (bad || ntok < 2 ||
                    !uk_input_descriptor_ok(descriptor) ||
                    uk_input_layout_slot(&s, name) < 0 ||
                    (uk_input_assoc_slot(&s, descriptor) < 0 &&
                     s.n_assoc >= 16)) { rc = 2; break; }
                for (i = 0; i < n_overlay && !bad; i++) {
                    int j;
                    if (!strcmp(overlay[i], name) ||
                        !uk_input_overlay_type_ok(&s, name,
                                                  overlay[i]))
                        bad = 1;
                    for (j = 0; j < i; j++)
                        if (!strcmp(overlay[i], overlay[j]))
                            bad = 1;
                }
                if (bad) { rc = 2; break; }
                a = uk_input_assoc_store(&s, descriptor, name,
                                         overlay, n_overlay);
                if (a < 0) { rc = 2; break; }
                for (i = 0; i < s.n_device; i++)
                    if (s.device[i].alive &&
                        !strcmp(s.device[i].descriptor, descriptor) &&
                        !strcmp(s.device[i].source, "keyboard")) {
                        uk_input_assoc_apply(&s, i);
                        applied = s.device[i].id;
                    }
                printf("input_layout_association descriptor=%s "
                       "layout=%s overlays=", descriptor, name);
                uk_input_print_assoc_overlays(&s, a);
                printf(" count=%d applied=%d\n", n_overlay, applied);
            }
        } else if (!strcmp(cmd, "keychar")) {
            int id, keycode, slot, i, ent = -1, cp = 0, mapped = 0;
            int dead = 0, composed = 0, pending = 0, fallback = 0;
            uk_input_merged mg;
            int m_shift = 0, m_alt = 0, m_ctrl = 0, m_caps = 0;
            char meta[64] = "none"; char *mp = strstr(line, "meta=");
            if (sscanf(line, "%*s %d %d", &id, &keycode) != 2 ||
                keycode < 0 ||
                (slot = uk_input_device_slot(&s, id)) < 0 ||
                !s.device[slot].layout[0]) { rc = 2; break; }
            if (mp) {
                char tok[64], *save2 = NULL, *t;
                if (sscanf(mp + 5, "%63s", tok) != 1) { rc = 2; break; }
                strcpy(meta, tok);
                for (t = strtok_r(tok, ",", &save2); t;
                     t = strtok_r(NULL, ",", &save2)) {
                    if (!strcmp(t, "shift")) m_shift = 1;
                    else if (!strcmp(t, "alt")) m_alt = 1;
                    else if (!strcmp(t, "ctrl")) m_ctrl = 1;
                    else if (!strcmp(t, "capslock")) m_caps = 1;
                    else if (!strcmp(t, "fn")) { }
                    else { rc = 2; break; }
                }
                if (rc) break;
            }
            { const char *src_layout; int src_depth, layers;
              layers = uk_input_resolve_merged(&s, slot, keycode,
                                               &mg, &src_layout,
                                               &src_depth);
              ent = layers ? 0 : -1;
              if (s.device[slot].n_overlay) {
                  printf("input_layout_source device_id=%d "
                         "layout=%s overlay=%d\n",
                         id, src_layout, src_depth);
                  if (layers)
                      printf("input_layout_merge device_id=%d "
                             "keycode=%d layers=%d base=%s "
                             "shift=%s alt=%s ctrl=%s dead=%s "
                             "fallback=%s\n", id, keycode,
                             layers, mg.src[0], mg.src[1],
                             mg.src[2], mg.src[3], mg.src[4],
                             mg.src[5]);
              } }
            s.keychars++;
            if (ent >= 0) {
                int base = mg.base;
                int letter = (base >= 'a' && base <= 'z') ||
                             (base >= 'A' && base <= 'Z');
                int eff_shift = m_shift ^ (m_caps && letter);
                fallback = mg.fallback;
                if (m_ctrl && mg.ctrl >= 0)
                    cp = mg.ctrl;
                else if (m_alt && mg.alt >= 0)
                    cp = mg.alt;
                else if (eff_shift && mg.shift >= 0)
                    cp = mg.shift;
                else if (eff_shift && m_caps && !m_shift &&
                         base >= 'a' && base <= 'z')
                    cp = base - 'a' + 'A';
                else cp = base;
                if (mg.dead && cp > 0 &&
                    !s.device[slot].dead_pending) {
                    s.device[slot].dead_pending = cp;
                    printf("input_keychar device_id=%d keycode=%d "
                           "meta=%s unicode=0 mapped=0 dead=%d "
                           "composed=0 pending=1 "
                           "fallback_keycode=%d\n",
                           id, keycode, meta, cp, fallback);
                    continue;
                }
            }
            if (s.device[slot].dead_pending) {
                dead = s.device[slot].dead_pending;
                s.device[slot].dead_pending = 0;
                if (ent >= 0 && mg.dead && cp > 0) {
                    s.device[slot].dead_pending = cp;
                    printf("input_keychar device_id=%d keycode=%d "
                           "meta=%s unicode=%d mapped=1 dead=%d "
                           "composed=0 pending=1 "
                           "fallback_keycode=%d\n",
                           id, keycode, meta, dead, cp, fallback);
                    continue;
                }
                if (cp > 0) {
                    int comb = uk_input_dead_combine(dead, cp);
                    if (comb) {
                        cp = comb; mapped = 1; composed = 1;
                        s.dead_composed++;
                    } else mapped = 2;
                }
            } else mapped = cp > 0 ? 1 : 0;
            if (mapped == 2)
                printf("input_keychar device_id=%d keycode=%d "
                       "meta=%s unicode=%d,%d mapped=2 dead=%d "
                       "composed=0 pending=0 fallback_keycode=%d\n",
                       id, keycode, meta, dead, cp, dead, fallback);
            else
                printf("input_keychar device_id=%d keycode=%d "
                       "meta=%s unicode=%d mapped=%d dead=%d "
                       "composed=%d pending=%d "
                       "fallback_keycode=%d\n",
                       id, keycode, meta, mapped ? cp : 0, mapped,
                       dead, composed, pending, fallback);
        } else if (!strcmp(cmd, "keyscan")) {
            int id, scan, slot, i, keycode = 0, mapped = 0;
            if (sscanf(line, "%*s %d %d", &id, &scan) != 2 ||
                scan < 0 ||
                (slot = uk_input_device_slot(&s, id)) < 0 ||
                !s.device[slot].layout[0]) { rc = 2; break; }
            { const char *src_layout; int src_depth;
              i = uk_input_resolve_key(&s, slot, scan, 1,
                                       &src_layout, &src_depth);
              if (i >= 0) {
                  keycode = s.keymap[i].keycode; mapped = 1; }
              if (s.device[slot].n_overlay)
                  printf("input_layout_source device_id=%d "
                         "layout=%s overlay=%d\n",
                         id, src_layout, src_depth); }
            printf("input_keyscan device_id=%d scan=%d keycode=%d "
                   "mapped=%d\n", id, scan, keycode, mapped);
        } else if (!strcmp(cmd, "devices")) {
            int i, n = 0;
            printf("input_devices ids=");
            for (i = 0; i < s.n_device; i++)
                if (s.device[i].alive)
                    printf("%s%d", n++ ? "," : "", s.device[i].id);
            printf(" count=%d\n", n);
        } else if (!strcmp(cmd, "range")) {
            char name[24]; double lo, hi; int i, known = 0, slot = -1;
            static const char *props[] = {"pressure","size","major",
                "minor","tool-major","tool-minor","orientation",NULL};
            uk_input_props rp; int range_device = -1;
            { char *dp = strstr(line, "device=");
              if (dp) { char *end; long v = strtol(dp + 7, &end, 10);
                  if (end == dp + 7 || v < 0 ||
                      !uk_input_device_alive(&s, (int)v)) {
                      rc = 2; break; }
                  range_device = (int)v; } }
            if (sscanf(line, "%*s %23s %lf %lf", name, &lo, &hi) != 3 ||
                lo >= hi || lo < -10000 || hi > 10000) { rc = 2; break; }
            for (i = 0; uk_input_axes[i].name; i++)
                if (!strcmp(name, uk_input_axes[i].name)) known = 1;
            for (i = 0; props[i]; i++)
                if (!strcmp(name, props[i])) known = 1;
            memset(&rp, 0, sizeof(rp));
            if (!known ||
                uk_input_parse_milli(line, "flat=", 0, 10000,
                                     &rp.pressure) ||
                uk_input_parse_milli(line, "fuzz=", 0, 10000, &rp.size) ||
                uk_input_parse_milli(line, "resolution=", 0, 10000,
                                     &rp.major) ||
                (rp.pressure > 0 &&
                 rp.pressure > (int)((hi - lo) * 1000 + 0.5)) ||
                (rp.size > 0 &&
                 rp.size > (int)((hi - lo) * 1000 + 0.5)) ||
                (rp.major > 0 &&
                 rp.major > (int)((hi - lo) * 1000 + 0.5))) {
                rc = 2; break; }
            uk_input_filt_drop(&s, name, range_device);
            for (i = 0; i < s.n_range; i++)
                if (!strcmp(s.range[i].name, name) &&
                    s.range[i].device_id == range_device) slot = i;
            if (slot < 0) {
                if (s.n_range >= 64) { rc = 2; break; }
                slot = s.n_range++;
            }
            strcpy(s.range[slot].name, name);
            s.range[slot].device_id = range_device;
            s.range[slot].min_milli =
                (int)(lo * 1000 + (lo >= 0 ? 0.5 : -0.5));
            s.range[slot].max_milli =
                (int)(hi * 1000 + (hi >= 0 ? 0.5 : -0.5));
            s.range[slot].flat_milli = rp.pressure >= 0 ? rp.pressure : 0;
            s.range[slot].fuzz_milli = rp.size >= 0 ? rp.size : 0;
            s.range[slot].resolution_milli = rp.major >= 0 ? rp.major : 0;
            printf("input_range axis=%s min=%s%d.%03d max=%s%d.%03d "
                   "flat=%d.%03d fuzz=%d.%03d resolution=%d.%03d "
                   "device_id=%d\n",
                   name,
                   s.range[slot].min_milli < 0 ? "-" : "",
                   abs(s.range[slot].min_milli) / 1000,
                   abs(s.range[slot].min_milli) % 1000,
                   s.range[slot].max_milli < 0 ? "-" : "",
                   abs(s.range[slot].max_milli) / 1000,
                   abs(s.range[slot].max_milli) % 1000,
                   s.range[slot].flat_milli / 1000,
                   s.range[slot].flat_milli % 1000,
                   s.range[slot].fuzz_milli / 1000,
                   s.range[slot].fuzz_milli % 1000,
                   s.range[slot].resolution_milli / 1000,
                   s.range[slot].resolution_milli % 1000,
                   range_device);
        } else if (!strcmp(cmd, "get-events") ||
                   !strcmp(cmd, "events-pending") ||
                   !strcmp(cmd, "ack-events")) {
            char *save2 = NULL, *tok, *copy = strdup(line);
            char name[64] = ""; int ntok = 0, bad = !copy;
            int max = -1, peek = 0; long upto = -1;
            uk_input_win *w; int idx;
            if (copy) {
                tok = strtok_r(copy, " \t", &save2); /* cmd */
                while (!bad && (tok = strtok_r(NULL, " \t", &save2))) {
                    ntok++;
                    if (ntok == 1) {
                        if (strlen(tok) >= sizeof(name)) bad = 1;
                        else strcpy(name, tok);
                    } else if (!strcmp(cmd, "get-events") &&
                               !strncmp(tok, "max=", 4) && max < 0) {
                        char *end; long v = strtol(tok + 4, &end, 10);
                        if (*end || v < 1 || v > 1024) bad = 1;
                        else max = (int)v;
                    } else if (!strcmp(cmd, "get-events") &&
                               !strcmp(tok, "peek") && !peek)
                        peek = 1;
                    else if (!strcmp(cmd, "ack-events") &&
                             !strncmp(tok, "upto=", 5) && upto < 0) {
                        char *end; long v = strtol(tok + 5, &end, 10);
                        if (*end || v < 1) bad = 1;
                        else upto = v;
                    } else bad = 1;
                }
                free(copy);
            }
            if (bad || ntok < 1 ||
                (!strcmp(cmd, "events-pending") && ntok != 1) ||
                (!strcmp(cmd, "ack-events") && upto < 0) ||
                !(w = uk_input_find(&s, name))) { rc = 2; break; }
            idx = (int)(w - s.win);
            if (!strcmp(cmd, "events-pending")) {
                printf("input_events_pending target=%s pending=%d "
                       "next_seq=%ld acked_seq=%ld\n", name,
                       s.evq_count[idx],
                       s.evq_count[idx] ?
                           s.evq[idx][s.evq_head[idx]].seq : 0,
                       s.evq_acked[idx]);
            } else if (!strcmp(cmd, "ack-events")) {
                if (upto <= s.evq_acked[idx] ||
                    upto > s.evq_drained[idx]) { rc = 2; break; }
                s.evq_acked[idx] = upto;
                printf("input_ack_events target=%s upto=%ld "
                       "acked_seq=%ld pending=%d\n", name, upto,
                       s.evq_acked[idx], s.evq_count[idx]);
            } else {
                int n = s.evq_count[idx], i;
                if (max >= 0 && max < n) n = max;
                for (i = 0; i < n; i++) {
                    int slot = (s.evq_head[idx] + i) % 64;
                    printf("input_event seq=%ld kind=%s %s "
                           "target=%s event_time=%ld\n",
                           s.evq[idx][slot].seq,
                           s.evq[idx][slot].kind,
                           s.evq[idx][slot].detail, name,
                           s.evq[idx][slot].event_time);
                }
                if (!peek && n > 0) {
                    s.evq_drained[idx] =
                        s.evq[idx][(s.evq_head[idx] + n - 1) % 64].seq;
                    s.evq_head[idx] = (s.evq_head[idx] + n) % 64;
                    s.evq_count[idx] -= n;
                    s.events_read += n;
                }
                printf("input_get_events target=%s count=%d "
                       "remaining=%d peek=%d\n", name, n,
                       s.evq_count[idx], peek);
            }
        } else if (!strcmp(cmd, "batch")) {
            char sub[16];
            if (sscanf(line, "%*s %15s", sub) != 1 ||
                (strcmp(sub, "on") && strcmp(sub, "off"))) { rc = 2; break; }
            if (!strcmp(sub, "off")) uk_input_flush_history(&s);
            s.batch = !strcmp(sub, "on");
            printf("input_batch mode=%s\n", sub);
        } else if (!strcmp(cmd, "flush")) {
            uk_input_flush_history(&s);
            printf("input_flush history_size=0\n");
        } else if (!strcmp(cmd, "cancel")) {
            uk_input_flush_history(&s);
            int i, n = 0;
            for (i = 0; i < UK_INPUT_MAX_PTR; i++) if (s.ptr[i].active) {
                char detail[128];
                snprintf(detail, sizeof(detail),
                         "pointer=%d x=%d y=%d action=cancel",
                         s.ptr[i].id, s.ptr[i].x, s.ptr[i].y);
                uk_input_deliver(&s, "touch", detail, s.ptr[i].target);
                uk_input_emit_props(&s, i, 3);
                printf("input_cancel target=%s reason=gesture-cancel "
                       "pointer=%d\n", s.win[s.ptr[i].target].name,
                       s.ptr[i].id);
                s.cancels++; s.ptr[i].active = 0; n++;
            }
            s.touch_target = -1;
            printf("input_cancel_all pointers=%d\n", n);
        } else if (!strcmp(cmd, "grant") || !strcmp(cmd, "revoke")) {
            char sub[32]; int uid, i;
            if (sscanf(line, "%*s %31s %d", sub, &uid) != 2 ||
                strcmp(sub, "inject") || uid < 0) { rc = 2; break; }
            if (!strcmp(cmd, "grant")) {
                if (!uk_input_inject_allowed(&s, uid) &&
                    s.n_grant < 32) s.grant_uid[s.n_grant++] = uid;
            } else { int j = 0;
                for (i = 0; i < s.n_grant; i++)
                    if (s.grant_uid[i] != uid)
                        s.grant_uid[j++] = s.grant_uid[i];
                s.n_grant = j;
            }
            printf("input_%s inject uid=%d\n", cmd, uid);
        } else if (!strcmp(cmd, "inject")) {
            char sub[32], act[16], *u = strstr(line, "uid=");
            int uid = u ? atoi(u + 4) : -1;
            if (sscanf(line, "%*s %31s", sub) != 1 || uid < 0 ||
                (strcmp(sub, "key") && strcmp(sub, "touch"))) {
                rc = 2; break; }
            printf("selinux_gate op=write identity=u:r:system_server:s0 "
                   "granted=1 mode=allow-only\n");
            if (!uk_input_inject_allowed(&s, uid)) {
                printf("input_inject_reject kind=%s uid=%d "
                       "reason=no-inject-permission\n", sub, uid);
                s.inject_rejected++;
            } else if (!strcmp(sub, "key")) {
                int code;
                if (sscanf(line, "%*s %*s %d %15s", &code, act) != 2 ||
                    (strcmp(act, "down") && strcmp(act, "up"))) {
                    rc = 2; break; }
                printf("input_inject kind=key uid=%d "
                       "permission=inject-events\n", uid);
                s.injected++; uk_input_key_event(&s, code, act);
            } else {
                int x, y;
                if (sscanf(line, "%*s %*s %d %d %15s", &x, &y, act) != 3 ||
                    (strcmp(act, "down") && strcmp(act, "move") &&
                     strcmp(act, "up"))) { rc = 2; break; }
                printf("input_inject kind=touch uid=%d "
                       "permission=inject-events\n", uid);
                s.injected++;
                { uk_input_props pr;
                  if (uk_input_parse_props(line, &pr) ||
                      uk_input_range_check(&s, &pr, 99, !strcmp(act, "down")) ||
                      (pr.has_time && pr.time < s.last_time)) {
                      rc = 2; break; }
                  if (pr.has_time) s.last_time = pr.time;
                  uk_input_pointer_event(&s, 99, x, y, act, 0, &pr); }
            }
        } else rc = 2;
    }
    if (rc) printf("input_invalid reason=script\n");
    else { int li, listeners_alive = 0, queued_total = 0;
        int overlays_total = 0;
        for (li = 0; li < s.n_listener; li++)
            if (s.listener[li].alive) listeners_alive++;
        for (li = 0; li < s.n_device; li++)
            if (s.device[li].alive)
                overlays_total += s.device[li].n_overlay;
        for (li = 0; li < s.n; li++)
            if (s.win[li].alive) queued_total += s.evq_count[li];
        printf("input_summary windows=%d dispatched=%d dropped=%d "
                "intercepted=%d anr=%d cancels=%d focused=%s "
                "pointers_active=%d injected=%d inject_rejected=%d "
                "obscured=%d split_retargeted=%d pointer_props=%d "
                "batched=%d history=%d axis_events=%d batch=%s ranges=%d "
                "devices=%d filtered=%d listeners=%d "
                "listener_events=%d vibrate_events=%d "
                "vibrate_cancelled=%d layouts=%d layout_keys=%d "
                "keychars=%d dead_composed=%d keys_held=%d "
                "key_long_presses=%d key_repeats=%d "
                "queued=%d events_read=%d queue_dropped=%d "
                "overlays=%d associations=%d\n",
                s.n, s.dispatched, s.dropped, s.intercepted, s.anr,
                s.cancels, s.focused >= 0 ? s.win[s.focused].name : "none",
                uk_input_ptr_count(&s), s.injected, s.inject_rejected,
                s.obscured, s.split_retargeted, s.pointer_props,
                s.batched, s.history_flushed, s.axis_events,
                s.batch ? "on" : "off", s.n_range,
                uk_input_device_count(&s), s.filtered,
                listeners_alive, s.listener_events,
                s.vibrate_events, s.vibrate_cancelled,
                uk_input_layout_count(&s), s.n_keymap,
                s.keychars, s.dead_composed,
                uk_input_held_count(&s), s.key_long_presses,
                s.key_repeats,
queued_total, s.events_read, s.queue_dropped,
                overlays_total, uk_input_assoc_count(&s));
    }
    free(buf); return rc;
}
#endif

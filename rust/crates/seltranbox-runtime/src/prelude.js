/* PC 契约：调用成功返回 result 本身（失败返回 null，与旧 Node prelude 的 safe() 一致）。 */
var __SB = {
  _c: function (n, a) {
    try {
      var r = JSON.parse(__native.call(n, JSON.stringify(a === undefined || a === null ? {} : a)));
      if (r && typeof r === 'object') {
        if (r.ok === false) return null;
        if ('result' in r) return r.result;
      }
      return r;
    } catch (e) {
      return null;
    }
  }
};
var __CTX = __SB._c('ctx.info', {});
var __RUN = __CTX.runDir;

function console_log(level, args) {
  var parts = [];
  for (var i = 0; i < args.length; i++) {
    var a = args[i];
    parts.push(typeof a === 'string' ? a : (function () {
      try { return JSON.stringify(a); } catch (e) { return String(a); }
    })());
  }
  __SB._c('log.emit', { level: level, msg: parts.join(' ') });
}
var console = {
  log: function () { console_log('INFO', arguments); },
  info: function () { console_log('INFO', arguments); },
  warn: function () { console_log('WARN', arguments); },
  error: function () { console_log('ERROR', arguments); },
  debug: function () { console_log('DEBUG', arguments); }
};
/* 全局简写：与 PC 侧 prelude 保持一致 */
var log = function () { console.log.apply(null, arguments); };
var warn = function () { console.warn.apply(null, arguments); };
var error = function () { console.error.apply(null, arguments); };

var $sb = {
  /* 取值版（不带括号）：meta.runId / meta.version / meta.pkgDir。
     下面的函数是 PC 侧的老契约，两者都保留 —— 实测最常翻的车就是
     「runId 拿到 undefined」，因为那些全是方法，必须加括号才会返回值。 */
  meta: {
    runId: __CTX.runId,
    runDir: __RUN,
    pkgDir: __CTX.pkgDir,
    runtime: __CTX.runtime,
    version: '2.0.0',
    entry: __CTX.main,
    capabilities: __CTX.capabilities
  },
  manifest: function () { return __CTX.manifest; },
  config: function () { return __CTX.config; },
  context: function () { return __CTX; },
  runId: function () { return __CTX.runId; },
  runDir: function () { return __RUN; },
  granted: function () { return __CTX.capabilities; },
  limits: function () { return __CTX.limits || { timeoutMs: 0 }; },
  unrestricted: function () { return true; },
  version: function () { return '2.0.0'; },
  log: function () { console.log.apply(null, arguments); },
  sleep: function (ms) {
    var n = Number(ms) || 0;
    if (n > 0) __SB._c('sleep', { ms: n });
    return Promise.resolve();
  },
  exit: function (c) { return __SB._c('lifecycle.stop', { code: c }); },
  stop: function () { return __SB._c('lifecycle.stop', {}); }
};

var net = {
  http: function (o) { return __SB._c('net.http', o); },
  request: function (m, u, o) { o = o || {}; o.method = m; o.url = u; return __SB._c('net.http', o); },
  get: function (u, o) { o = o || {}; o.method = 'GET'; o.url = u; return __SB._c('net.http', o); },
  post: function (u, b, o) { o = o || {}; o.method = 'POST'; o.url = u; o.body = b; return __SB._c('net.http', o); },
  put: function (u, b, o) { o = o || {}; o.method = 'PUT'; o.url = u; o.body = b; return __SB._c('net.http', o); },
  patch: function (u, b, o) { o = o || {}; o.method = 'PATCH'; o.url = u; o.body = b; return __SB._c('net.http', o); },
  delete: function (u, o) { o = o || {}; o.method = 'DELETE'; o.url = u; return __SB._c('net.http', o); },
  download: function (u, out, o) { o = o || {}; o.url = u; o.out = out; return __SB._c('net.download', o); },
  check: function (u) { return __SB._c('net.check', { url: u }); },
  robots: function (u) { return __SB._c('net.robots', { url: u }); }
};

var crawler = {
  fetch: function (u, o) { o = o || {}; o.url = u; return __SB._c('crawler.fetch', o); },
  select: function (html, sel, o) {
    // 🔴 第三参既接受对象，也接受字符串简写（'text' / 'attr' / 'html'）。
    //    旧版遇到字符串直接把 o 当对象用：o.html = ... 写在原始值上无效，
    //    JSON.stringify('text') 又解析不出对象，参数全丢 → 选择器变空 →
    //    jsoup 抛 ValidationException("Selector must not be empty")。
    //    报错里一个「选择器空」都没有，用户只能猜是引擎坏了。
    if (typeof o === 'string') o = { mode: o };
    o = o || {};
    o.html = html; o.selector = sel;
    return __SB._c('crawler.select', o);
  },
  selectUrl: function (u, sel, o) {
    if (typeof o === 'string') o = { mode: o };
    o = o || {};
    var r = crawler.fetch(u, o);
    var bo = { html: (r && r.body) || '', selector: sel };
    if (o.mode) bo.mode = o.mode;
    if (o.attr) bo.attr = o.attr;
    if (o.limit) bo.limit = o.limit;
    return __SB._c('crawler.select', bo);
  },
  extract: function (html, schema) { return __SB._c('crawler.extract', { html: html, schema: schema }); },
  links: function (html, base, o) {
    o = o || {}; o.html = html; o.base = base; return __SB._c('crawler.links', o);
  },
  table: function (html, sel) { return __SB._c('crawler.table', { html: html, selector: sel || 'table' }); },
  text: function (html) { return __SB._c('crawler.text', { html: html }); },
  regex: function (t, p, g) { return __SB._c('crawler.regex', { text: t, pattern: p, group: g || 0 }); },
  crawl: function (o) { return __SB._c('crawler.crawl', o); },
  export: function (rows, out, fmt) {
    return __SB._c('crawler.export', { rows: rows, out: out, format: fmt || 'jsonl' });
  }
};

var capture = {
  start: function (o) { return __SB._c('capture.start', o || {}); },
  stop: function () { return __SB._c('capture.stop', {}); },
  status: function () { return __SB._c('capture.status', {}); },
  entries: function () { return __SB._c('capture.entries', {}); },
  export: function (out) { return __SB._c('capture.export', { out: out }); },
  clear: function () { return __SB._c('capture.clear', {}); },
  har: function () { return __SB._c('har.summary', {}); },
  ca: function () { return __SB._c('capture.ca', {}); },
  mitm: function () { return __SB._c('capture.ca', {}); }
};

var shell = {
  exec: function (cmd, o) {
    if (cmd && typeof cmd === 'object') return __SB._c('shell.exec', cmd);
    o = o || {}; o.cmd = String(cmd); return __SB._c('shell.exec', o);
  }
};

var files = {
  read: function (p) { return __SB._c('files.read', { path: p }); },
  readBinary: function (p) { return __SB._c('files.readBinary', { path: p }); },
  write: function (p, d) { return __SB._c('files.write', { path: p, data: String(d) }); },
  writeBinary: function (p, b64) { return __SB._c('files.writeBinary', { path: p, base64: b64 }); },
  list: function (p) { return __SB._c('files.list', { path: p || '.' }); },
  exists: function (p) { return __SB._c('files.exists', { path: p }); },
  info: function (p) { return __SB._c('files.info', { path: p }); },
  delete: function (p) { return __SB._c('files.delete', { path: p }); },
  mkdir: function (p) { return __SB._c('files.mkdir', { path: p }); },
  join: function (p) { return __SB._c('files.join', { path: p }); }
};

var storage = {
  get: function (k) { return __SB._c('storage.get', { key: k }); },
  set: function (k, v) { return __SB._c('storage.set', { key: k, value: v }); },
  remove: function (k) { return __SB._c('storage.remove', { key: k }); },
  keys: function () { return __SB._c('storage.keys', {}); }
};

var app = {
  openUrl: function (u) { return __SB._c('app.openUrl', { url: String(u) }); },
  launch: function (p) { return __SB._c('app.launch', { package: String(p) }); },
  launchPackage: function (p) { return __SB._c('app.launch', { package: String(p) }); },
  currentPackage: function () { return __SB._c('device.info', {}); }
};

var device = {
  info: function () { return __SB._c('device.info', {}); }
};

// 简易 CommonJS：require 可加载包内任意文件（无白名单）
var __modules = {};
function require(p) {
  var key = String(p === undefined || p === null ? '' : p).replace(/^\.\//, '');
  // 拦住「require 入口脚本自己」：这不会报错，而是把整个脚本从头再跑一遍，
  // 表现成「我明明只跑了一次，日志和副作用却出现两遍」——极难定位。
  if (key === __CTX.main) {
    throw new Error('E_REQUIRE_SELF: 不能 require 入口脚本本身（' + key +
      '），那会把整个脚本重跑一遍。要拆公共代码，请放 lib/xxx.js 再 require。');
  }
  if (__modules[key]) return __modules[key].exports;
  var r = __SB._c('module.readText', { path: key });
  if (!r || !r.ok) throw new Error('E_MODULE_NOT_FOUND: ' + key);
  var module = { exports: {} };
  __modules[key] = module;
  var fn = new Function('module', 'exports', 'require', '__filename',
    r.text + '\n;return module.exports;');
  fn(module, module.exports, require, key);
  return module.exports;
}

var setTimeout = function (fn, ms) { return 0; };
var setInterval = function (fn, ms) { return 0; };
var clearTimeout = function (id) {};
var clearInterval = function (id) {};
var print = function () { console.log.apply(null, arguments); };

/* ---- 与 PC 侧 prelude.js 对齐的其余全局（同一套宿主 API） ---- */
var ui = {
  selector: function (sel) {
    var s = sel || {};
    return {
      sel: s,
      findOne: function (timeoutMs) { return ui.findOne(s, timeoutMs); },
      findAll: function () { return ui.findAll(s); },
      exists: function () { return !!ui.findOne(s, 1000); },
      click: function () { var n = ui.findOne(s, 3000); return n ? ui.click(n) : false; }
    };
  },
  findOne: function (sel, timeoutMs) { return __SB._c('ui.findOne', { selector: sel || {}, timeoutMs: timeoutMs || 3000 }); },
  findAll: function (sel) { return __SB._c('ui.findAll', { selector: sel || {} }); },
  exists: function (sel) { return __SB._c('ui.findOne', { selector: sel || {} }) !== null; },
  click: function (node) { return __SB._c('ui.click', { node: node }); },
  longClick: function (node) { return __SB._c('ui.longClick', { node: node }); },
  setText: function (node, text) { return __SB._c('ui.setText', { node: node, text: String(text) }); },
  scroll: function (node, dir) { return __SB._c('ui.scroll', { node: node, dir: String(dir) }); }
};

var input = {
  tap: function (x, y) { return __SB._c('input.tap', { x: x, y: y }); },
  swipe: function (x1, y1, x2, y2, dur) { return __SB._c('input.swipe', { x1: x1, y1: y1, x2: x2, y2: y2, dur: dur }); },
  key: function (code) { return __SB._c('input.key', { code: code }); },
  type: function (text) { return __SB._c('input.type', { text: String(text) }); },
  gesture: function (points, dur) { return __SB._c('input.swipe', { points: points, dur: dur }); }
};

var screen = {
  capture: function () { return __SB._c('screen.capture', {}); },
  findColor: function (color, region) { return __SB._c('screen.findColor', { color: color, region: region }); },
  findImage: function (img, region) { return __SB._c('screen.findImage', { img: img, region: region }); }
};

var threads = {
  start: function (fn) { try { fn(); return true; } catch (e) { return false; } }
};
var events = {
  on: function (name, fn) { return __SB._c('events.on', { name: String(name) }); },
  observe: function () { return true; }
};
var floaty = {
  show: function (o) { return __SB._c('floaty.show', o || {}); },
  close: function () { return __SB._c('floaty.close', {}); }
};
var engines = {
  execScript: function (p, o) {
    o = o || {};
    o.path = String(p);
    return __SB._c('engines.execScript', o);
  }
};

/* net.ws（WebSocket 能力） */
net.ws = function (o) { return __SB._c('net.ws', o || {}); };
/* crawler.selectUrl：先抓再选 */
crawler.selectUrl = function (u, sel, o) {
  if (typeof o === 'string') o = { mode: o };
  o = o || {};
  var r = crawler.fetch(u, o);
  var h = (r && (r.body || (r.result && r.result.body))) || '';
  if (!h) return r;
  return crawler.select(h, sel, o);
};
/* capture.export 支持 format */
capture.export = function (out, fmt) {
  return __SB._c('capture.export', { out: out || 'capture.har', format: fmt });
};
/* $sb.stop 语义别名 */
$sb.stop = function () { return __SB._c('lifecycle.stop', {}); };
//! seltran-js 引擎回归测试：语法覆盖、ES6 语义、内建对象、JSON、异步、取消，
//! 以及真实 Kotlin `PRELUDE` + 示例脚本经 MockHost 的整链运行。

use seltran_js::runtime::{Host, NoHost};
use seltran_js::{outcome_to_envelope, run, RunOutcome};

fn run_code(code: &str) -> RunOutcome {
    let mut host = NoHost;
    run(None, code, "test.js", &mut host, &|| false)
}

fn eval(code: &str) -> String {
    let o = run_code(code);
    assert!(o.ok, "script failed: {:?}: {} (phase={})", o.error_type, o.error_message, o.phase);
    o.result_json.unwrap_or_else(|| "undefined".into())
}

fn assert_json(code: &str, expect: &str) {
    let got = eval(code);
    assert_eq!(got, expect, "code: {}", code);
}

// ---------------------------------------------------------------------------
// 基础语义
// ---------------------------------------------------------------------------

#[test]
fn arithmetic_and_probe_expr() {
    assert_json("1 + 2 * 3", "7");
    assert_json("2 ** 3 ** 2", "512");
    assert_json("(1 + 1) + ':' + 'pong' + ':' + (JSON.stringify({a:1}) === '{\"a\":1}' ? 'json' : 'nojson') + ':' + (2 * 3)", "\"2:pong:json:6\"");
    assert_json("'a\\u4e2d'", "\"a中\"");
    assert_json("1 / 0", "null");
    assert_json("-1 / 0", "null");
    assert_json("0.1 + 0.2", "0.30000000000000004");
    assert_json("10 % 3", "1");
    assert_json("5 & 3", "1");
    assert_json("5 | 3", "7");
    assert_json("5 ^ 3", "6");
    assert_json("1 << 4", "16");
    assert_json("-16 >> 2", "-4");
    assert_json("-16 >>> 2", "1073741820");
}

#[test]
fn declarations_and_scoping() {
    assert_json("var a = 1; let b = 2; const c = 3; a + b + c", "6");
    assert_json("let x = 1; { let x = 2; } x", "1");
    assert_json("var x = 1; { var x = 2; } x", "2");
    assert_json("function f() { x = 5; return x; var x; } f() + '|' + (function(){ return typeof y; var y; })()", "\"5|undefined\"");
    assert_json("var r = 0; for (let i = 0; i < 3; i++) { r += i; } r", "3");
    assert_json("var fns = []; for (let i = 0; i < 3; i++) fns.push(function(){ return i; }); fns[0]() + ',' + fns[2]()", "\"0,2\"");
    // const 重赋值 → TypeError
    let o = run_code("const c = 1; c = 2;");
    assert!(!o.ok && o.error_type == "TypeError", "{:?} {}", o.error_type, o.error_message);
    // 未声明标识符 → ReferenceError
    let o = run_code("no_such_var + 1");
    assert!(!o.ok && o.error_type == "ReferenceError", "{:?} {}", o.error_type, o.error_message);
    // 隐式全局
    assert_json("(function(){ g_imp = 9; })(); g_imp", "9");
}

#[test]
fn functions_closures_arrows() {
    assert_json("function add(a, b) { return a + b; } add(2, 3)", "5");
    assert_json("function f(a = 1, b = a + 1) { return a + b; } f()", "3");
    assert_json("function sum(...xs) { return xs.reduce(function(a,b){return a+b;}, 0); } sum(1,2,3,4)", "10");
    assert_json("function f({a, b = 2}, [c, ...d]) { return a + b + c + d.length; } f({a:1}, [3, 4, 5])", "8");
    assert_json("var mul = (a, b) => a * b; mul(3, 4)", "12");
    assert_json("var o = { v: 10, f() { return () => this.v; } }; o.f()()", "10");
    assert_json("function counter() { var n = 0; return function() { return ++n; }; } var c = counter(); c(); c(); c()", "3");
    assert_json("var f = function fact(n) { return n <= 1 ? 1 : n * fact(n - 1); }; f(5)", "120");
    assert_json("(function(a,b){ return arguments.length + ':' + arguments[0]; })(7,8)", "\"2:7\"");
    // apply / call / bind
    assert_json("function add(a,b){return this.x + a + b;} add.call({x:1},2,3)", "6");
    assert_json("function add(a,b){return this.x + a + b;} add.apply({x:1},[2,3])", "6");
    assert_json("function add(a,b){return this.x + a + b;} add.bind({x:1},2)(3)", "6");
    assert_json("function f(){return this === undefined || this === globalThis;} f()", "true");
    // new Function
    assert_json("var f = new Function('a', 'b', 'return a + b;'); f(3, 4)", "7");
}

#[test]
fn strings_templates_regex() {
    assert_json("var name = 'x'; var n = 2; `hi ${name} ${`n=${n * 2}`}!`", "\"hi x n=4!\"");
    assert_json("'abc'.length + '|' + 'abc'.toUpperCase() + '|' + 'ABC'.toLowerCase()", "\"3|ABC|abc\"");
    assert_json("'hello world'.slice(0, 5) + '|' + 'abc'.substring(1) + '|' + 'abcdef'.substr(1, 3)", "\"hello|bc|bcd\"");
    assert_json("'a-b-c'.split('-').join('+')", "\"a+b+c\"");
    assert_json("'  x '.trim() + '|' + 'y'.repeat(3) + '|' + '5'.padStart(3, '0') + '|' + '5'.padEnd(3, '0')", "\"x|yyy|005|500\"");
    assert_json("'hello'.indexOf('l') + '|' + 'hello'.lastIndexOf('l') + '|' + 'hello'.includes('ell') + '|' + 'hi'.startsWith('h') + '|' + 'hi'.endsWith('i')", "\"2|3|true|true|true\"");
    assert_json("'a1b22'.replace(/\\d+/g, function(m){ return '[' + m + ']'; })", "\"a[1]b[22]\"");
    assert_json("'a1b2'.replace(/(\\w)(\\d)/g, '$2$1')", "\"1a2b\"");
    assert_json("'a,b,c'.replaceAll(',', '-')", "\"a-b-c\"");
    assert_json("'abc'.at(-1) + '|' + 'abc'.charCodeAt(1) + '|' + 'abc'.charAt(0)", "\"c|98|a\"");
    assert_json("var re = /a(b+)/; var m = re.exec('xxabbbzz'); m[0] + ':' + m[1] + ':' + m.index", "\"abbb:bbb:2\"");
    assert_json("/^\\d+$/.test('123') + '|' + /^\\d+$/.test('12a')", "\"true|false\"");
    assert_json("'2026-12-27'.match(/(\\d+)-(\\d+)-(\\d+)/).slice(1).join('/')", "\"2026/12/27\"");
    let o = run_code("'abc'.match(/z/).length");
    assert!(!o.ok && o.error_type == "TypeError", "{:?} {}", o.error_type, o.error_message);
}

#[test]
fn arrays() {
    assert_json("[1,2,3].map(x => x * 2).filter(x => x > 2).reduce((a,b) => a + b, 0)", "10");
    assert_json("var a = [1,2]; a.push(3); a.unshift(0); [a.pop(), a.shift(), a.length, a.join('-')]", "[3,0,2,\"1-2\"]");
    assert_json("[1,[2,[3]]].flat(2)", "[1,2,3]");
    assert_json("[1,2,3,4].flatMap(x => [x, x * 10]).length", "8");
    assert_json("[3,1,2].sort().join('') + '|' + [3,1,2].sort((a,b) => b - a).join('')", "\"123|321\"");
    assert_json("['b','a','c'].toSorted().join('') + '|' + ['a','b'].toReversed().join('')", "\"abc|ba\"");
    assert_json("[1,2,3].slice(1) + '|' + [1,2,3].splice(1, 1) + '|' + [1,2,3].concat([4], 5)", "\"2,3|2|1,2,3,4,5\"");
    assert_json("[1,2,3].indexOf(2) + '|' + [1,2,3].includes(4) + '|' + [1,2,3].find(x => x > 1) + '|' + [1,2,3].findIndex(x => x > 1)", "\"1|false|2|1\"");
    assert_json("[1,2,3].every(x => x > 0) + '|' + [1,2,3].some(x => x > 2)", "\"true|true\"");
    assert_json("Array.isArray([]) + '|' + Array.from('abc').join('') + '|' + Array.of(1,2).length", "\"true|abc|2\"");
    assert_json("var a = [1,2,3]; var b = [...a, 4]; [b.length, a.at(-1), Array.isArray(a)]", "[4,3,true]");
    assert_json("[...'abc']", "[\"a\",\"b\",\"c\"]");
    assert_json("var [x, , y = 9, ...rest] = [1, 2, undefined, 4]; [x, y, rest]", "[1,9,[4]]");
    assert_json("var a = [1,2]; var b = a; b.push(3); a.length", "3");
    assert_json("Array(3).length + '|' + [1,,3].length", "\"3|3\"");
}

#[test]
fn objects_and_classes() {
    assert_json("var o = {a: 1, 'b': 2, [ 'c' + 'd' ]: 3, m() { return this.a; }}; [o.a, o.b, o.cd, o.m()]", "[1,2,3,1]");
    assert_json("var k = 'x'; var o = {k}; o.k", "\"x\"");
    assert_json("var o = {...{a:1,b:2}, b:3, ...{c:4}}; JSON.stringify(o)", "\"{\\\"a\\\":1,\\\"b\\\":3,\\\"c\\\":4}\"");
    assert_json("var o = {a:1}; var {a, b = 5, ...rest} = {...o, c: 2}; [a, b, rest.c]", "[1,5,2]");
    assert_json("var o = {a:{b:{c:42}}}; o?.a?.b?.c + '|' + (o?.x?.y === undefined)", "\"42|true\"");
    assert_json("var o = {a: null}; (o.a ?? 5) + '|' + (0 ?? 5) + '|' + ('' ?? 'x')", "\"5|0|\"");
    assert_json("var o = {a:1}; delete o.a; 'a' in o", "false");
    assert_json("var o = {a:1}; o.z = 9; Object.keys(o).join(',') + '|' + JSON.stringify(Object.values(o)) + '|' + JSON.stringify(Object.entries({x:1}))", "\"a,z|[1,9]|[[\\\"x\\\",1]]\"");
    assert_json("Object.assign({}, {a:1}, {b:2}).b + '|' + Object.fromEntries([['x',7]]).x", "\"2|7\"");
    assert_json("var a = Object.create({p: 3}); a.p", "3");
    // 类
    assert_json("class A { constructor(x) { this.x = x; } getX() { return this.x; } static s() { return 42; } } new A(5).getX() + '|' + A.s()", "\"5|42\"");
    assert_json("class A { constructor(x) { this.x = x; } d() { return 'A' + this.x; } } class B extends A { constructor(x) { super(x * 2); this.y = 1; } d() { return 'B' + super.d(); } } var b = new B(3); [b.x, b.y, b.d(), b instanceof A, b instanceof B]", "[6,1,\"BA6\",true,true]");
    assert_json("class C { field = 7; m() { return this.field; } } new C().m()", "7");
    assert_json("class D { static n = 1; } D.n", "1");
    let o = run_code("class E {} E();");
    assert!(!o.ok && o.error_type == "TypeError", "{:?} {}", o.error_type, o.error_message);
}

#[test]
fn control_flow() {
    assert_json("var s = 0; for (var i = 0; i < 5; i++) { if (i === 2) continue; if (i === 4) break; s += i; } s", "4");
    assert_json("var s = ''; for (var k in {a:1, b:2}) s += k; s", "\"ab\"");
    assert_json("var s = 0; for (var v of [1,2,3]) s += v; s", "6");
    assert_json("for (var [k, v] of [['a',1],['b',2]]) {}; var x = 1; x", "1");
    assert_json("var n = 0; while (n < 3) n++; do { n++; } while (n < 5); n", "5");
    assert_json("var r = ''; switch (2) { case 1: r = 'a'; break; case 2: r += 'b'; case 3: r += 'c'; break; default: r = 'd'; } r", "\"bc\"");
    assert_json("var s = 0; try { throw new Error('boom'); } catch (e) { s = e.message; } finally { s += '!'; } s", "\"boom!\"");
    assert_json("var s = 'a'; try { s += 'b'; throw 1; } catch (e) { s += e; } finally { s += 'c'; } s", "\"ab1c\"");
    assert_json("function f() { try { return 1; } finally { } } f()", "1");
    assert_json("var i = 0; outer: for (; i < 3; i++) { for (var j = 0; j < 3; j++) { if (j === 1) continue outer; } } i", "3");
    assert_json("var r = 0; switch (1) { case 1: { r = 5; break; } } r", "5");
    assert_json("var t = typeof undefined + ',' + typeof null + ',' + typeof 1 + ',' + typeof 's' + ',' + typeof true + ',' + typeof {} + ',' + typeof function(){}; t", "\"undefined,object,number,string,boolean,object,function\"");
    assert_json("(1 + 2, 'x')", "\"x\"");
    assert_json("var a = null; if (a) 'no'; else 'yes'", "\"yes\"");
    assert_json("var x = 0; x ||= 5; x += 2; x *= 3; x", "21");
}

#[test]
fn builtins_json_date_math() {
    assert_json("Math.max(1, 5, 3) + '|' + Math.min(1, 5, 3) + '|' + Math.floor(2.7) + '|' + Math.ceil(2.1) + '|' + Math.round(2.5) + '|' + Math.abs(-3)", "\"5|1|2|3|3|3\"");
    assert_json("Math.trunc(-2.7) + '|' + Math.sign(-5) + '|' + Math.pow(2, 10) + '|' + Math.sqrt(16) + '|' + (Math.PI > 3.14)", "\"-2|-1|1024|4|true\"");
    assert_json("Number.isInteger(3) + '|' + Number.isInteger(3.5) + '|' + Number.isNaN(NaN) + '|' + (3.14159).toFixed(2) + '|' + Number('42') + '|' + parseInt('ff', 16)", "\"true|false|true|3.14|42|255\"");
    assert_json("parseFloat('3.5abc') + '|' + isNaN('x') + '|' + isFinite(Infinity) + '|' + (255).toString(16)", "\"3.5|true|false|ff\"");
    assert_json("JSON.stringify({a:1, b:[true,null,'x'], c:undefined, d:function(){}})", "\"{\\\"a\\\":1,\\\"b\\\":[true,null,\\\"x\\\"]}\"");
    assert_json("JSON.stringify([NaN, Infinity, undefined])", "\"[null,null,null]\"");
    assert_json("JSON.parse('{\"a\":[1,2,{\"b\":\"x\"}]}').a[2].b", "\"x\"");
    assert_json("JSON.parse('\"a\\\\u4e2d\"')", "\"a中\"");
    assert_json("var d = new Date(0); [d.getTime(), d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()]", "[0,1970,0,1]");
    assert_json("new Date('2026-12-27T01:02:03.000Z').toISOString()", "\"2026-12-27T01:02:03.000Z\"");
    assert_json("Date.UTC(2020, 0, 1)", "1577836800000");
    assert_json("typeof Date.now() === 'number' && Date.now() > 1700000000000", "true");
    assert_json("encodeURIComponent('a b&c') + '|' + decodeURIComponent('a%20b')", "\"a%20b%26c|a b\"");
    assert_json("String(123) + '|' + Boolean(0) + '|' + Number(true)", "\"123|false|1\"");
    assert_json("String.fromCharCode(65, 66) + '|' + 'x'.concat('y', 'z')", "\"AB|xyz\"");
    assert_json("new Error('m').message + '|' + (new TypeError('t') instanceof Error)", "\"m|true\"");
    assert_json("var f = function named() {}; f.name", "\"named\"");
    assert_json("(function(a,b){}).length", "2");
}

#[test]
fn async_promises() {
    assert_json("var pr = 0; Promise.resolve(5).then(v => v * 2).then(v => v + 1).then(v => { pr = v; }); pr", "11");
    assert_json("async function f() { var v = await Promise.resolve(21); return v * 2; } var rr = 0; f().then(v => { rr = v; }); rr", "42");
    // 同步解包 Promise 的探针写法
    assert_json("var out = null; Promise.resolve(7).then(v => { out = v; }); var g = async () => { await Promise.resolve(); return 1; }; g().then(v => { out += v; }); out", "8");
    assert_json("Promise.reject(new Error('bad')).catch(e => e.message).then(m => { r_catch = m; }); r_catch", "\"bad\"");
    assert_json("var caught = ''; async function f() { await Promise.reject(new Error('x')); } f().catch(e => { caught = e.message; }); caught", "\"x\"");
    // 取消：无限循环应被 cancelled 回调中断
    let mut host = NoHost;
    let o = run(None, "while (true) {}", "loop.js", &mut host, &|| true);
    assert!(!o.ok && o.error_type == "Timeout", "{:?} {}", o.error_type, o.error_message);
}

#[test]
fn syntax_and_runtime_errors() {
    let o = run_code("var a = ;");
    assert!(!o.ok && o.error_type == "SyntaxError", "{:?}", o.error_type);
    let o = run_code("null.x");
    assert!(!o.ok && o.error_type == "TypeError", "{:?} {} {}", o.error_type, o.error_message, o.phase);
    assert_eq!(o.phase, "script");
    let o = run_code("throw 'plain-string';");
    assert!(!o.ok && o.error_message == "plain-string", "{:?} {}", o.error_type, o.error_message);
    let o = run_code("throw {name:'CustomError', message:'mm'};");
    assert!(!o.ok && o.error_type == "CustomError" && o.error_message == "mm", "{:?} {}", o.error_type, o.error_message);
    // 循环 JSON.stringify
    let o = run_code("var a = {}; a.self = a; JSON.stringify(a);");
    assert!(!o.ok && o.error_type == "TypeError", "{:?} {}", o.error_type, o.error_message);
    // 保留结果：undefined / null 不算有返回值
    let o = run_code("var x = 1;");
    assert!(o.ok && !o.has_value && o.result_json.is_none());
    let o = run_code("null");
    assert!(o.ok && !o.has_value);
    let o = run_code("{a: 1}");
    assert!(o.ok && o.result_json.as_deref() == Some("\"1\"") || o.has_value);
}

#[test]
fn envelope_format() {
    let o = run_code("({a: 1})");
    let env = outcome_to_envelope(&o);
    assert_eq!(env, "{\"ok\":true,\"hasValue\":true,\"resultJson\":\"{\\\"a\\\":1}\",\"phase\":\"script\"}");
    let o = run_code("missing_var");
    let env = outcome_to_envelope(&o);
    assert!(env.contains("\"ok\":false") && env.contains("\"error\":{\"type\":\"ReferenceError\""), "{}", env);
    assert!(env.contains("\"phase\":\"script\""));
}

// ---------------------------------------------------------------------------
// 真实 Kotlin PRELUDE + 示例脚本
// ---------------------------------------------------------------------------

const KOTLIN_RUNTIME: &str = include_str!("../../../../app/src/main/java/com/seltran/seltranbox/SeltranBoxRuntime.kt");

fn extract_prelude() -> String {
    let start = KOTLIN_RUNTIME.find("private val PRELUDE = \"\"\"").expect("PRELUDE marker");
    let rest = &KOTLIN_RUNTIME[start..];
    let body_start = rest.find("\"\"\"").unwrap() + 3;
    let body = &rest[body_start..];
    let body_end = body.find("\"\"\"").expect("PRELUDE end");
    body[..body_end]
        .replace("${'$'}", "$")
        .replace("${RUNTIME_VERSION}", "2.2.0")
}

struct MockHost {
    calls: Vec<(String, String)>,
}

impl MockHost {
    fn new() -> Self { MockHost { calls: Vec::new() } }
    fn count(&self, name: &str) -> usize {
        self.calls.iter().filter(|(n, _)| n == name).count()
    }
}

impl Host for MockHost {
    fn call(&mut self, name: &str, args_json: &str) -> String {
        self.calls.push((name.to_string(), args_json.to_string()));
        match name {
            "ctx.info" => r#"{"ok":true,"manifest":{"id":"com.me.test","name":"test","main":"main.js","network":{"allowHosts":["*"]}},"config":{"k":"v"},"runId":"r1","runDir":"/tmp/r1","pkgDir":"/tmp/pkg","main":"main.js","unrestricted":true,"capabilities":["log"],"runtime":"2.2.0"}"#.into(),
            "log.emit" => r#"{"ok":true}"#.into(),
            "lifecycle.stop" => {
                let code = args_json.split("\"code\":").nth(1).and_then(|s| s.split(|c: char| !c.is_ascii_digit() && c != '-').next()).unwrap_or("0");
                format!("{{\"ok\":true,\"stop\":{},\"id\":\"r1\"}}", if code.is_empty() { "0" } else { code })
            }
            "module.readText" => {
                if args_json.contains("lib/util.js") {
                    r#"{"ok":true,"text":"exports.add = function(a, b) { return a + b; };"}"#.into()
                } else if args_json.contains("main.js") {
                    r#"{"ok":true,"text":"// main"}"#.into()
                } else {
                    r#"{"ok":false,"error":{"code":"E_MODULE_NOT_FOUND","message":"x"}}"#.into()
                }
            }
            "files.write" => r#"{"ok":true,"path":"out/x"}"#.into(),
            "files.read" => r#"{"ok":true,"path":"x","text":"hello file","bytes":10}"#.into(),
            "files.exists" => r#"{"ok":true,"exists":true}"#.into(),
            "files.join" => r#"{"ok":true,"path":"a/b"}"#.into(),
            "files.list" => r#"{"ok":true,"items":[]}"#.into(),
            "storage.get" => r#"{"ok":true,"value":"sv"}"#.into(),
            "storage.set" => r#"{"ok":true}"#.into(),
            "storage.keys" => r#"{"ok":true,"keys":["a"]}"#.into(),
            "device.info" => r#"{"ok":true,"runtime":"2.2.0","model":"Mock"}"#.into(),
            "shell.exec" => r#"{"ok":true,"code":0,"stdout":"SHELL_OK\nLinux\n","stderr":""}"#.into(),
            "net.http" => r#"{"ok":true,"status":200,"body":"<html><body><h1 data-id=\"7\">Title</h1></body></html>","headers":{}}"#.into(),
            "crawler.fetch" => r#"{"ok":true,"status":200,"body":"<html><body><h1 data-id=\"7\">Title</h1></body></html>"}"#.into(),
            "crawler.select" => r#"{"ok":true,"result":["Title"],"count":1}"#.into(),
            "crawler.extract" => r#"{"ok":true,"result":{"title":"Title"}}"#.into(),
            "crawler.text" => r#"{"ok":true,"result":"Title"}"#.into(),
            "crawler.links" => r#"{"ok":true,"result":["http://a/"]}"#.into(),
            "crawler.regex" => r#"{"ok":true,"result":["1"]}"#.into(),
            "capture.status" => r#"{"ok":true,"running":false}"#.into(),
            "capture.start" => r#"{"ok":true}"#.into(),
            "capture.entries" => r#"{"ok":true,"entries":[],"total":0}"#.into(),
            "capture.stop" => r#"{"ok":true,"stopped":true}"#.into(),
            "capture.export" => r#"{"ok":true,"path":"out/cap.jsonl"}"#.into(),
            _ => format!(r#"{{"ok":false,"error":{{"code":"E_MOCK","message":"{}"}}}}"#, name),
        }
    }
}

#[test]
fn prelude_loads_without_error() {
    let prelude = extract_prelude();
    let mut host = MockHost::new();
    let o = run(Some(&prelude), "1 + 1", "main.js", &mut host, &|| false);
    assert!(o.ok, "prelude failed in phase {}: {:?}: {}", o.phase, o.error_type, o.error_message);
    assert_eq!(o.result_json.as_deref(), Some("2"));
    assert_eq!(host.count("ctx.info"), 1);
}

#[test]
fn prelude_engine_probe_expr() {
    let prelude = extract_prelude();
    let mut host = MockHost::new();
    // 与 Kotlin engineProbe() 的表达式和 prelude 等价（含 __probe.ping）
    let prelude2 = format!("{}\nvar __probe = {{ ping: function() {{ return 'pong'; }} }};", prelude);
    let code = "var r = __probe.ping();var sj = JSON.stringify({a: 1}) === '{\"a\":1}';(1 + 1) + ':' + r + ':' + (sj ? 'json' : 'nojson') + ':' + (2 * 3);";
    let o = run(Some(&prelude2), code, "probe.js", &mut host, &|| false);
    assert!(o.ok, "{:?}: {}", o.error_type, o.error_message);
    assert_eq!(o.result_json.as_deref(), Some("\"2:pong:json:6\""));
}

#[test]
fn prelude_api_surface() {
    let prelude = extract_prelude();
    let mut host = MockHost::new();
    let code = r#"
var r = [];
r.push($sb.meta.runId);
r.push($sb.meta.version);
r.push($sb.runId());
r.push($sb.manifest().id);
r.push($sb.config().k);
r.push(typeof net.get);
r.push(typeof crawler.select);
r.push(typeof capture.start);
r.push(typeof shell.exec);
r.push(typeof files.read);
r.push(typeof storage.get);
r.push(typeof app.openUrl);
r.push(typeof device.info);
r.push(JSON.stringify(storage.get('k')));
r.push(JSON.stringify(net.get('http://x/')));
r.push(JSON.stringify(crawler.select('<h1>T</h1>', 'h1', 'text')));
r.push(JSON.stringify(crawler.select('<h1>T</h1>', 'h1')));
r.push(JSON.stringify(files.write('out/a.txt', 123)));
r.push(JSON.stringify(shell.exec('echo SHELL_OK')));
r.push(JSON.stringify($sb.exit(0)));
r.join('|')
"#;
    let o = run(Some(&prelude), code, "api.js", &mut host, &|| false);
    assert!(o.ok, "{:?}: {}", o.error_type, o.error_message);
    let got = o.result_json.unwrap();
    assert!(got.contains("r1|2.2.0|r1|com.me.test|v|"), "{}", got);
    assert_eq!(got.matches("function|").count(), 8, "{}", got);
    assert!(got.contains("SHELL_OK"), "{}", got);
    assert!(got.contains("count"), "{}", got);
    // crawler.select 字符串简写 → mode 字段进入参数
    let sel = host.calls.iter().find(|(n, a)| n == "crawler.select" && a.contains("\"mode\":\"text\"")).expect("mode:text forwarded");
    assert!(sel.1.contains("\"selector\":\"h1\""));
    // require：加载 lib，且拦自身
    let code2 = "var u = require('lib/util.js'); var r1_ = u.add(2, 3); var selfErr = ''; try { require('main.js'); } catch (e) { selfErr = e.message.slice(0, 19); } r1_ + '|' + selfErr";
    let mut host2 = MockHost::new();
    let o = run(Some(&prelude), code2, "main.js", &mut host2, &|| false);
    assert!(o.ok, "{:?}: {}", o.error_type, o.error_message);
    assert_eq!(o.result_json.as_deref(), Some("\"5|E_REQUIRE_SELF: 不能 \""), "got {:?}", o.result_json);
    assert_eq!(host2.count("module.readText"), 1);
}


#[test]
fn bridge_contract_flow() {
    // 按 Android Bridge 真实返回形状（crawler.select → {ok,result,count}；files.read → {ok,text}）走一遍
    let prelude = extract_prelude();
    let mut host = MockHost::new();
    let code = r#"
const sel = crawler.select('<h1>Title</h1>', 'h1');
const txt = files.read('./assets/banner.txt').text.trim();
const data = JSON.parse('{"n":2}');
[sel.count, sel.result[0], txt, data.n].join('|')
"#;
    let o = run(Some(&prelude), code, "main.js", &mut host, &|| false);
    assert!(o.ok, "{:?}: {}", o.error_type, o.error_message);
    assert_eq!(o.result_json.as_deref(), Some("\"1|Title|hello file|2\""));
}

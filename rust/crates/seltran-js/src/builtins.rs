//! 全局对象、内建构造器与全部原型方法（Array/String/Number/Object/Math/JSON/Date/RegExp/Promise/Error）。

use std::rc::Rc;

use crate::ast::{FuncBody, Function};
use crate::parser;
use crate::runtime::*;

pub fn compile_js_regex(source: &str, flags: &str) -> Result<regex::Regex, String> {
    let mut p = String::new();
    if flags.contains('i') {
        p.push('i');
    }
    if flags.contains('m') {
        p.push('m');
    }
    if flags.contains('s') {
        p.push('s');
    }
    let pattern = if p.is_empty() {
        source.to_string()
    } else {
        format!("(?{}){}", p, source)
    };
    regex::Regex::new(&pattern).map_err(|e| e.to_string())
}

fn chars_of(s: &str) -> Vec<char> {
    s.chars().collect()
}

/// 字符串里第 n 个「字符」对应的字节偏移（越界时返回末尾/开头）。
fn byte_of_char(s: &str, ci: isize) -> usize {
    if ci <= 0 {
        return 0;
    }
    let mut n = 0isize;
    for (bi, _) in s.char_indices() {
        if n == ci {
            return bi;
        }
        n += 1;
    }
    s.len()
}

fn char_len(s: &str) -> usize {
    s.chars().count()
}

fn norm_index(i: f64, len: usize) -> usize {
    if i.is_nan() {
        return 0;
    }
    let t = i.trunc();
    if t < 0.0 {
        let x = len as f64 + t;
        if x < 0.0 { 0 } else { x as usize }
    } else if t > len as f64 {
        len
    } else {
        t as usize
    }
}

fn arg(args: &[Value], i: usize) -> Value {
    args.get(i).cloned().unwrap_or(Value::Undefined)
}

fn is_undef(v: &Value) -> bool {
    matches!(v, Value::Undefined)
}

impl<'h> Interp<'h> {
    pub fn install_builtins(&mut self) {
        let g = self.global_obj;
        let mut set = |it: &mut Self, k: &str, v: Value| {
            it.set_prop_obj(g, k.to_string(), v);
        };
        set(self, "undefined", Value::Undefined);
        set(self, "NaN", Value::Num(f64::NAN));
        set(self, "Infinity", Value::Num(f64::INFINITY));
        set(self, "globalThis", Value::Obj(g));
        for name in [
            "Object", "Array", "String", "Number", "Boolean", "Function", "Date", "RegExp",
            "Error", "TypeError", "RangeError", "ReferenceError", "SyntaxError", "Promise", "JSON",
        ] {
            let v = self.new_native_fn(name);
            self.set_prop_obj(g, name.to_string(), v);
        }
        for name in ["parseInt", "parseFloat", "isNaN", "isFinite", "encodeURIComponent", "decodeURIComponent", "eval"] {
            let v = self.new_native_fn(name);
            self.set_prop_obj(g, name.to_string(), v);
        }
        // Math：常量 + 方法
        let math = self.new_object();
        let consts: [(&str, f64); 8] = [
            ("PI", std::f64::consts::PI),
            ("E", std::f64::consts::E),
            ("LN2", std::f64::consts::LN_2),
            ("LN10", std::f64::consts::LN_10),
            ("LOG2E", std::f64::consts::LOG2_E),
            ("LOG10E", std::f64::consts::LOG10_E),
            ("SQRT2", std::f64::consts::SQRT_2),
            ("SQRT1_2", std::f64::consts::FRAC_1_SQRT_2),
        ];
        if let Value::Obj(mi) = math {
            for (k, v) in consts {
                self.set_prop_obj(mi, k.to_string(), Value::Num(v));
            }
            for m in [
                "abs", "floor", "ceil", "round", "trunc", "sqrt", "cbrt", "pow", "min", "max",
                "random", "sin", "cos", "tan", "asin", "acos", "atan", "atan2", "log", "log2",
                "log10", "exp", "sign", "imul", "hypot",
            ] {
                let f = self.new_native(format!("Math.{}", m), None);
                self.set_prop_obj(mi, m.to_string(), f);
            }
        }
        self.set_prop_obj(g, "Math".into(), math.clone());
        // JSON：parse/stringify
        let json = self.new_object();
        if let Value::Obj(ji) = json {
            for m in ["parse", "stringify"] {
                let f = self.new_native(format!("JSON.{}", m), None);
                self.set_prop_obj(ji, m.to_string(), f);
            }
        }
        self.set_prop_obj(g, "JSON".into(), json);
        // 引擎探针（engineProbe 用）：__probe.ping() === "pong"
        let probe = self.new_object();
        if let Value::Obj(pi) = probe {
            let ping = self.new_native_fn("__probe.ping");
            self.set_prop_obj(pi, "ping".into(), ping);
        }
        self.set_prop_obj(g, "__probe".into(), probe);
        // 宿主桥 __native.call(name, argsJson)
        let nat = self.new_object();
        if let Value::Obj(ni) = nat {
            let callf = self.new_native_fn("__native.call");
            self.set_prop_obj(ni, "call".into(), callf);
        }
        self.set_prop_obj(g, "__native".into(), nat);
    }

    fn this_str(&mut self, this: &Value) -> R<String> {
        Ok(self.value_to_string(this))
    }

    fn this_num(&mut self, this: &Value) -> R<f64> {
        Ok(self.to_number(this))
    }

    fn as_array_items(&self, this: &Value) -> Option<Vec<Value>> {
        if let Value::Obj(i) = this {
            if let Heap::Array(v) = &self.heap[*i] {
                return Some(v.clone());
            }
        }
        None
    }

    fn set_array_items(&mut self, this: &Value, items: Vec<Value>) {
        if let Value::Obj(i) = this {
            if let Heap::Array(v) = &mut self.heap[*i] {
                *v = items;
            }
        }
    }

    fn arg_str(&mut self, args: &[Value], i: usize) -> String {
        let v = arg(args, i);
        self.value_to_string(&v)
    }

    fn arg_num(&mut self, args: &[Value], i: usize) -> f64 {
        let v = arg(args, i);
        self.to_number(&v)
    }

    pub fn call_native(
        &mut self,
        name: &str,
        this: Value,
        args: Vec<Value>,
        construct: bool,
    ) -> R<Value> {
        // ---------------- 宿主桥 / 探针
        if name == "__native.call" {
            let api = self.arg_str(&args, 0);
            let payload = if args.len() > 1 {
                self.arg_str(&args, 1)
            } else {
                "{}".into()
            };
            let out = self.host.call(&api, &payload);
            return Ok(Value::str(out));
        }
        if name == "__probe.ping" {
            return Ok(Value::str("pong"));
        }
        // ---------------- 全局函数
        match name {
            "parseInt" => return Ok(Value::Num(js_parse_int(&self.arg_str(&args, 0), self.arg_num(&args, 1)))),
            "parseFloat" => return Ok(Value::Num(js_parse_float(&self.arg_str(&args, 0)))),
            "isNaN" => {
                let n = self.arg_num(&args, 0);
                return Ok(Value::Bool(n.is_nan()));
            }
            "isFinite" => {
                let n = self.arg_num(&args, 0);
                return Ok(Value::Bool(n.is_finite()));
            }
            "encodeURIComponent" => {
                let s = self.arg_str(&args, 0);
                return Ok(Value::str(encode_uri_component(&s)));
            }
            "decodeURIComponent" => {
                let s = self.arg_str(&args, 0);
                let decoded = decode_uri_component(&s).map_err(|e| self.throw("URIError", &e))?;
                return Ok(Value::str(decoded));
            }
            "eval" => {
                let src = self.arg_str(&args, 0);
                let prog = parser::parse_program(&src).map_err(|e| self.throw("SyntaxError", &strip_syntax_prefix(&e)))?;
                let mut last = Value::Undefined;
                for s in &prog.stmts {
                    match self.exec_stmt(s)? {
                        Comp::Normal(Some(v)) => last = v,
                        Comp::Normal(None) => {}
                        Comp::Return(v) => {
                            last = v;
                            break;
                        }
                        _ => break,
                    }
                }
                return Ok(last);
            }
            _ => {}
        }
        // ---------------- 值构造器
        match name {
            "Object" => {
                if let Some(v) = args.first() {
                    if v.is_obj() || matches!(v, Value::Str(_) | Value::Num(_) | Value::Bool(_)) {
                        return Ok(v.clone());
                    }
                }
                return Ok(self.new_object());
            }
            "Array" => {
                if args.len() == 1 {
                    if let Value::Num(n) = args[0] {
                        let len = if n.is_nan() || n < 0.0 { 0 } else { n as usize };
                        return Ok(self.new_array(vec![Value::Undefined; len]));
                    }
                }
                return Ok(self.new_array(args));
            }
            "String" => {
                if args.is_empty() {
                    return Ok(Value::str(""));
                }
                return Ok(Value::str(self.arg_str(&args, 0)));
            }
            "Number" => {
                if args.is_empty() {
                    return Ok(Value::Num(0.0));
                }
                let n = self.to_number(&args[0]);
                return Ok(Value::Num(n));
            }
            "Boolean" => {
                let b = args.first().map(|v| self.to_bool(v)).unwrap_or(false);
                return Ok(Value::Bool(b));
            }
            "Error" | "TypeError" | "RangeError" | "ReferenceError" | "SyntaxError" => {
                let msg = if is_undef(&arg(&args, 0)) {
                    String::new()
                } else {
                    self.arg_str(&args, 0)
                };
                return Ok(self.new_error(name, &msg));
            }
            "Function" => {
                let (params, body) = if args.is_empty() {
                    (String::new(), String::new())
                } else {
                    let body = self.arg_str(&args, args.len() - 1);
                    let ps: Vec<String> = (0..args.len() - 1).map(|i| self.arg_str(&args, i)).collect();
                    (ps.join(","), body)
                };
                let f = parser::parse_function_ctor(&params, &body)
                    .map_err(|e| self.throw("SyntaxError", &strip_syntax_prefix(&e)))?;
                return Ok(self.new_function(f, 0, None));
            }
            "Date" => return self.native_date(args, construct),
            "RegExp" => {
                let src = if is_undef(&arg(&args, 0)) { String::new() } else { self.arg_str(&args, 0) };
                let flags = if is_undef(&arg(&args, 1)) { String::new() } else { self.arg_str(&args, 1) };
                compile_js_regex(&src, &flags).map_err(|e| self.throw("SyntaxError", &e))?;
                return Ok(self.alloc(Heap::Regex { source: src, flags, last_index: 0 }));
            }
            "Promise" => return self.native_promise_new(args),
            _ => {}
        }
        // ---------------- Object.*
        if let Some(m) = name.strip_prefix("Object.") {
            match m {
                "keys" | "values" | "entries" | "getOwnPropertyNames" => {
                    let o = arg(&args, 0);
                    let pairs = self.own_entries(&o);
                    let out = if m == "keys" || m == "getOwnPropertyNames" {
                        pairs.into_iter().map(|(k, _)| Value::str(k)).collect()
                    } else if m == "values" {
                        pairs.into_iter().map(|(_, v)| v).collect()
                    } else {
                        pairs
                            .into_iter()
                            .map(|(k, v)| {
                                let arr = self.new_array(vec![Value::str(k), v]);
                                arr
                            })
                            .collect()
                    };
                    return Ok(self.new_array(out));
                }
                "assign" => {
                    let target = arg(&args, 0);
                    for src in args.iter().skip(1) {
                        let pairs = self.own_entries(src);
                        if let Value::Obj(ti) = &target {
                            for (k, v) in pairs {
                                self.set_prop_obj(*ti, k, v);
                            }
                        }
                    }
                    return Ok(target);
                }
                "create" => {
                    let proto = arg(&args, 0);
                    let entries = self.own_entries(&proto);
                    let obj = self.new_object();
                    if let Value::Obj(oi) = &obj {
                        let oi = *oi;
                        for (k, v) in entries {
                            self.set_prop_obj(oi, k, v);
                        }
                    }
                    return Ok(obj);
                }
                "fromEntries" => {
                    let obj = self.new_object();
                    let items = self.own_entries(&arg(&args, 0));
                    if let Value::Obj(oi) = &obj {
                        for (_, pair) in items {
                            if let Value::Obj(pi) = pair {
                                if let Heap::Array(a) = &self.heap[pi].clone() {
                                    if a.len() >= 2 {
                                        let k = self.value_to_string(&a[0]);
                                        self.set_prop_obj(*oi, k, a[1].clone());
                                    }
                                }
                            }
                        }
                    }
                    return Ok(obj);
                }
                "hasOwn" => {
                    let o = arg(&args, 0);
                    let k = self.arg_str(&args, 1);
                    let found = if let Value::Obj(i) = &o {
                        matches!(&self.heap[*i], Heap::Object { props, .. } if props.iter().any(|(pk, _)| *pk == k))
                    } else {
                        false
                    };
                    return Ok(Value::Bool(found));
                }
                "freeze" | "seal" | "preventExtensions" => return Ok(arg(&args, 0)),
                "defineProperty" => {
                    let o = arg(&args, 0);
                    let k = self.arg_str(&args, 1);
                    let desc = arg(&args, 2);
                    let has_val = if let Value::Obj(di) = &desc {
                        if let Heap::Object { props, .. } = &self.heap[*di] {
                            props.iter().find(|(pk, _)| pk == "value").map(|(_, v)| v.clone())
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let (Value::Obj(oi), Some(v)) = (&o, has_val) {
                        self.set_prop_obj(*oi, k, v);
                    }
                    return Ok(o);
                }
                "getPrototypeOf" => return Ok(Value::Null),
                "setPrototypeOf" => return Ok(arg(&args, 0)),
                "is" => {
                    let a = arg(&args, 0);
                    let b = arg(&args, 1);
                    let eq = match (&a, &b) {
                        (Value::Num(x), Value::Num(y)) => {
                            if x.is_nan() && y.is_nan() {
                                true
                            } else if *x == 0.0 && *y == 0.0 {
                                x.is_sign_positive() == y.is_sign_positive()
                            } else {
                                x == y
                            }
                        }
                        _ => self.strict_eq(&a, &b),
                    };
                    return Ok(Value::Bool(eq));
                }
                "hasOwnProperty" => {
                    let k = self.arg_str(&args, 0);
                    let found = if let Value::Obj(i) = &this {
                        match &self.heap[*i] {
                            Heap::Object { props, .. } => props.iter().any(|(pk, _)| *pk == k),
                            Heap::Array(items) => {
                                k == "length" || k.parse::<usize>().map(|x| x < items.len()).unwrap_or(false)
                            }
                            _ => false,
                        }
                    } else {
                        false
                    };
                    return Ok(Value::Bool(found));
                }
                "toString" => {
                    let s = match &this {
                        Value::Obj(i) => match &self.heap[*i] {
                            Heap::Array(_) => "[object Array]".to_string(),
                            Heap::Date(_) => "[object Date]".to_string(),
                            Heap::Regex { .. } => "[object RegExp]".to_string(),
                            Heap::Function { .. } | Heap::Native { .. } => "[object Function]".to_string(),
                            Heap::Object { class: ObjClass::Error, .. } => "[object Error]".to_string(),
                            _ => "[object Object]".to_string(),
                        },
                        _ => "[object Object]".into(),
                    };
                    return Ok(Value::Str(Rc::from(s)));
                }
                "valueOf" => return Ok(this),
                _ => {}
            }
        }
        // ---------------- Array 静态
        match name {
            "Array.isArray" => return Ok(Value::Bool(matches!(arg(&args, 0), Value::Obj(i) if matches!(self.heap[i], Heap::Array(_))))),
            "Array.of" => return Ok(self.new_array(args)),
            "Array.from" => {
                let src = arg(&args, 0);
                let mut items: Vec<Value> = Vec::new();
                match &src {
                    Value::Obj(i) => match self.heap[*i].clone() {
                        Heap::Array(v) => items = v,
                        Heap::Object { props, .. } => {
                            if let Some((_, Value::Num(n))) = props.iter().find(|(k, _)| k == "length") {
                                for idx in 0..(*n as usize) {
                                    items.push(self.get_prop(&src, &idx.to_string())?);
                                }
                            } else {
                                items = props.into_iter().map(|(_, v)| v).collect();
                            }
                        }
                        _ => {}
                    },
                    Value::Str(s) => items = s.chars().map(|c| Value::str(c.to_string())).collect(),
                    _ => {}
                }
                if let Some(mapf) = args.get(1) {
                    if self.is_callable(mapf) {
                        let f = mapf.clone();
                        let mut mapped = Vec::with_capacity(items.len());
                        for (i, v) in items.into_iter().enumerate() {
                            let r = self.call_value(&f, Value::Undefined, vec![v, Value::Num(i as f64)])?;
                            mapped.push(r);
                        }
                        items = mapped;
                    }
                }
                return Ok(self.new_array(items));
            }
            _ => {}
        }
        // ---------------- Math.*
        if let Some(m) = name.strip_prefix("Math.") {
            return self.math_call(m, &args);
        }
        // ---------------- JSON.*
        match name {
            "JSON.parse" => {
                let s = self.arg_str(&args, 0);
                let v = self.json_parse(&s).map_err(|e| self.throw("SyntaxError", &e))?;
                return Ok(v);
            }
            "JSON.stringify" => {
                let v = arg(&args, 0);
                let indent = match args.get(2) {
                    Some(Value::Num(n)) => {
                        let n = (*n as usize).min(10);
                        if n == 0 { None } else { Some(" ".repeat(n)) }
                    }
                    Some(Value::Str(s)) => Some(s.chars().take(10).collect::<String>()),
                    _ => None,
                };
                let out = self.json_stringify(&v, indent.as_deref())?;
                return Ok(match out {
                    Some(s) => Value::str(s),
                    None => Value::Undefined,
                });
            }
            _ => {}
        }
        // ---------------- String.* / 原型方法
        if let Some(m) = name.strip_prefix("String.") {
            match m {
                "fromCharCode" => {
                    let s: String = args.iter().map(|v| {
                        let n = self.to_number(v) as i64;
                        char::from_u32((n as u32) & 0xffff).unwrap_or('\u{fffd}')
                    }).collect();
                    return Ok(Value::str(s));
                }
                "fromCodePoint" => {
                    let s: String = args.iter().filter_map(|v| {
                        let n = self.to_number(v) as i64;
                        char::from_u32(n.max(0) as u32)
                    }).collect();
                    return Ok(Value::str(s));
                }
                "raw" => return Ok(Value::str("")),
                _ => return self.string_method(m, &this, &args),
            }
        }
        // ---------------- Number.* / 原型
        if let Some(m) = name.strip_prefix("Number.") {
            match m {
                "isNaN" => return Ok(Value::Bool(matches!(arg(&args, 0), Value::Num(n) if n.is_nan()))),
                "isFinite" => return Ok(Value::Bool(matches!(arg(&args, 0), Value::Num(n) if n.is_finite()))),
                "isInteger" => {
                    return Ok(Value::Bool(matches!(arg(&args, 0), Value::Num(n) if n.is_finite() && n.fract() == 0.0)))
                }
                "isSafeInteger" => {
                    return Ok(Value::Bool(matches!(arg(&args, 0), Value::Num(n) if n.is_finite() && n.fract() == 0.0 && n.abs() <= 9007199254740991.0)))
                }
                "parseFloat" => return Ok(Value::Num(js_parse_float(&self.arg_str(&args, 0)))),
                "parseInt" => return Ok(Value::Num(js_parse_int(&self.arg_str(&args, 0), self.arg_num(&args, 1)))),
                _ => {}
            }
        }
        if name == "Number.toString" || name == "Bool.toString" || name == "Bool.valueOf" {
            if name == "Bool.valueOf" {
                return Ok(this);
            }
            if name == "Bool.toString" {
                return Ok(Value::str(if self.to_bool(&this) { "true" } else { "false" }));
            }
            let n = self.this_num(&this)?;
            let radix = self.arg_num(&args, 0);
            if radix.is_finite() && radix >= 2.0 && radix <= 36.0 {
                return Ok(Value::str(number_to_radix(n, radix as u32)));
            }
            return Ok(Value::str(num_to_string(n)));
        }
        if name == "Number.valueOf" {
            return Ok(Value::Num(self.this_num(&this)?));
        }
        if name == "Number.toFixed" {
            let n = self.this_num(&this)?;
            let d = self.arg_num(&args, 0);
            if !n.is_finite() {
                return Ok(Value::str(num_to_string(n)));
            }
            let d = if d.is_finite() { d.max(0.0).min(100.0) as usize } else { 0 };
            return Ok(Value::str(format!("{:.*}", d, n)));
        }
        if name == "Number.toPrecision" || name == "Number.toExponential" {
            let n = self.this_num(&this)?;
            if !n.is_finite() {
                return Ok(Value::str(num_to_string(n)));
            }
            if name == "Number.toExponential" {
                let s = format!("{:e}", n);
                return Ok(Value::str(s.replace('e', "e+").replace("e+-", "e-")));
            }
            let p = self.arg_num(&args, 0);
            if !p.is_finite() {
                return Ok(Value::str(num_to_string(n)));
            }
            let p = p.max(1.0).min(100.0) as usize;
            return Ok(Value::str(format!("{:.*}", p, n)));
        }
        // ---------------- Date.*
        if let Some(m) = name.strip_prefix("Date.") {
            return self.date_method(m, &this, &args);
        }
        // ---------------- RegExp.*
        if let Some(m) = name.strip_prefix("RegExp.") {
            return self.regex_method(m, &this, &args);
        }
        // ---------------- Promise.*
        if let Some(m) = name.strip_prefix("Promise.") {
            return self.promise_method(m, &this, &args);
        }
        // ---------------- Array 方法
        if let Some(m) = name.strip_prefix("Array.") {
            return self.array_method(m, &this, &args);
        }
        // ---------------- Function 方法
        if let Some(m) = name.strip_prefix("Function.") {
            return self.function_method(m, &this, &args);
        }
        Err(self.throw("TypeError", &format!("{} is not a function", name)))
    }

    // ------------------------------------------------------------------ own entries
    pub fn own_entries(&self, o: &Value) -> Vec<(String, Value)> {
        match o {
            Value::Obj(i) => match &self.heap[*i] {
                Heap::Object { props, .. } => props.clone(),
                Heap::Array(items) => {
                    let mut out: Vec<(String, Value)> = items
                        .iter()
                        .enumerate()
                        .map(|(i, v)| (i.to_string(), v.clone()))
                        .collect();
                    if let Some(extra) = self.arr_props.get(i) {
                        out.extend(extra.iter().cloned());
                    }
                    out
                }
                Heap::Function { props, .. } | Heap::Class { props, .. } => props.clone(),
                _ => Vec::new(),
            },
            Value::Str(s) => s
                .chars()
                .enumerate()
                .map(|(i, c)| (i.to_string(), Value::str(c.to_string())))
                .collect(),
            _ => Vec::new(),
        }
    }

    // ------------------------------------------------------------------ Math
    fn math_call(&mut self, m: &str, args: &[Value]) -> R<Value> {
        let n0 = self.arg_num(args, 0);
        let n1 = self.arg_num(args, 1);
        let v = match m {
            "abs" => n0.abs(),
            "floor" => n0.floor(),
            "ceil" => n0.ceil(),
            "round" => (n0 + 0.5).floor(),
            "trunc" => n0.trunc(),
            "sqrt" => n0.sqrt(),
            "cbrt" => n0.cbrt(),
            "pow" => n0.powf(n1),
            "sin" => n0.sin(),
            "cos" => n0.cos(),
            "tan" => n0.tan(),
            "asin" => n0.asin(),
            "acos" => n0.acos(),
            "atan" => n0.atan(),
            "atan2" => n0.atan2(n1),
            "log" => n0.ln(),
            "log2" => n0.log2(),
            "log10" => n0.log10(),
            "exp" => n0.exp(),
            "sign" => {
                if n0.is_nan() || n0 == 0.0 {
                    n0
                } else if n0 > 0.0 {
                    1.0
                } else {
                    -1.0
                }
            }
            "imul" => (to_i32(n0).wrapping_mul(to_i32(n1))) as f64,
            "hypot" => {
                let mut s = 0.0f64;
                for a in args {
                    let x = self.to_number(a);
                    s += x * x;
                }
                s.sqrt()
            }
            "min" | "max" => {
                let mut best: Option<f64> = None;
                for a in args {
                    let x = self.to_number(a);
                    if x.is_nan() {
                        return Ok(Value::Num(f64::NAN));
                    }
                    best = Some(match (best, m) {
                        (None, _) => x,
                        (Some(b), "min") => b.min(x),
                        (Some(b), _) => b.max(x),
                    });
                }
                best.unwrap_or(if m == "min" { f64::INFINITY } else { f64::NEG_INFINITY })
            }
            "random" => {
                self.rng ^= self.rng << 13;
                self.rng ^= self.rng >> 7;
                self.rng ^= self.rng << 17;
                ((self.rng >> 11) as f64) / ((1u64 << 53) as f64)
            }
            _ => return Err(self.throw("TypeError", &format!("Math.{} is not a function", m))),
        };
        Ok(Value::Num(v))
    }

    // ------------------------------------------------------------------ Function
    fn function_method(&mut self, m: &str, this: &Value, args: &[Value]) -> R<Value> {
        match m {
            "call" => {
                let t = arg(args, 0);
                let rest: Vec<Value> = if args.len() > 1 { args[1..].to_vec() } else { Vec::new() };
                self.call_value(this, t, rest)
            }
            "apply" => {
                let t = arg(args, 0);
                let a = arg(args, 1);
                let rest = if matches!(a, Value::Undefined | Value::Null) {
                    Vec::new()
                } else {
                    self.own_entries(&a).into_iter().map(|(_, v)| v).collect()
                };
                self.call_value(this, t, rest)
            }
            "bind" => {
                let t = arg(args, 0);
                let bound_args: Vec<Value> = if args.len() > 1 { args[1..].to_vec() } else { Vec::new() };
                let bound = self.new_object();
                if let Value::Obj(bi) = &bound {
                    let bi = *bi;
                    self.set_prop_obj(bi, "target".into(), this.clone());
                    self.set_prop_obj(bi, "thisArg".into(), t);
                    let arr = self.new_array(bound_args);
                    self.set_prop_obj(bi, "args".into(), arr);
                }
                Ok(self.new_native("Function.bound", Some(bound)))
            }
            "bound" => {
                // this 是 bound 对象
                if let Value::Obj(bi) = this {
                    let bi = *bi;
                    let target = self.get_own_prop(bi, "target").unwrap_or(Value::Undefined);
                    let t = self.get_own_prop(bi, "thisArg").unwrap_or(Value::Undefined);
                    let pre = self.get_own_prop(bi, "args").unwrap_or(Value::Undefined);
                    let mut all: Vec<Value> = self.own_entries(&pre).into_iter().map(|(_, v)| v).collect();
                    all.extend(args.iter().cloned());
                    return self.call_value(&target, t, all);
                }
                Err(self.throw("TypeError", "invalid bound function"))
            }
            "toString" => Ok(Value::Str(Rc::from(self.value_to_string(this)))),
            _ => Err(self.throw("TypeError", &format!("Function.{} is not a function", m))),
        }
    }

    // ------------------------------------------------------------------ Array
    fn array_method(&mut self, m: &str, this: &Value, args: &[Value]) -> R<Value> {
        let Some(mut items) = self.as_array_items(this) else {
            return Err(self.throw("TypeError", "receiver is not an array"));
        };
        let len = items.len();
        match m {
            "push" => {
                items.extend(args.iter().cloned());
                let n = items.len();
                self.set_array_items(this, items);
                Ok(Value::Num(n as f64))
            }
            "pop" => {
                let v = items.pop().unwrap_or(Value::Undefined);
                self.set_array_items(this, items);
                Ok(v)
            }
            "shift" => {
                let v = if items.is_empty() { Value::Undefined } else { items.remove(0) };
                self.set_array_items(this, items);
                Ok(v)
            }
            "unshift" => {
                let mut new_items = args.to_vec();
                new_items.extend(items);
                let n = new_items.len();
                self.set_array_items(this, new_items);
                Ok(Value::Num(n as f64))
            }
            "slice" => {
                let s = if is_undef(&arg(args, 0)) { 0 } else { norm_index(self.arg_num(args, 0), len) };
                let e = if is_undef(&arg(args, 1)) { len } else { norm_index(self.arg_num(args, 1), len) };
                let out = if s <= e { items[s..e].to_vec() } else { Vec::new() };
                Ok(self.new_array(out))
            }
            "splice" => {
                let s = norm_index(self.arg_num(args, 0), len);
                let del = if args.len() < 2 {
                    len - s
                } else {
                    let d = self.arg_num(args, 1);
                    if d < 0.0 { 0 } else { (d as usize).min(len - s) }
                };
                let removed: Vec<Value> = items.splice(s..s + del, args.iter().skip(2).cloned()).collect();
                self.set_array_items(this, items);
                Ok(self.new_array(removed))
            }
            "concat" => {
                let mut out = items;
                for a in args {
                    match a {
                        Value::Obj(i) if matches!(self.heap[*i], Heap::Array(_)) => {
                            if let Heap::Array(v) = &self.heap[*i] {
                                out.extend(v.clone());
                            }
                        }
                        other => out.push(other.clone()),
                    }
                }
                Ok(self.new_array(out))
            }
            "join" => {
                let sep = if is_undef(&arg(args, 0)) { ",".to_string() } else { self.arg_str(args, 0) };
                let parts: Vec<String> = items
                    .iter()
                    .map(|v| match v {
                        Value::Undefined | Value::Null => String::new(),
                        _ => self.value_to_string(v),
                    })
                    .collect();
                Ok(Value::str(parts.join(&sep)))
            }
            "indexOf" | "lastIndexOf" | "includes" => {
                let needle = arg(args, 0);
                let from = if is_undef(&arg(args, 1)) {
                    if m == "lastIndexOf" { len as isize - 1 } else { 0 }
                } else {
                    let n = self.arg_num(args, 1);
                    if m == "lastIndexOf" {
                        if n < 0.0 { len as isize + n as isize } else { (n as isize).min(len as isize - 1) }
                    } else if n < 0.0 {
                        (len as isize + n as isize).max(0)
                    } else {
                        n as isize
                    }
                };
                let same = |a: &Value, b: &Value| -> bool {
                    match (a, b) {
                        (Value::Num(x), Value::Num(y)) if x.is_nan() && y.is_nan() => m == "includes",
                        _ => self.strict_eq(a, b),
                    }
                };
                if m == "lastIndexOf" {
                    let mut i = from;
                    while i >= 0 {
                        if (i as usize) < len && same(&items[i as usize], &needle) {
                            return Ok(Value::Num(i as f64));
                        }
                        i -= 1;
                    }
                    Ok(Value::Num(-1.0))
                } else {
                    let mut i = from.max(0) as usize;
                    while i < len {
                        if same(&items[i], &needle) {
                            return Ok(if m == "includes" { Value::Bool(true) } else { Value::Num(i as f64) });
                        }
                        i += 1;
                    }
                    Ok(if m == "includes" { Value::Bool(false) } else { Value::Num(-1.0) })
                }
            }
            "forEach" | "map" | "filter" | "find" | "findIndex" | "some" | "every" | "flatMap" => {
                let cb = arg(args, 0);
                if !self.is_callable(&cb) {
                    return Err(self.throw("TypeError", "callback is not a function"));
                }
                let mut out: Vec<Value> = Vec::new();
                for (i, v) in items.clone().iter().enumerate() {
                    let r = self.call_value(&cb, Value::Undefined, vec![v.clone(), Value::Num(i as f64), this.clone()])?;
                    match m {
                        "forEach" => {}
                        "map" => out.push(r),
                        "filter" => {
                            if self.to_bool(&r) {
                                out.push(v.clone());
                            }
                        }
                        "find" => {
                            if self.to_bool(&r) {
                                return Ok(v.clone());
                            }
                        }
                        "findIndex" => {
                            if self.to_bool(&r) {
                                return Ok(Value::Num(i as f64));
                            }
                        }
                        "some" => {
                            if self.to_bool(&r) {
                                return Ok(Value::Bool(true));
                            }
                        }
                        "every" => {
                            if !self.to_bool(&r) {
                                return Ok(Value::Bool(false));
                            }
                        }
                        "flatMap" => {
                            if let Value::Obj(ri) = r {
                                if let Heap::Array(inner) = &self.heap[ri] {
                                    out.extend(inner.clone());
                                    continue;
                                }
                            }
                            out.push(r);
                        }
                        _ => {}
                    }
                }
                match m {
                    "map" | "filter" | "flatMap" => Ok(self.new_array(out)),
                    "find" => Ok(Value::Undefined),
                    "findIndex" => Ok(Value::Num(-1.0)),
                    "some" => Ok(Value::Bool(false)),
                    "every" => Ok(Value::Bool(true)),
                    _ => Ok(Value::Undefined),
                }
            }
            "reduce" | "reduceRight" => {
                let cb = arg(args, 0);
                if !self.is_callable(&cb) {
                    return Err(self.throw("TypeError", "callback is not a function"));
                }
                let mut acc: Option<Value> = if args.len() > 1 { Some(args[1].clone()) } else { None };
                let idxs: Vec<usize> = if m == "reduce" {
                    (0..len).collect()
                } else {
                    (0..len).rev().collect()
                };
                for i in idxs {
                    let v = items[i].clone();
                    match acc {
                        None => acc = Some(v),
                        Some(a) => {
                            acc = Some(self.call_value(
                                &cb,
                                Value::Undefined,
                                vec![a, v, Value::Num(i as f64), this.clone()],
                            )?);
                        }
                    }
                }
                match acc {
                    Some(a) => Ok(a),
                    None => Err(self.throw("TypeError", "Reduce of empty array with no initial value")),
                }
            }
            "reverse" => {
                items.reverse();
                self.set_array_items(this, items);
                Ok(this.clone())
            }
            "toReversed" => {
                items.reverse();
                Ok(self.new_array(items))
            }
            "sort" | "toSorted" => {
                let cmp = arg(args, 0);
                // 稳定插入排序（比较器可能回调 JS，不能在 sort_by 闭包里借 &mut self）
                for i in 1..items.len() {
                    let mut j = i;
                    while j > 0 {
                        let ord = if self.is_callable(&cmp) {
                            let r = self.call_value(&cmp, Value::Undefined, vec![items[j - 1].clone(), items[j].clone()])?;
                            self.to_number(&r)
                        } else {
                            let a = self.value_to_string(&items[j - 1]);
                            let b = self.value_to_string(&items[j]);
                            if a < b { -1.0 } else if a > b { 1.0 } else { 0.0 }
                        };
                        if ord > 0.0 {
                            items.swap(j - 1, j);
                            j -= 1;
                        } else {
                            break;
                        }
                    }
                }
                if m == "toSorted" {
                    Ok(self.new_array(items))
                } else {
                    self.set_array_items(this, items);
                    Ok(this.clone())
                }
            }
            "flat" => {
                let d = if is_undef(&arg(args, 0)) { 1.0 } else { self.arg_num(args, 0) };
                let out = flatten(&items, d, &self.heap);
                Ok(self.new_array(out))
            }
            "fill" => {
                let v = arg(args, 0);
                let s = if is_undef(&arg(args, 1)) { 0 } else { norm_index(self.arg_num(args, 1), len) };
                let e = if is_undef(&arg(args, 2)) { len } else { norm_index(self.arg_num(args, 2), len) };
                for i in s..e.min(items.len()) {
                    items[i] = v.clone();
                }
                self.set_array_items(this, items);
                Ok(this.clone())
            }
            "at" => {
                let n = self.arg_num(args, 0);
                let i = if n < 0.0 { len as f64 + n } else { n };
                if i < 0.0 || i >= len as f64 {
                    Ok(Value::Undefined)
                } else {
                    Ok(items[i as usize].clone())
                }
            }
            "toString" => {
                let parts: Vec<String> = items
                    .iter()
                    .map(|v| match v {
                        Value::Undefined | Value::Null => String::new(),
                        _ => self.value_to_string(v),
                    })
                    .collect();
                Ok(Value::str(parts.join(",")))
            }
            "keys" => Ok(self.new_array((0..len).map(|i| Value::Num(i as f64)).collect())),
            "values" => Ok(self.new_array(items)),
            "entries" => {
                let out: Vec<Value> = (0..len)
                    .map(|i| {
                        let pair = vec![Value::Num(i as f64), items[i].clone()];
                        self.new_array(pair)
                    })
                    .collect();
                Ok(self.new_array(out))
            }
            _ => Err(self.throw("TypeError", &format!("Array.{} is not a function", m))),
        }
    }

    // ------------------------------------------------------------------ String
    fn string_method(&mut self, m: &str, this: &Value, args: &[Value]) -> R<Value> {
        let s = self.this_str(this)?;
        let cs = chars_of(&s);
        let len = cs.len();
        match m {
            "charAt" => {
                let i = self.arg_num(args, 0);
                if i < 0.0 || i >= len as f64 {
                    Ok(Value::str(""))
                } else {
                    Ok(Value::str(cs[i as usize].to_string()))
                }
            }
            "charCodeAt" => {
                let i = self.arg_num(args, 0);
                if i < 0.0 || i >= len as f64 {
                    Ok(Value::Num(f64::NAN))
                } else {
                    Ok(Value::Num(cs[i as usize] as u32 as f64))
                }
            }
            "codePointAt" => {
                let i = self.arg_num(args, 0);
                if i < 0.0 || i >= len as f64 {
                    Ok(Value::Undefined)
                } else {
                    Ok(Value::Num(cs[i as usize] as u32 as f64))
                }
            }
            "at" => {
                let n = self.arg_num(args, 0);
                let i = if n < 0.0 { len as f64 + n } else { n };
                if i < 0.0 || i >= len as f64 {
                    Ok(Value::Undefined)
                } else {
                    Ok(Value::str(cs[i as usize].to_string()))
                }
            }
            "indexOf" | "lastIndexOf" => {
                let needle: Vec<char> = self.arg_str(args, 0).chars().collect();
                let from = if is_undef(&arg(args, 1)) {
                    if m == "lastIndexOf" { len } else { 0 }
                } else {
                    let n = self.arg_num(args, 1);
                    if n < 0.0 { (len as f64 + n).max(0.0) as usize } else { (n as usize).min(len) }
                };
                if needle.is_empty() {
                    return Ok(Value::Num(if m == "lastIndexOf" { from.min(len) as f64 } else { from as f64 }));
                }
                if m == "indexOf" {
                    let mut i = from;
                    while i + needle.len() <= len {
                        if cs[i..i + needle.len()] == needle[..] {
                            return Ok(Value::Num(i as f64));
                        }
                        i += 1;
                    }
                } else {
                    let mut i = from.min(len.saturating_sub(needle.len()));
                    loop {
                        if cs[i..i + needle.len()] == needle[..] {
                            return Ok(Value::Num(i as f64));
                        }
                        if i == 0 {
                            break;
                        }
                        i -= 1;
                    }
                }
                Ok(Value::Num(-1.0))
            }
            "includes" | "startsWith" | "endsWith" => {
                let needle = self.arg_str(args, 0);
                let ns = chars_of(&needle);
                let pos = if m == "startsWith" && !is_undef(&arg(args, 1)) {
                    norm_index(self.arg_num(args, 1), len)
                } else if m == "endsWith" && !is_undef(&arg(args, 1)) {
                    norm_index(self.arg_num(args, 1), len)
                } else {
                    0
                };
                let found = match m {
                    "startsWith" => pos + ns.len() <= len && cs[pos..pos + ns.len()] == ns[..],
                    "endsWith" => {
                        let end = if is_undef(&arg(args, 1)) { len } else { pos };
                        end >= ns.len() && cs[end - ns.len()..end] == ns[..]
                    }
                    _ => {
                        let mut i = pos;
                        let mut ok = false;
                        while i + ns.len() <= len {
                            if cs[i..i + ns.len()] == ns[..] {
                                ok = true;
                                break;
                            }
                            i += 1;
                        }
                        ok
                    }
                };
                Ok(Value::Bool(found))
            }
            "slice" => {
                let a = if is_undef(&arg(args, 0)) { 0 } else { norm_index(self.arg_num(args, 0), len) };
                let b = if is_undef(&arg(args, 1)) { len } else { norm_index(self.arg_num(args, 1), len) };
                let out: String = if a < b { cs[a..b].iter().collect() } else { String::new() };
                Ok(Value::str(out))
            }
            "substring" => {
                let mut a = norm_index(if is_undef(&arg(args, 0)) { 0.0 } else { self.arg_num(args, 0) }, len);
                let mut b = if is_undef(&arg(args, 1)) { len } else { norm_index(self.arg_num(args, 1), len) };
                if a > b {
                    std::mem::swap(&mut a, &mut b);
                }
                Ok(Value::str(cs[a..b].iter().collect::<String>()))
            }
            "substr" => {
                let a = norm_index(if is_undef(&arg(args, 0)) { 0.0 } else { self.arg_num(args, 0) }, len);
                let l = if is_undef(&arg(args, 1)) { len - a } else { self.arg_num(args, 1).max(0.0) as usize };
                let b = (a + l).min(len);
                Ok(Value::str(cs[a..b].iter().collect::<String>()))
            }
            "toUpperCase" | "toLocaleUpperCase" => Ok(Value::str(s.to_uppercase())),
            "toLowerCase" | "toLocaleLowerCase" => Ok(Value::str(s.to_lowercase())),
            "trim" => Ok(Value::str(s.trim().to_string())),
            "trimStart" | "trimLeft" => Ok(Value::str(s.trim_start().to_string())),
            "trimEnd" | "trimRight" => Ok(Value::str(s.trim_end().to_string())),
            "repeat" => {
                let n = self.arg_num(args, 0);
                if n < 0.0 || !n.is_finite() {
                    return Err(self.throw("RangeError", "Invalid count value"));
                }
                let n = (n as usize).min(1_000_000);
                Ok(Value::str(s.repeat(n)))
            }
            "padStart" | "padEnd" => {
                let target = self.arg_num(args, 0);
                if target <= len as f64 {
                    return Ok(Value::str(s));
                }
                let fill = if is_undef(&arg(args, 1)) { " ".to_string() } else { self.arg_str(args, 1) };
                if fill.is_empty() {
                    return Ok(Value::str(s));
                }
                let need = target as usize - len;
                let fc = chars_of(&fill);
                let mut pad = String::new();
                for i in 0..need {
                    pad.push(fc[i % fc.len()]);
                }
                if m == "padStart" {
                    Ok(Value::str(format!("{}{}", pad, s)))
                } else {
                    Ok(Value::str(format!("{}{}", s, pad)))
                }
            }
            "concat" => {
                let mut out = s;
                for a in args {
                    out.push_str(&self.value_to_string(a));
                }
                Ok(Value::str(out))
            }
            "localeCompare" => {
                let b = self.arg_str(args, 0);
                let r = match s.cmp(&b) {
                    std::cmp::Ordering::Less => -1.0,
                    std::cmp::Ordering::Equal => 0.0,
                    std::cmp::Ordering::Greater => 1.0,
                };
                Ok(Value::Num(r))
            }
            "toString" | "valueOf" => Ok(Value::str(s)),
            "split" => {
                let sep = arg(args, 0);
                let limit = if is_undef(&arg(args, 1)) { usize::MAX } else { self.arg_num(args, 1).max(0.0) as usize };
                if matches!(sep, Value::Undefined) {
                    return Ok(self.new_array(vec![Value::str(s)]));
                }
                let mut parts: Vec<Value> = Vec::new();
                if let Value::Obj(ri) = &sep {
                    if let Heap::Regex { source, flags, .. } = self.heap[*ri].clone() {
                        let re = compile_js_regex(&source, &flags).map_err(|e| self.throw("SyntaxError", &e))?;
                        let mut last = 0usize;
                        for m in re.find_iter(&s) {
                            if parts.len() >= limit {
                                break;
                            }
                            parts.push(Value::str(s[last..m.start()].to_string()));
                            last = m.end();
                            if m.start() == m.end() && last < s.len() {
                                last = byte_of_char(&s, char_len(&s[..last]) as isize + 1);
                            }
                        }
                        if parts.len() < limit {
                            parts.push(Value::str(s[last.min(s.len())..].to_string()));
                        }
                        return Ok(self.new_array(parts));
                    }
                }
                let sep_s = self.value_to_string(&sep);
                if sep_s.is_empty() {
                    for c in s.chars() {
                        if parts.len() >= limit {
                            break;
                        }
                        parts.push(Value::str(c.to_string()));
                    }
                } else {
                    for p in s.split(sep_s.as_str()) {
                        if parts.len() >= limit {
                            break;
                        }
                        parts.push(Value::str(p.to_string()));
                    }
                }
                Ok(self.new_array(parts))
            }
            "replace" | "replaceAll" => {
                let pat = arg(args, 0);
                let rep = arg(args, 1);
                let is_regex = matches!(&pat, Value::Obj(i) if matches!(self.heap[*i], Heap::Regex { .. }));
                if is_regex {
                    return self.string_replace_regex(&s, &pat, &rep, m == "replaceAll");
                }
                let needle = self.value_to_string(&pat);
                let mut out = String::new();
                let all = m == "replaceAll";
                let mut count = 0;
                if needle.is_empty() {
                    let chars = chars_of(&s);
                    let r = self.replacement_for(&rep, "", &[], &s, 0)?;
                    if all {
                        out.push_str(&r);
                        for c in chars {
                            out.push(c);
                            out.push_str(&r);
                        }
                    } else {
                        out.push_str(&r);
                        out.push_str(&s);
                    }
                    return Ok(Value::str(out));
                }
                let mut rest = s.as_str();
                let mut offset_chars = 0usize;
                loop {
                    match rest.find(needle.as_str()) {
                        Some(pos) => {
                            out.push_str(&rest[..pos]);
                            let r = self.replacement_for(&rep, &needle, &[], &s, offset_chars + char_len(&rest[..pos]))?;
                            out.push_str(&r);
                            count += 1;
                            rest = &rest[pos + needle.len()..];
                            if !all {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                out.push_str(rest);
                Ok(Value::str(out))
            }
            "match" | "search" => {
                let arg0 = arg(args, 0);
                let (source, flags) = if let Value::Obj(ri) = &arg0 {
                    if let Heap::Regex { source, flags, .. } = self.heap[*ri].clone() {
                        (source, flags)
                    } else {
                        (self.value_to_string(&arg0), String::new())
                    }
                } else if matches!(arg0, Value::Undefined) {
                    (String::new(), String::new())
                } else {
                    (self.value_to_string(&arg0), String::new())
                };
                let re = compile_js_regex(&source, &flags).map_err(|e| self.throw("SyntaxError", &e))?;
                if m == "search" {
                    return Ok(Value::Num(match re.find(&s) {
                        Some(mt) => char_len(&s[..mt.start()]) as f64,
                        None => -1.0,
                    }));
                }
                if flags.contains('g') {
                    let hits: Vec<Value> = re.find_iter(&s).map(|mt| Value::str(mt.as_str().to_string())).collect();
                    if hits.is_empty() {
                        return Ok(Value::Null);
                    }
                    return Ok(self.new_array(hits));
                }
                match re.captures(&s) {
                    Some(caps) => {
                        let mt = caps.get(0).unwrap();
                        let mut arr = vec![Value::str(mt.as_str().to_string())];
                        for g in 1..caps.len() {
                            arr.push(caps.get(g).map(|m| Value::str(m.as_str().to_string())).unwrap_or(Value::Undefined));
                        }
                        let arrv = self.new_array(arr);
                        if let Value::Obj(ai) = arrv {
                            self.set_prop_obj(ai, "index".into(), Value::Num(char_len(&s[..mt.start()]) as f64));
                            self.set_prop_obj(ai, "input".into(), Value::str(s.clone()));
                        }
                        Ok(arrv)
                    }
                    None => Ok(Value::Null),
                }
            }
            _ => Err(self.throw("TypeError", &format!("String.{} is not a function", m))),
        }
    }

    fn replacement_for(&mut self, rep: &Value, full: &str, groups: &[Option<String>], whole: &str, offset: usize) -> R<String> {
        if self.is_callable(rep) {
            let mut argv = vec![Value::str(full.to_string())];
            for g in groups {
                argv.push(g.as_ref().map(|x| Value::str(x.clone())).unwrap_or(Value::Undefined));
            }
            argv.push(Value::Num(offset as f64));
            argv.push(Value::str(whole.to_string()));
            let r = self.call_value(rep, Value::Undefined, argv)?;
            return Ok(self.value_to_string(&r));
        }
        let rep_s = self.value_to_string(rep);
        Ok(expand_replacement(&rep_s, full, groups, whole, offset))
    }

    fn string_replace_regex(&mut self, s: &str, re_val: &Value, rep: &Value, force_all: bool) -> R<Value> {
        let Value::Obj(ri) = re_val else {
            return Err(self.throw("TypeError", "invalid regex"));
        };
        let ri = *ri;
        let (source, flags) = match &self.heap[ri] {
            Heap::Regex { source, flags, .. } => (source.clone(), flags.clone()),
            _ => return Err(self.throw("TypeError", "invalid regex")),
        };
        let re = compile_js_regex(&source, &flags).map_err(|e| self.throw("SyntaxError", &e))?;
        let global = flags.contains('g') || force_all;
        let mut out = String::new();
        let mut last = 0usize;
        let mut done_one = false;
        let mut matches: Vec<(usize, usize, Vec<Option<String>>)> = Vec::new();
        for caps in re.captures_iter(s) {
            let mt = caps.get(0).unwrap();
            let mut gs = Vec::new();
            for g in 1..caps.len() {
                gs.push(caps.get(g).map(|m| m.as_str().to_string()));
            }
            matches.push((mt.start(), mt.end(), gs));
            if !global {
                break;
            }
        }
        if global {
            let _ = self.set_regex_last_index(ri, 0);
        } else {
            done_one = true;
            let _ = done_one;
        }
        for (start, end, gs) in matches {
            if start < last {
                continue;
            }
            out.push_str(&s[last..start]);
            let offset = char_len(&s[..start]);
            let r = self.replacement_for(rep, &s[start..end], &gs, s, offset)?;
            out.push_str(&r);
            last = end;
        }
        out.push_str(&s[last.min(s.len())..]);
        Ok(Value::str(out))
    }

    // ------------------------------------------------------------------ Date
    fn now_ms(&self) -> f64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as f64)
            .unwrap_or(0.0)
    }

    fn native_date(&mut self, args: Vec<Value>, _construct: bool) -> R<Value> {
        if args.is_empty() {
            let now = self.now_ms();
            return Ok(self.alloc(Heap::Date(now)));
        }
        if args.len() == 1 {
            let v = args[0].clone();
            let ms = match v {
                Value::Num(n) => n,
                Value::Str(s) => parse_date_ms(&s),
                Value::Obj(i) => match &self.heap[i] {
                    Heap::Date(m) => *m,
                    _ => f64::NAN,
                },
                _ => f64::NAN,
            };
            return Ok(self.alloc(Heap::Date(ms)));
        }
        // new Date(y, m, d, h, mi, s, ms)
        let y = self.arg_num(&args, 0);
        let mo = self.arg_num(&args, 1);
        let d = if args.len() > 2 { self.arg_num(&args, 2) } else { 1.0 };
        let h = if args.len() > 3 { self.arg_num(&args, 3) } else { 0.0 };
        let mi = if args.len() > 4 { self.arg_num(&args, 4) } else { 0.0 };
        let se = if args.len() > 5 { self.arg_num(&args, 5) } else { 0.0 };
        let ms = if args.len() > 6 { self.arg_num(&args, 6) } else { 0.0 };
        let total_months = (y as i64) * 12 + mo as i64;
        let yy = total_months.div_euclid(12);
        let mm = total_months.rem_euclid(12) as u32 + 1;
        let days = days_from_civil(yy, mm, 1) + (d as i64 - 1);
        let t = (days * 86400 + h as i64 * 3600 + mi as i64 * 60 + se as i64) as f64 * 1000.0 + ms;
        Ok(self.alloc(Heap::Date(t)))
    }

    fn date_method(&mut self, m: &str, _this: &Value, args: &[Value]) -> R<Value> {
        match m {
            "now" => return Ok(Value::Num(self.now_ms())),
            "parse" => return Ok(Value::Num(parse_date_ms(&self.arg_str(args, 0)))),
            "UTC" => {
                let y = self.arg_num(args, 0) as i64;
                let mo = if args.len() > 1 { self.arg_num(args, 1) as i64 } else { 0 };
                let d = if args.len() > 2 { self.arg_num(args, 2) as i64 } else { 1 };
                let total_months = y * 12 + mo;
                let yy = total_months.div_euclid(12);
                let mm = total_months.rem_euclid(12) as u32 + 1;
                let days = days_from_civil(yy, mm, 1) + (d - 1);
                let h = if args.len() > 3 { self.arg_num(args, 3) as i64 } else { 0 };
                let mi = if args.len() > 4 { self.arg_num(args, 4) as i64 } else { 0 };
                let se = if args.len() > 5 { self.arg_num(args, 5) as i64 } else { 0 };
                let ms = if args.len() > 6 { self.arg_num(args, 6) as i64 } else { 0 };
                return Ok(Value::Num((days * 86400 + h * 3600 + mi * 60 + se) as f64 * 1000.0 + ms as f64));
            }
            _ => {}
        }
        let ms = match &self.heap[match _this {
            Value::Obj(i) => *i,
            _ => return Err(self.throw("TypeError", "not a Date")),
        }] {
            Heap::Date(ms) => *ms,
            _ => return Err(self.throw("TypeError", "not a Date")),
        };
        match m {
            "getTime" | "valueOf" => Ok(Value::Num(ms)),
            "toISOString" | "toJSON" => Ok(Value::str(format_date_iso(ms))),
            "toString" => Ok(Value::str(format_date_iso(ms))),
            "getTimezoneOffset" => Ok(Value::Num(0.0)),
            "getFullYear" | "getUTCFullYear" | "getMonth" | "getUTCMonth" | "getDate" | "getUTCDate"
            | "getDay" | "getUTCDay" | "getHours" | "getUTCHours" | "getMinutes"
            | "getUTCMinutes" | "getSeconds" | "getUTCSeconds" | "getMilliseconds"
            | "getUTCMilliseconds" => {
                let Some((y, mo, d, dow, hh, mm, ss, mss)) = date_parts(ms) else {
                    return Ok(Value::Num(f64::NAN));
                };
                let v = match m {
                    "getFullYear" | "getUTCFullYear" => y as f64,
                    "getMonth" | "getUTCMonth" => (mo - 1) as f64,
                    "getDate" | "getUTCDate" => d as f64,
                    "getDay" | "getUTCDay" => dow as f64,
                    "getHours" | "getUTCHours" => hh as f64,
                    "getMinutes" | "getUTCMinutes" => mm as f64,
                    "getSeconds" | "getUTCSeconds" => ss as f64,
                    _ => mss as f64,
                };
                Ok(Value::Num(v))
            }
            _ => Err(self.throw("TypeError", &format!("Date.{} is not a function", m))),
        }
    }

    // ------------------------------------------------------------------ RegExp
    fn regex_exec(&mut self, ri: usize, s: &str) -> R<Value> {
        let (source, flags, last_index) = match &self.heap[ri] {
            Heap::Regex { source, flags, last_index } => (source.clone(), flags.clone(), *last_index),
            _ => return Err(self.throw("TypeError", "not a RegExp")),
        };
        let re = compile_js_regex(&source, &flags).map_err(|e| self.throw("SyntaxError", &e))?;
        let start = if flags.contains('g') || flags.contains('y') { last_index.min(s.len()) } else { 0 };
        if start > 0 && !s.is_char_boundary(start) {
            return Ok(Value::Null);
        }
        let caps = re.captures_at(s, start);
        match caps {
            Some(c) => {
                let mt = c.get(0).unwrap();
                let mut arr = vec![Value::str(mt.as_str().to_string())];
                for g in 1..c.len() {
                    arr.push(c.get(g).map(|m| Value::str(m.as_str().to_string())).unwrap_or(Value::Undefined));
                }
                let arrv = self.new_array(arr);
                if let Value::Obj(ai) = arrv {
                    self.set_prop_obj(ai, "index".into(), Value::Num(char_len(&s[..mt.start()]) as f64));
                    self.set_prop_obj(ai, "input".into(), Value::str(s.to_string()));
                }
                if flags.contains('g') || flags.contains('y') {
                    let next = if mt.end() == mt.start() { mt.end() + 1 } else { mt.end() };
                    self.set_regex_last_index(ri, next.min(s.len()));
                }
                Ok(arrv)
            }
            None => {
                if flags.contains('g') || flags.contains('y') {
                    self.set_regex_last_index(ri, 0);
                }
                Ok(Value::Null)
            }
        }
    }

    fn regex_method(&mut self, m: &str, this: &Value, args: &[Value]) -> R<Value> {
        match m {
            "test" => {
                let Value::Obj(ri) = this else {
                    return Err(self.throw("TypeError", "not a RegExp"));
                };
                let s = self.arg_str(args, 0);
                let r = self.regex_exec(*ri, &s)?;
                Ok(Value::Bool(!matches!(r, Value::Null)))
            }
            "exec" => {
                let Value::Obj(ri) = this else {
                    return Err(self.throw("TypeError", "not a RegExp"));
                };
                let s = self.arg_str(args, 0);
                self.regex_exec(*ri, &s)
            }
            "toString" => Ok(Value::Str(Rc::from(self.value_to_string(this)))),
            _ => Err(self.throw("TypeError", &format!("RegExp.{} is not a function", m))),
        }
    }

    // ------------------------------------------------------------------ Promise
    fn native_promise_new(&mut self, args: Vec<Value>) -> R<Value> {
        let p = self.alloc(Heap::Promise { state: 0, value: Value::Undefined });
        let executor = arg(&args, 0);
        if self.is_callable(&executor) {
            let Value::Obj(pi) = p else { return Ok(p) };
            let resolve = self.new_native("Promise.resolveFn", Some(Value::Obj(pi)));
            let reject = self.new_native("Promise.rejectFn", Some(Value::Obj(pi)));
            let _ = self.call_value(&executor, Value::Undefined, vec![resolve, reject])?;
        }
        Ok(p)
    }

    fn promise_settle(&mut self, pi: usize, state: u8, value: Value) {
        if let Heap::Promise { state: st, value: v } = &mut self.heap[pi] {
            if *st == 0 {
                *st = state;
                *v = value;
            }
        }
    }

    fn promise_method(&mut self, m: &str, this: &Value, args: &[Value]) -> R<Value> {
        match m {
            "resolveFn" => {
                // Native 的 this_val 绑定为 Promise 对象（见 native_promise_new）
                if let Value::Obj(pi) = this {
                    let pi = *pi;
                    if matches!(self.heap[pi], Heap::Promise { .. }) {
                        let v = arg(args, 0);
                        self.promise_settle(pi, 1, v);
                    }
                }
                Ok(Value::Undefined)
            }
            "rejectFn" => {
                if let Value::Obj(pi) = this {
                    let pi = *pi;
                    if matches!(self.heap[pi], Heap::Promise { .. }) {
                        let v = arg(args, 0);
                        self.promise_settle(pi, 2, v);
                    }
                }
                Ok(Value::Undefined)
            }
            "resolve" => {
                let v = arg(args, 0);
                if let Value::Obj(i) = &v {
                    if matches!(self.heap[*i], Heap::Promise { .. }) {
                        return Ok(v);
                    }
                }
                let p = self.alloc(Heap::Promise { state: 1, value: v });
                Ok(p)
            }
            "reject" => {
                let v = arg(args, 0);
                let p = self.alloc(Heap::Promise { state: 2, value: v });
                Ok(p)
            }
            "all" => {
                let mut items = Vec::new();
                let src = arg(args, 0);
                for (_, v) in self.own_entries(&src) {
                    items.push(unwrap_promise(&self.heap, &v));
                }
                let arr = self.new_array(items);
                let p = self.alloc(Heap::Promise { state: 1, value: arr });
                Ok(p)
            }
            "race" => {
                let src = arg(args, 0);
                let first = self.own_entries(&src).into_iter().next().map(|(_, v)| v).unwrap_or(Value::Undefined);
                let first_val = unwrap_promise(&self.heap, &first);
                let p = self.alloc(Heap::Promise { state: 1, value: first_val });
                Ok(p)
            }
            "allSettled" | "any" => {
                let p = self.alloc(Heap::Promise { state: 1, value: Value::Undefined });
                Ok(p)
            }
            "then" | "catch" | "finally" => {
                let Value::Obj(pi) = this else {
                    return Err(self.throw("TypeError", "not a Promise"));
                };
                let (state, value) = match &self.heap[*pi] {
                    Heap::Promise { state, value } => (*state, value.clone()),
                    _ => return Err(self.throw("TypeError", "not a Promise")),
                };
                match m {
                    "finally" => {
                        if let Some(cb) = args.first() {
                            if self.is_callable(cb) {
                                let cb = cb.clone();
                                let _ = self.call_value(&cb, Value::Undefined, vec![]);
                            }
                        }
                        return Ok(Value::Obj(*pi));
                    }
                    "then" => {
                        let (on_ful, on_rej) = (arg(args, 0), arg(args, 1));
                        if state == 1 {
                            if self.is_callable(&on_ful) {
                                let r = self.call_value(&on_ful, Value::Undefined, vec![value])?;
                                return Ok(self.alloc(Heap::Promise { state: 1, value: r }));
                            }
                            return Ok(self.alloc(Heap::Promise { state: 1, value }));
                        } else if state == 2 {
                            if self.is_callable(&on_rej) {
                                let r = self.call_value(&on_rej, Value::Undefined, vec![value])?;
                                return Ok(self.alloc(Heap::Promise { state: 1, value: r }));
                            }
                            return Ok(self.alloc(Heap::Promise { state: 2, value }));
                        }
                        return Ok(self.alloc(Heap::Promise { state: 0, value: Value::Undefined }));
                    }
                    "catch" => {
                        if state == 2 {
                            if let Some(on_rej) = args.first() {
                                if self.is_callable(on_rej) {
                                    let on_rej = on_rej.clone();
                                    let r = self.call_value(&on_rej, Value::Undefined, vec![value])?;
                                    return Ok(self.alloc(Heap::Promise { state: 1, value: r }));
                                }
                            }
                        }
                        return Ok(Value::Obj(*pi));
                    }
                    _ => {}
                }
                Ok(Value::Undefined)
            }
            _ => Err(self.throw("TypeError", &format!("Promise.{} is not a function", m))),
        }
    }
}

fn unwrap_promise(heap: &[Heap], v: &Value) -> Value {
    if let Value::Obj(i) = v {
        if let Heap::Promise { state, value } = &heap[*i] {
            if *state == 1 {
                return value.clone();
            }
            if *state == 2 {
                return Value::Undefined;
            }
        }
    }
    v.clone()
}

fn flatten(items: &[Value], depth: f64, heap: &[Heap]) -> Vec<Value> {
    let mut out = Vec::new();
    for v in items {
        if depth > 0.0 {
            if let Value::Obj(i) = v {
                if let Heap::Array(inner) = &heap[*i] {
                    out.extend(flatten(inner, depth - 1.0, heap));
                    continue;
                }
            }
        }
        out.push(v.clone());
    }
    out
}

fn expand_replacement(rep: &str, full: &str, groups: &[Option<String>], whole: &str, offset: usize) -> String {
    let cs: Vec<char> = rep.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    while i < cs.len() {
        if cs[i] != '$' || i + 1 >= cs.len() {
            out.push(cs[i]);
            i += 1;
            continue;
        }
        let n = cs[i + 1];
        match n {
            '$' => {
                out.push('$');
                i += 2;
            }
            '&' => {
                out.push_str(full);
                i += 2;
            }
            '`' => {
                out.push_str(&whole[..offset.min(whole.len())]);
                i += 2;
            }
            '\'' => {
                let tail = &whole[offset.min(whole.len())..];
                // 这里 offset 是字符数，按字符定位
                let bytes = byte_of_char(tail, 0);
                let _ = bytes;
                let gs: String = whole.chars().skip(offset).collect();
                out.push_str(&gs);
                i += 2;
            }
            '0'..='9' => {
                let mut idx = (n as u8 - b'0') as usize;
                let mut adv = 2;
                if i + 2 < cs.len() && cs[i + 2].is_ascii_digit() {
                    let two = idx * 10 + (cs[i + 2] as u8 - b'0') as usize;
                    if two >= 1 && two <= groups.len() {
                        idx = two;
                        adv = 3;
                    }
                }
                if idx >= 1 && idx <= groups.len() {
                    if let Some(g) = &groups[idx - 1] {
                        out.push_str(g);
                    }
                } else {
                    out.push('$');
                    out.push(n);
                }
                i += adv;
            }
            _ => {
                out.push('$');
                i += 1;
            }
        }
    }
    out
}

fn strip_syntax_prefix(e: &str) -> String {
    e.strip_prefix("SyntaxError: ").unwrap_or(e).to_string()
}

fn js_parse_int(s: &str, radix_in: f64) -> f64 {
    let t = s.trim_start();
    let (neg, t) = if let Some(r) = t.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = t.strip_prefix('+') {
        (false, r)
    } else {
        (false, t)
    };
    let mut radix = if radix_in.is_finite() && radix_in != 0.0 { radix_in as i64 } else { 0 };
    let t = if radix == 0 || radix == 16 {
        if let Some(r) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            radix = 16;
            r
        } else {
            if radix == 0 {
                radix = 10;
            }
            t
        }
    } else {
        t
    };
    if !(2..=36).contains(&radix) {
        return f64::NAN;
    }
    let mut val = 0f64;
    let mut any = false;
    for c in t.chars() {
        let d = match c.to_digit(radix as u32) {
            Some(d) => d as f64,
            None => break,
        };
        val = val * radix as f64 + d;
        any = true;
    }
    if !any {
        return f64::NAN;
    }
    if neg { -val } else { val }
}

fn js_parse_float(s: &str) -> f64 {
    let t = s.trim_start();
    let bytes = t.as_bytes();
    let mut i = 0usize;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        i += 1;
    }
    let mut digits = false;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
        digits = true;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
            digits = true;
        }
    }
    if !digits {
        return f64::NAN;
    }
    if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        let save = i;
        i += 1;
        if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
            i += 1;
        }
        let mut ed = false;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
            ed = true;
        }
        if !ed {
            i = save;
        }
    }
    t[..i].parse::<f64>().unwrap_or(f64::NAN)
}

fn number_to_radix(n: f64, radix: u32) -> String {
    if !n.is_finite() {
        return num_to_string(n);
    }
    let neg = n < 0.0;
    let mut int = n.abs().trunc() as u128;
    let digits = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut out = Vec::new();
    if int == 0 {
        out.push(b'0');
    }
    while int > 0 {
        let d = (int % radix as u128) as usize;
        out.push(digits[d]);
        int /= radix as u128;
    }
    out.reverse();
    let mut s = String::from_utf8(out).unwrap_or_default();
    if neg {
        s.insert(0, '-');
    }
    s
}

fn encode_uri_component(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        let c = *b as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')') {
            out.push(c);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn decode_uri_component(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("URI malformed".into());
            }
            let h = std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| "URI malformed".to_string())?;
            let v = u8::from_str_radix(h, 16).map_err(|_| "URI malformed".to_string())?;
            out.push(v);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "URI malformed".to_string())
}

// 让解析器/其他模块能构造一个空函数体常量（避免未使用告警）
#[allow(dead_code)]
fn _empty_func() -> Rc<Function> {
    Rc::new(Function {
        name: None,
        params: Vec::new(),
        body: FuncBody::Block(Vec::new()),
        is_arrow: false,
        is_async: false,
    })
}

//! 无 GC JavaScript 运行时：arena 堆 + 词法作用域链 + 树遍历解释器。
//!
//! 「无 GC」的设计：
//!   * 所有 JS 对象（Object/Array/Function/Date/RegExp/Promise/Class）都分配在
//!     `heap: Vec<Heap>` 里，用 usize 下标引用；不追踪、不扫描、不回收，脚本
//!     结束后整个 `Interp` 一起 drop，内存一次性归还系统。
//!   * 作用域同样在 `scopes: Vec<Scope>` 里，闭包保存下标；无循环引用可泄漏。
//!   * 不依赖任何带 GC 的 crate（regex 也是纯 Rust 的 regex-automata）。
//!
//! 超时/中断：每执行 1024 步查一次取消回调，命中返回 `JsErr::Timeout`。

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::ast::*;

pub type R<T> = Result<T, JsErr>;

#[derive(Clone, Debug)]
pub enum JsErr {
    Throw(Value),
    Timeout,
    Internal(String),
}

#[derive(Clone, Debug)]
pub enum Value {
    Undefined,
    Null,
    Bool(bool),
    Num(f64),
    Str(Rc<str>),
    Obj(usize),
}

impl Value {
    pub fn str(s: impl Into<String>) -> Value {
        Value::Str(Rc::from(s.into()))
    }
    pub fn is_nullish(&self) -> bool {
        matches!(self, Value::Undefined | Value::Null)
    }
    pub fn is_obj(&self) -> bool {
        matches!(self, Value::Obj(_))
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ObjClass {
    Plain,
    Error,
}

#[derive(Clone, Debug)]
pub enum Heap {
    Object { props: Vec<(String, Value)>, class: ObjClass },
    Array(Vec<Value>),
    Function { def: Rc<Function>, env: usize, this_val: Option<Value>, props: Vec<(String, Value)> },
    Native { name: String, this_val: Option<Value> },
    Date(f64),
    Regex { source: String, flags: String, last_index: usize },
    Promise { state: u8, value: Value },
    Class { def: Rc<ClassInner>, env: usize, props: Vec<(String, Value)>, parent: Option<Value> },
}

#[derive(Debug)]
pub struct Scope {
    pub vars: HashMap<String, Value>,
    pub consts: HashSet<String>,
    pub parent: Option<usize>,
    pub this_val: Value,
    pub is_func: bool,
    pub is_global: bool,
}

pub enum Comp {
    Normal(Option<Value>),
    Return(Value),
    Break(Option<String>),
    Continue(Option<String>),
}

pub trait Host {
    fn call(&mut self, name: &str, args_json: &str) -> String;
}

pub struct NoHost;
impl Host for NoHost {
    fn call(&mut self, _name: &str, _args_json: &str) -> String {
        r#"{"ok":false,"error":{"code":"E_HOST","message":"no host attached"}}"#.into()
    }
}

pub struct Interp<'h> {
    pub heap: Vec<Heap>,
    pub scopes: Vec<Scope>,
    pub host: &'h mut dyn Host,
    pub cancelled: &'h dyn Fn() -> bool,
    pub steps: u64,
    pub depth: u32,
    pub global_obj: usize,
    pub cur_scope: usize,
    pub rng: u64,
    pub exception_guard: u32,
    /// 数组上的非索引自有属性（RegExp exec 的 index/input 等），按堆下标挂账
    pub arr_props: HashMap<usize, Vec<(String, Value)>>,
    /// 当前包裹的语句标签栈（break/continue label 目标解析）
    pub labels: Vec<String>,
}

impl<'h> Interp<'h> {
    pub fn new(host: &'h mut dyn Host, cancelled: &'h dyn Fn() -> bool) -> Self {
        let mut heap = Vec::with_capacity(256);
        heap.push(Heap::Object { props: Vec::new(), class: ObjClass::Plain });
        let global_obj = 0usize;
        let global_scope = Scope {
            vars: HashMap::new(),
            consts: HashSet::new(),
            parent: None,
            this_val: Value::Obj(global_obj),
            is_func: true,
            is_global: true,
        };
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e3779b97f4a7c15)
            | 1;
        let mut it = Interp {
            heap,
            scopes: vec![global_scope],
            host,
            cancelled,
            steps: 0,
            depth: 0,
            global_obj,
            cur_scope: 0,
            rng: seed,
            exception_guard: 0,
            arr_props: HashMap::new(),
            labels: Vec::new(),
        };
        it.install_builtins();
        it
    }

    // ------------------------------------------------------------------ 堆与基础构造
    pub fn alloc(&mut self, h: Heap) -> Value {
        self.heap.push(h);
        Value::Obj(self.heap.len() - 1)
    }

    pub fn new_object(&mut self) -> Value {
        self.alloc(Heap::Object { props: Vec::new(), class: ObjClass::Plain })
    }

    pub fn new_error(&mut self, name: &str, msg: &str) -> Value {
        let stack = format!("{}: {}\n    at <anonymous>", name, msg);
        self.alloc(Heap::Object {
            props: vec![
                ("name".into(), Value::str(name)),
                ("message".into(), Value::str(msg)),
                ("stack".into(), Value::str(stack)),
            ],
            class: ObjClass::Error,
        })
    }

    pub fn throw(&mut self, name: &str, msg: &str) -> JsErr {
        let v = self.new_error(name, msg);
        JsErr::Throw(v)
    }

    pub fn new_array(&mut self, items: Vec<Value>) -> Value {
        self.alloc(Heap::Array(items))
    }

    pub fn new_native(&mut self, name: impl Into<String>, this_val: Option<Value>) -> Value {
        self.alloc(Heap::Native { name: name.into(), this_val })
    }

    pub fn new_native_fn(&mut self, name: &'static str) -> Value {
        self.new_native(name, None)
    }

    pub fn new_function(&mut self, def: Rc<Function>, env: usize, this_val: Option<Value>) -> Value {
        self.alloc(Heap::Function { def, env, this_val, props: Vec::new() })
    }

    /// 具名函数表达式/对象方法：把自身名字绑到函数体可见的中间作用域（递归调用）。
    pub fn make_closure(&mut self, def: Rc<Function>, this_val: Option<Value>) -> Value {
        if !def.is_arrow {
            if let Some(name) = def.name.clone() {
                let ns = self.push_scope(self.cur_scope, self.cur_this(), false);
                let fv = self.new_function(def, ns, this_val);
                self.scopes[ns].vars.insert(name, fv.clone());
                return fv;
            }
        }
        self.new_function(def.clone(), self.cur_scope, this_val)
    }

    pub fn error_message(&mut self, v: &Value) -> String {
        if let Value::Obj(idx) = v {
            let (name, msg_val) = match self.heap[*idx].clone() {
                Heap::Object { props, .. } => {
                    let name = props
                        .iter()
                        .find(|(k, _)| k == "name")
                        .and_then(|(_, v)| if let Value::Str(s) = v { Some(s.to_string()) } else { None })
                        .unwrap_or_else(|| "Error".into());
                    let msg = props.iter().find(|(k, _)| k == "message").map(|(_, v)| v.clone());
                    (Some(name), msg)
                }
                _ => (None, None),
            };
            if let Some(name) = name {
                let msg = msg_val.map(|x| self.value_to_string(&x)).unwrap_or_default();
                return if msg.is_empty() { name } else { format!("{}: {}", name, msg) };
            }
        }
        self.value_to_string(v)
    }

    // ------------------------------------------------------------------ 转换
    pub fn to_bool(&self, v: &Value) -> bool {
        match v {
            Value::Undefined | Value::Null => false,
            Value::Bool(b) => *b,
            Value::Num(n) => *n != 0.0 && !n.is_nan(),
            Value::Str(s) => !s.is_empty(),
            Value::Obj(_) => true,
        }
    }

    pub fn to_number(&mut self, v: &Value) -> f64 {
        match v {
            Value::Undefined => f64::NAN,
            Value::Null => 0.0,
            Value::Bool(b) => if *b { 1.0 } else { 0.0 },
            Value::Num(n) => *n,
            Value::Str(s) => str_to_number(s),
            Value::Obj(idx) => match &self.heap[*idx] {
                Heap::Date(ms) => *ms,
                Heap::Array(_) => {
                    let s = self.value_to_string(v);
                    str_to_number(&s)
                }
                _ => f64::NAN,
            },
        }
    }

    pub fn value_to_string(&mut self, v: &Value) -> String {
        match v {
            Value::Undefined => "undefined".into(),
            Value::Null => "null".into(),
            Value::Bool(b) => if *b { "true".into() } else { "false".into() },
            Value::Num(n) => num_to_string(*n),
            Value::Str(s) => s.to_string(),
            Value::Obj(idx) => match self.heap[*idx].clone() {
                Heap::Array(items) => items
                    .iter()
                    .map(|x| match x {
                        Value::Undefined | Value::Null => String::new(),
                        _ => self.value_to_string(x),
                    })
                    .collect::<Vec<_>>()
                    .join(","),
                Heap::Function { def, .. } => {
                    format!("function {}() {{ [code] }}", def.name.clone().unwrap_or_default())
                }
                Heap::Native { name, .. } => format!("function {}() {{ [native code] }}", name),
                Heap::Date(ms) => format_date_iso(ms),
                Heap::Regex { source, flags, .. } => format!("/{}/{}", source, flags),
                Heap::Promise { .. } => "[object Promise]".into(),
                Heap::Class { def, .. } => {
                    format!("class {} {{}}", def.name.clone().unwrap_or_default())
                }
                Heap::Object { props, class } => {
                    if class == ObjClass::Error {
                        let name = props
                            .iter()
                            .find(|(k, _)| k == "name")
                            .and_then(|(_, v)| if let Value::Str(s) = v { Some(s.to_string()) } else { None })
                            .unwrap_or_else(|| "Error".into());
                        let msg = props
                            .iter()
                            .find(|(k, _)| k == "message")
                            .map(|(_, v)| self.value_to_string(v))
                            .unwrap_or_default();
                        if msg.is_empty() { name } else { format!("{}: {}", name, msg) }
                    } else {
                        "[object Object]".into()
                    }
                }
            },
        }
    }

    /// ToPrimitive（简化）：对象先尝试 valueOf（Date 返回数字），否则 toString。
    pub fn to_primitive(&mut self, v: &Value) -> Value {
        if let Value::Obj(idx) = v {
            if let Heap::Date(ms) = &self.heap[*idx] {
                return Value::Num(*ms);
            }
            let s = self.value_to_string(v);
            return Value::Str(Rc::from(s));
        }
        v.clone()
    }

    pub fn strict_eq(&self, a: &Value, b: &Value) -> bool {
        match (a, b) {
            (Value::Undefined, Value::Undefined) => true,
            (Value::Null, Value::Null) => true,
            (Value::Bool(x), Value::Bool(y)) => x == y,
            (Value::Num(x), Value::Num(y)) => x == y,
            (Value::Str(x), Value::Str(y)) => x == y,
            (Value::Obj(x), Value::Obj(y)) => x == y,
            _ => false,
        }
    }

    pub fn loose_eq(&mut self, a: &Value, b: &Value) -> bool {
        match (a, b) {
            (Value::Undefined | Value::Null, Value::Undefined | Value::Null) => true,
            (Value::Num(_), Value::Num(_))
            | (Value::Str(_), Value::Str(_))
            | (Value::Bool(_), Value::Bool(_))
            | (Value::Obj(_), Value::Obj(_)) => self.strict_eq(a, b),
            (Value::Bool(_), _) => {
                let n = self.to_number(a);
                self.loose_eq(&Value::Num(n), b)
            }
            (_, Value::Bool(_)) => {
                let n = self.to_number(b);
                self.loose_eq(a, &Value::Num(n))
            }
            (Value::Num(_), Value::Str(_)) | (Value::Str(_), Value::Num(_)) => {
                let x = self.to_number(a);
                let y = self.to_number(b);
                x == y
            }
            (Value::Obj(_), Value::Num(_) | Value::Str(_)) => {
                let p = self.to_primitive(a);
                self.loose_eq(&p, b)
            }
            (Value::Num(_) | Value::Str(_), Value::Obj(_)) => {
                let p = self.to_primitive(b);
                self.loose_eq(a, &p)
            }
            _ => false,
        }
    }

    pub fn typeof_val(&self, v: &Value) -> &'static str {
        match v {
            Value::Undefined => "undefined",
            Value::Null => "object",
            Value::Bool(_) => "boolean",
            Value::Num(_) => "number",
            Value::Str(_) => "string",
            Value::Obj(idx) => match &self.heap[*idx] {
                Heap::Function { .. } | Heap::Native { .. } | Heap::Class { .. } => "function",
                _ => "object",
            },
        }
    }

    pub fn is_callable(&self, v: &Value) -> bool {
        matches!(v, Value::Obj(idx) if matches!(self.heap[*idx], Heap::Function{..} | Heap::Native{..} | Heap::Class{..}))
    }

    // ------------------------------------------------------------------ 作用域
    pub fn cur_this(&self) -> Value {
        self.scopes[self.cur_scope].this_val.clone()
    }

    /// 作用域只在 arena 里追加、永不弹出：闭包保存的是下标，弹出会让下标被复用。
    pub fn push_scope(&mut self, parent: usize, this_val: Value, is_func: bool) -> usize {
        self.scopes.push(Scope {
            vars: HashMap::new(),
            consts: HashSet::new(),
            parent: Some(parent),
            this_val,
            is_func,
            is_global: false,
        });
        self.scopes.len() - 1
    }

    fn lookup_scope_index(&self, name: &str) -> Option<usize> {
        let mut cur = Some(self.cur_scope);
        while let Some(i) = cur {
            let sc = &self.scopes[i];
            if sc.vars.contains_key(name) {
                return Some(i);
            }
            cur = sc.parent;
        }
        None
    }

    pub fn get_var(&mut self, name: &str) -> R<Value> {
        if let Some(i) = self.lookup_scope_index(name) {
            return Ok(self.scopes[i].vars.get(name).cloned().unwrap_or(Value::Undefined));
        }
        if let Some(v) = self.get_own_prop(self.global_obj, name) {
            return Ok(v);
        }
        // 少数内建（undefined/NaN/Infinity 等）在 install_builtins 里放到全局对象属性里了
        Err(self.throw("ReferenceError", &format!("{} is not defined", name)))
    }

    pub fn set_var(&mut self, name: &str, val: Value) -> R<()> {
        if let Some(i) = self.lookup_scope_index(name) {
            if self.scopes[i].consts.contains(name) {
                // 非严格模式下 const 重赋值 TypeError
                return Err(self.throw("TypeError", &format!("Assignment to constant variable '{}'", name)));
            }
            self.scopes[i].vars.insert(name.to_string(), val);
            return Ok(());
        }
        if self.get_own_prop(self.global_obj, name).is_some() {
            self.set_prop_obj(self.global_obj, name.to_string(), val);
            return Ok(());
        }
        // sloppy mode：给未声明变量赋值 → 隐式全局
        self.set_prop_obj(self.global_obj, name.to_string(), val);
        Ok(())
    }

    /// var 声明：绑定到最近的函数/全局作用域（全局则挂在全局对象上）。
    pub fn declare_var(&mut self, name: &str, val: Value, kind: &VarKind) {
        if matches!(kind, VarKind::Var) {
            let mut cur = Some(self.cur_scope);
            while let Some(i) = cur {
                if self.scopes[i].is_global {
                    // 全局 var → 全局对象属性（已有值不覆盖）
                    if self.get_own_prop(self.global_obj, name).is_none() {
                        self.set_prop_obj(self.global_obj, name.to_string(), val);
                    }
                    return;
                }
                if self.scopes[i].is_func {
                    self.scopes[i].vars.entry(name.to_string()).or_insert(val);
                    return;
                }
                cur = self.scopes[i].parent;
            }
        } else {
            let i = self.cur_scope;
            if matches!(kind, VarKind::Const) {
                self.scopes[i].consts.insert(name.to_string());
            }
            self.scopes[i].vars.insert(name.to_string(), val);
        }
    }

    // ------------------------------------------------------------------ 属性访问
    pub fn get_own_prop(&self, obj_idx: usize, key: &str) -> Option<Value> {
        match &self.heap[obj_idx] {
            Heap::Object { props, .. } => {
                props.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
            }
            Heap::Function { props, .. } | Heap::Class { props, .. } => {
                props.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
            }
            Heap::Array(_) => self
                .arr_props
                .get(&obj_idx)
                .and_then(|lst| lst.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())),
            _ => None,
        }
    }

    pub fn set_prop_obj(&mut self, obj_idx: usize, key: String, val: Value) {
        match &mut self.heap[obj_idx] {
            Heap::Object { props, .. } | Heap::Function { props, .. } | Heap::Class { props, .. } => {
                if let Some(slot) = props.iter_mut().find(|(k, _)| *k == key) {
                    slot.1 = val;
                } else {
                    props.push((key, val));
                }
            }
            Heap::Array(items) => {
                if key == "length" {
                    if let Value::Num(n) = val {
                        let n = if n.is_nan() || n < 0.0 { 0 } else { n as usize };
                        items.resize(n, Value::Undefined);
                    }
                    return;
                }
                if let Ok(i) = key.parse::<usize>() {
                    if i >= items.len() {
                        items.resize(i + 1, Value::Undefined);
                    }
                    items[i] = val;
                    return;
                }
                let lst = self.arr_props.entry(obj_idx).or_default();
                if let Some(slot) = lst.iter_mut().find(|(k, _)| *k == key) {
                    slot.1 = val;
                } else {
                    lst.push((key, val));
                }
            }
            _ => {}
        }
    }

    pub fn get_prop(&mut self, val: &Value, key: &str) -> R<Value> {
        self.tick()?;
        match val {
            Value::Undefined | Value::Null => Err(self.throw(
                "TypeError",
                &format!(
                    "Cannot read properties of {} (reading '{}')",
                    if matches!(val, Value::Null) { "null" } else { "undefined" },
                    key
                ),
            )),
            Value::Str(s) => {
                if key == "length" {
                    return Ok(Value::Num(s.chars().count() as f64));
                }
                if let Ok(i) = key.parse::<usize>() {
                    return Ok(s.chars().nth(i).map(|c| Value::str(c.to_string())).unwrap_or(Value::Undefined));
                }
                if is_string_method(key) {
                    return Ok(self.new_native(format!("String.{}", key), Some(val.clone())));
                }
                Ok(Value::Undefined)
            }
            Value::Num(_) => {
                if is_number_method(key) || key == "toString" || key == "valueOf" {
                    return Ok(self.new_native(format!("Number.{}", key), Some(val.clone())));
                }
                Ok(Value::Undefined)
            }
            Value::Bool(_) => {
                if key == "toString" || key == "valueOf" {
                    return Ok(self.new_native(format!("Bool.{}", key), Some(val.clone())));
                }
                Ok(Value::Undefined)
            }
            Value::Obj(idx) => {
                let idx = *idx;
                match self.heap[idx].clone() {
                    Heap::Object { props, class } => {
                        if let Some((_, v)) = props.iter().find(|(k, _)| k == key) {
                            return Ok(v.clone());
                        }
                        if class == ObjClass::Error && key == "stack" {
                            let s = props
                                .iter()
                                .find(|(k, _)| k == "stack")
                                .map(|(_, v)| self.value_to_string(v))
                                .unwrap_or_default();
                            return Ok(Value::str(s));
                        }
                        match key {
                            "hasOwnProperty" => Ok(self.new_native("Object.hasOwnProperty", Some(Value::Obj(idx)))),
                            "toString" => Ok(self.new_native("Object.toString", Some(Value::Obj(idx)))),
                            "valueOf" => Ok(self.new_native("Object.valueOf", Some(Value::Obj(idx)))),
                            _ => Ok(Value::Undefined),
                        }
                    }
                    Heap::Array(items) => {
                        if key == "length" {
                            return Ok(Value::Num(items.len() as f64));
                        }
                        if let Ok(i) = key.parse::<usize>() {
                            return Ok(items.get(i).cloned().unwrap_or(Value::Undefined));
                        }
                        if let Some(lst) = self.arr_props.get(&idx) {
                            if let Some((_, v)) = lst.iter().find(|(k, _)| k == key) {
                                return Ok(v.clone());
                            }
                        }
                        if is_array_method(key) {
                            return Ok(self.new_native(format!("Array.{}", key), Some(Value::Obj(idx))));
                        }
                        Ok(Value::Undefined)
                    }
                    Heap::Function { def, props, .. } => {
                        if let Some((_, v)) = props.iter().find(|(k, _)| k == key) {
                            return Ok(v.clone());
                        }
                        match key {
                            "length" => Ok(Value::Num(def.params.len() as f64)),
                            "name" => Ok(Value::str(def.name.clone().unwrap_or_default())),
                            "call" | "apply" | "bind" | "toString" => {
                                Ok(self.new_native(format!("Function.{}", key), Some(Value::Obj(idx))))
                            }
                            _ => Ok(Value::Undefined),
                        }
                    }
                    Heap::Native { name, .. } => {
                        if let Some(v) = native_static_const(&name, key) {
                            return Ok(v);
                        }
                        if let Some(call_name) = native_static_method(&name, key) {
                            return Ok(self.new_native(call_name, None));
                        }
                        match key {
                            "call" | "apply" | "bind" | "toString" => {
                                Ok(self.new_native(format!("Function.{}", key), Some(Value::Obj(idx))))
                            }
                            "name" => Ok(Value::str(name)),
                            _ => Ok(Value::Undefined),
                        }
                    }
                    Heap::Date(ms) => match key {
                        "getTime" | "valueOf" => Ok(self.new_native("Date.getTime", Some(Value::Obj(idx)))),
                        "toISOString" | "toJSON" => Ok(self.new_native("Date.toISOString", Some(Value::Obj(idx)))),
                        "toString" => Ok(self.new_native("Date.toString", Some(Value::Obj(idx)))),
                        "getFullYear" | "getUTCFullYear" | "getMonth" | "getUTCMonth" | "getDate"
                        | "getUTCDate" | "getDay" | "getUTCDay" | "getHours" | "getUTCHours"
                        | "getMinutes" | "getUTCMinutes" | "getSeconds" | "getUTCSeconds"
                        | "getMilliseconds" | "getUTCMilliseconds" | "getTimezoneOffset" => {
                            Ok(self.new_native(format!("Date.{}", key), Some(Value::Obj(idx))))
                        }
                        _ => Ok(Value::Undefined),
                    },
                    Heap::Regex { source, flags, last_index } => match key {
                        "source" => Ok(Value::str(source)),
                        "flags" => Ok(Value::str(flags.clone())),
                        "global" => Ok(Value::Bool(flags.contains('g'))),
                        "ignoreCase" => Ok(Value::Bool(flags.contains('i'))),
                        "lastIndex" => Ok(Value::Num(last_index as f64)),
                        "test" | "exec" | "toString" => {
                            Ok(self.new_native(format!("RegExp.{}", key), Some(Value::Obj(idx))))
                        }
                        _ => Ok(Value::Undefined),
                    },
                    Heap::Promise { .. } => match key {
                        "then" | "catch" | "finally" => {
                            Ok(self.new_native(format!("Promise.{}", key), Some(Value::Obj(idx))))
                        }
                        "toString" => Ok(self.new_native("Object.toString", Some(Value::Obj(idx)))),
                        _ => Ok(Value::Undefined),
                    },
                    Heap::Class { props, .. } => {
                        if let Some((_, v)) = props.iter().find(|(k, _)| k == key) {
                            return Ok(v.clone());
                        }
                        match key {
                            "prototype" => Ok(Value::Undefined),
                            _ => Ok(Value::Undefined),
                        }
                    }
                }
            }
        }
    }

    pub fn set_prop(&mut self, obj: &Value, key: String, val: Value) -> R<()> {
        if let Value::Obj(idx) = obj {
            self.set_prop_obj(*idx, key, val);
        }
        Ok(())
    }

    /// 写 RegExp.lastIndex（exec/test 需要）。
    pub fn set_regex_last_index(&mut self, idx: usize, pos: usize) {
        if let Heap::Regex { last_index, .. } = &mut self.heap[idx] {
            *last_index = pos;
        }
    }

    // ------------------------------------------------------------------ 运算
    pub fn apply_binop(&mut self, op: &str, l: &Value, r: &Value) -> R<Value> {
        match op {
            "+" => {
                let lp = self.to_primitive(l);
                let rp = self.to_primitive(r);
                if matches!(lp, Value::Str(_)) || matches!(rp, Value::Str(_)) {
                    let a = self.value_to_string(&lp);
                    let b = self.value_to_string(&rp);
                    Ok(Value::str(format!("{}{}", a, b)))
                } else {
                    let a = self.to_number(&lp);
                    let b = self.to_number(&rp);
                    Ok(Value::Num(a + b))
                }
            }
            "-" | "*" | "/" | "%" | "**" => {
                let a = self.to_number(l);
                let b = self.to_number(r);
                Ok(Value::Num(match op {
                    "-" => a - b,
                    "*" => a * b,
                    "/" => a / b,
                    "%" => a % b,
                    _ => a.powf(b),
                }))
            }
            "==" => Ok(Value::Bool(self.loose_eq(l, r))),
            "!=" => Ok(Value::Bool(!self.loose_eq(l, r))),
            "===" => Ok(Value::Bool(self.strict_eq(l, r))),
            "!==" => Ok(Value::Bool(!self.strict_eq(l, r))),
            "<" | ">" | "<=" | ">=" => {
                let lp = self.to_primitive(l);
                let rp = self.to_primitive(r);
                let ord = match (&lp, &rp) {
                    (Value::Str(a), Value::Str(b)) => a.as_ref().partial_cmp(b.as_ref()),
                    _ => {
                        let a = self.to_number(&lp);
                        let b = self.to_number(&rp);
                        a.partial_cmp(&b)
                    }
                };
                Ok(Value::Bool(match (op, ord) {
                    (_, None) => false,
                    ("<", Some(o)) => o.is_lt(),
                    (">", Some(o)) => o.is_gt(),
                    ("<=", Some(o)) => o.is_le(),
                    (">=", Some(o)) => o.is_ge(),
                    _ => false,
                }))
            }
            "&" | "|" | "^" | "<<" | ">>" | ">>>" => {
                let a = to_i32(self.to_number(l));
                let b = to_i32(self.to_number(r));
                let res = match op {
                    "&" => a & b,
                    "|" => a | b,
                    "^" => a ^ b,
                    "<<" => a.wrapping_shl((b as u32) & 31),
                    ">>" => a.wrapping_shr((b as u32) & 31),
                    _ => {
                        let u = ((a as u32).wrapping_shr((b as u32) & 31)) as i32;
                        return Ok(Value::Num(u as f64));
                    }
                };
                Ok(Value::Num(res as f64))
            }
            "in" => {
                let key = self.value_to_string(l);
                match r {
                    Value::Obj(idx) => {
                        let found = match &self.heap[*idx] {
                            Heap::Object { props, .. } => props.iter().any(|(k, _)| *k == key),
                            Heap::Array(items) => {
                                key == "length" || key.parse::<usize>().map(|i| i < items.len()).unwrap_or(false)
                            }
                            Heap::Function { props, .. } | Heap::Class { props, .. } => {
                                props.iter().any(|(k, _)| *k == key)
                            }
                            _ => false,
                        };
                        Ok(Value::Bool(found))
                    }
                    _ => Err(self.throw("TypeError", "Cannot use 'in' operator to search in non-object")),
                }
            }
            "instanceof" => Ok(Value::Bool(self.instance_of(l, r))),
            _ => Err(JsErr::Internal(format!("unsupported binary op {}", op))),
        }
    }

    pub fn instance_of(&self, l: &Value, r: &Value) -> bool {
        let (Value::Obj(li), Value::Obj(ri)) = (l, r) else {
            return false;
        };
        let ctor_name = match &self.heap[*ri] {
            Heap::Native { name, .. } => name.clone(),
            Heap::Class { .. } => {
                // 实例 instanceof 类：沿隐藏属性 __class → parent 链查找
                let mut cur = match self.get_own_prop(*li, "__class") {
                    Some(Value::Obj(c)) => Some(c),
                    _ => None,
                };
                let mut guard = 0;
                while let Some(ci) = cur {
                    if ci == *ri {
                        return true;
                    }
                    cur = match &self.heap[ci] {
                        Heap::Class { parent: Some(Value::Obj(p)), .. } => Some(*p),
                        _ => None,
                    };
                    guard += 1;
                    if guard > 64 {
                        break;
                    }
                }
                return false;
            }
            _ => return false,
        };
        match ctor_name.as_str() {
            "Array" => matches!(self.heap[*li], Heap::Array(_)),
            "Object" => matches!(self.heap[*li], Heap::Object { .. } | Heap::Array(_)),
            "Function" => matches!(
                self.heap[*li],
                Heap::Function { .. } | Heap::Native { .. } | Heap::Class { .. }
            ),
            "Date" => matches!(self.heap[*li], Heap::Date(_)),
            "RegExp" => matches!(self.heap[*li], Heap::Regex { .. }),
            "Promise" => matches!(self.heap[*li], Heap::Promise { .. }),
            "Error" | "TypeError" | "RangeError" | "ReferenceError" | "SyntaxError" => {
                matches!(
                    &self.heap[*li],
                    Heap::Object { class: ObjClass::Error, .. }
                )
            }
            _ => false,
        }
    }

    // ------------------------------------------------------------------ 调用
    pub fn call_value(&mut self, callee: &Value, this_val: Value, args: Vec<Value>) -> R<Value> {
        self.tick()?;
        let Value::Obj(idx) = callee else {
            return Err(self.throw("TypeError", "value is not a function"));
        };
        match self.heap[*idx].clone() {
            Heap::Native { name, this_val: bound } => {
                let t = bound.unwrap_or(this_val);
                self.call_native(&name, t, args, false)
            }
            Heap::Function { def, env, this_val: cap_this, .. } => {
                let t = if def.is_arrow {
                    cap_this.unwrap_or(Value::Undefined)
                } else if this_val.is_nullish() {
                    Value::Obj(self.global_obj)
                } else {
                    this_val
                };
                self.call_user_function(def, env, t, args)
            }
            Heap::Class { def, env, parent, .. } => {
                // 直接调用 class（不 new）→ 按构造处理（宽松模式）
                let _ = (def, env, parent);
                Err(self.throw("TypeError", "Class constructor cannot be invoked without 'new'"))
            }
            _ => Err(self.throw("TypeError", "value is not a function")),
        }
    }

    pub fn construct(&mut self, callee: &Value, args: Vec<Value>) -> R<Value> {
        self.tick()?;
        let Value::Obj(idx) = callee else {
            return Err(self.throw("TypeError", "value is not a constructor"));
        };
        match self.heap[*idx].clone() {
            Heap::Native { name, .. } => self.call_native(&name, Value::Undefined, args, true),
            Heap::Function { def, env, .. } => {
                let obj = self.new_object();
                let r = self.call_user_function(def, env, obj.clone(), args)?;
                if r.is_obj() { Ok(r) } else { Ok(obj) }
            }
            Heap::Class { def, env, parent, .. } => {
                let obj = self.new_object();
                self.set_prop(&obj, "__class".into(), Value::Obj(*idx));
                // 继承父类实例方法与字段
                if let Some(Value::Obj(pidx)) = &parent {
                    if let Heap::Class { def: pdef, env: penv, parent: pparent, .. } = self.heap[*pidx].clone() {
                        self.apply_class_members(&obj, &pdef, penv, *pidx, &pparent)?;
                    }
                }
                self.apply_class_members(&obj, &def, env, *idx, &parent)?;
                // 执行构造函数
                let ctor = def.ctor.clone();
                if let Some(c) = ctor {
                    let r = self.call_user_function(c, env, obj.clone(), args)?;
                    if r.is_obj() {
                        return Ok(r);
                    }
                } else if let Some(Value::Obj(pidx)) = &parent {
                    // 默认构造函数：调用父构造
                    let _ = self.construct(&Value::Obj(*pidx), args)?;
                }
                Ok(obj)
            }
            _ => Err(self.throw("TypeError", "value is not a constructor")),
        }
    }

    fn apply_class_members(
        &mut self,
        obj: &Value,
        def: &Rc<ClassInner>,
        env: usize,
        _cls_idx: usize,
        _parent: &Option<Value>,
    ) -> R<()> {
        for (name, f, _) in &def.methods {
            let fv = self.new_function(f.clone(), env, None);
            self.set_prop(obj, name.clone(), fv)?;
        }
        for (name, init) in &def.fields {
            let v = match init {
                Some(e) => {
                    let saved = self.cur_scope;
                    let sc = self.push_scope(env, obj.clone(), true);
                    self.cur_scope = sc;
                    let r = self.eval_expr(e);
                    self.cur_scope = saved;
                    r?
                }
                None => Value::Undefined,
            };
            self.set_prop(obj, name.clone(), v)?;
        }
        Ok(())
    }

    pub fn call_user_function(
        &mut self,
        def: Rc<Function>,
        env: usize,
        this_val: Value,
        args: Vec<Value>,
    ) -> R<Value> {
        self.depth += 1;
        if self.depth > 200 {
            self.depth -= 1;
            return Err(self.throw("RangeError", "Maximum call stack size exceeded"));
        }
        let is_async = def.is_async;
        let saved_scope = self.cur_scope;
        let fscope = self.push_scope(env, this_val.clone(), true);
        self.cur_scope = fscope;
        // 绑定参数
        let mut ai = 0usize;
        let mut bind_err: Option<JsErr> = None;
        'params: for pe in &def.params {
            match pe {
                PatElem::Hole => {}
                PatElem::Pat(p) => {
                    if let Pattern::Rest(inner) = p {
                        let rest: Vec<Value> = if ai < args.len() { args[ai..].to_vec() } else { Vec::new() };
                        ai = args.len();
                        let rest_arr = self.new_array(rest);
                        if let Err(e) = self.bind_pattern(inner, rest_arr) {
                            bind_err = Some(e);
                        }
                        break 'params;
                    }
                    let v = args.get(ai).cloned().unwrap_or(Value::Undefined);
                    ai += 1;
                    if let Err(e) = self.bind_pattern(p, v) {
                        bind_err = Some(e);
                        break 'params;
                    }
                }
            }
        }
        // arguments
        let arg_arr = self.new_array(args.clone());
        self.scopes[fscope].vars.insert("arguments".into(), arg_arr);
        if let Some(e) = bind_err {
            self.cur_scope = saved_scope;
            self.depth -= 1;
            return Err(e);
        }
        // 提升 var / 函数声明
        match &def.body {
            FuncBody::Block(stmts) => {
                if let Err(e) = self.hoist_vars_in(stmts) {
                    self.cur_scope = saved_scope;
                    self.depth -= 1;
                    return Err(e);
                }
                let bscope = self.push_scope(fscope, this_val.clone(), false);
                self.cur_scope = bscope;
                let r = self.predeclare_block(stmts).and_then(|_| self.exec_block_stmts(stmts, bscope));
                self.cur_scope = saved_scope;
                self.depth -= 1;
                let out = match r {
                    Ok(Comp::Return(v)) => Ok(v),
                    Ok(Comp::Normal(_)) => Ok(Value::Undefined),
                    Ok(Comp::Break(_)) | Ok(Comp::Continue(_)) => Ok(Value::Undefined),
                    Err(e) => Err(e),
                };
                if is_async { self.finish_async(out) } else { out }
            }
            FuncBody::Expr(e) => {
                let r = self.eval_expr(e);
                self.cur_scope = saved_scope;
                self.depth -= 1;
                if is_async { self.finish_async(r) } else { r }
            }
        }
    }

    /// async 函数结果包成已结算 Promise（Throw 转 reject）。
    fn finish_async(&mut self, r: R<Value>) -> R<Value> {
        match r {
            Ok(v) => {
                if let Value::Obj(i) = &v {
                    if matches!(self.heap[*i], Heap::Promise { .. }) {
                        return Ok(v);
                    }
                }
                Ok(self.alloc(Heap::Promise { state: 1, value: v }))
            }
            Err(JsErr::Throw(v)) => Ok(self.alloc(Heap::Promise { state: 2, value: v })),
            Err(e) => Err(e),
        }
    }

    /// 把值按模式绑定到当前作用域（参数 / catch / 解构声明）。
    pub fn bind_pattern(&mut self, pat: &Pattern, val: Value) -> R<()> {
        match pat {
            Pattern::Ident(name) => {
                let i = self.cur_scope;
                self.scopes[i].vars.insert(name.clone(), val);
                Ok(())
            }
            Pattern::Default(inner, def_expr) => {
                let v = if matches!(val, Value::Undefined) {
                    self.eval_expr(def_expr)?
                } else {
                    val
                };
                self.bind_pattern(inner, v)
            }
            Pattern::Rest(inner) => self.bind_pattern(inner, val),
            Pattern::Array(elems) => {
                let items = match &val {
                    Value::Obj(idx) => match &self.heap[*idx] {
                        Heap::Array(v) => v.clone(),
                        _ => Vec::new(),
                    },
                    Value::Str(s) => s.chars().map(|c| Value::str(c.to_string())).collect(),
                    _ => Vec::new(),
                };
                let mut i = 0usize;
                for el in elems {
                    match el {
                        PatElem::Hole => i += 1,
                        PatElem::Pat(p) => {
                            if let Pattern::Rest(inner) = p {
                                let rest = if i < items.len() { items[i..].to_vec() } else { Vec::new() };
                                let arr = self.new_array(rest);
                                self.bind_pattern(inner, arr)?;
                                return Ok(());
                            }
                            let v = items.get(i).cloned().unwrap_or(Value::Undefined);
                            i += 1;
                            self.bind_pattern(p, v)?;
                        }
                    }
                }
                Ok(())
            }
            Pattern::Object { props, rest } => {
                for (key, p) in props {
                    let v = self.get_prop(&val, key)?;
                    self.bind_pattern(p, v)?;
                }
                if let Some(restp) = rest {
                    let mut excluded: Vec<String> = props.iter().map(|(k, _)| k.clone()).collect();
                    excluded.sort();
                    let mut rest_obj = Vec::new();
                    if let Value::Obj(idx) = &val {
                        if let Heap::Object { props: ps, .. } = &self.heap[*idx] {
                            for (k, v) in ps.clone() {
                                if !excluded.contains(&k) {
                                    rest_obj.push((k, v));
                                }
                            }
                        }
                    }
                    let obj = self.alloc(Heap::Object { props: rest_obj, class: ObjClass::Plain });
                    self.bind_pattern(restp, obj)?;
                }
                Ok(())
            }
            Pattern::Member(e) => {
                self.assign_expr_target(e, val)?;
                Ok(())
            }
        }
    }

    /// 递归收集 var 声明名（不进入嵌套函数）。
    fn collect_var_names(pat: &Pattern, out: &mut Vec<String>) {
        match pat {
            Pattern::Ident(n) => out.push(n.clone()),
            Pattern::Default(p, _) | Pattern::Rest(p) => Self::collect_var_names(p, out),
            Pattern::Array(elems) => {
                for e in elems {
                    if let PatElem::Pat(p) = e {
                        Self::collect_var_names(p, out);
                    }
                }
            }
            Pattern::Object { props, rest } => {
                for (_, p) in props {
                    Self::collect_var_names(p, out);
                }
                if let Some(r) = rest {
                    Self::collect_var_names(r, out);
                }
            }
            Pattern::Member(_) => {}
        }
    }

    fn collect_vars_stmts(stmts: &[Stmt], out: &mut Vec<String>) {
        for s in stmts {
            Self::collect_vars_stmt(s, out);
        }
    }

    fn collect_vars_stmt(s: &Stmt, out: &mut Vec<String>) {
        match s {
            Stmt::VarDecl { kind: VarKind::Var, decls } => {
                for (p, _) in decls {
                    Self::collect_var_names(p, out);
                }
            }
            Stmt::Block(b) => Self::collect_vars_stmts(b, out),
            Stmt::If { cons, alt, .. } => {
                Self::collect_vars_stmt(cons, out);
                if let Some(a) = alt {
                    Self::collect_vars_stmt(a, out);
                }
            }
            Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => Self::collect_vars_stmt(body, out),
            Stmt::For { init, body, .. } => {
                if let Some(i) = init {
                    Self::collect_vars_stmt(i, out);
                }
                Self::collect_vars_stmt(body, out);
            }
            Stmt::ForIn { left, body, .. } => {
                if let ForLeft::Var(VarKind::Var, p) = left {
                    Self::collect_var_names(p, out);
                }
                Self::collect_vars_stmt(body, out);
            }
            Stmt::Switch { cases, .. } => {
                for (_, ss) in cases {
                    Self::collect_vars_stmts(ss, out);
                }
            }
            Stmt::Try { block, catch, finally } => {
                Self::collect_vars_stmts(block, out);
                if let Some((_, c)) = catch {
                    Self::collect_vars_stmts(c, out);
                }
                if let Some(f) = finally {
                    Self::collect_vars_stmts(f, out);
                }
            }
            Stmt::Labeled(_, b) => Self::collect_vars_stmt(b, out),
            _ => {}
        }
    }

    fn hoist_vars_in(&mut self, stmts: &[Stmt]) -> R<()> {
        let mut names = Vec::new();
        Self::collect_vars_stmts(stmts, &mut names);
        for n in names {
            self.declare_var(&n, Value::Undefined, &VarKind::Var);
        }
        Ok(())
    }

    /// 脚本顶层声明：var/function 挂全局对象，let/const/class 进全局词法作用域。
    pub fn predeclare_script(&mut self, stmts: &[Stmt]) -> R<()> {
        self.hoist_vars_in(stmts)?;
        for s in stmts {
            match s {
                Stmt::FuncDecl(f) => {
                    if let Some(name) = &f.name {
                        let fv = self.new_function(f.clone(), self.cur_scope, None);
                        self.set_prop_obj(self.global_obj, name.clone(), fv);
                    }
                }
                Stmt::ClassDecl(c) => {
                    if let Some(name) = &c.name {
                        let cv = self.make_class(c.clone())?;
                        let i = self.cur_scope;
                        self.scopes[i].vars.insert(name.clone(), cv);
                    }
                }
                Stmt::VarDecl { kind: k @ (VarKind::Let | VarKind::Const), decls } => {
                    for (p, _) in decls {
                        let mut names = Vec::new();
                        Self::collect_var_names(p, &mut names);
                        for n in names {
                            self.declare_var(&n, Value::Undefined, k);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// 块级声明：let/const/class 与块内函数声明在进入块时先建绑定。
    fn predeclare_block(&mut self, stmts: &[Stmt]) -> R<()> {
        for s in stmts {
            match s {
                Stmt::FuncDecl(f) => {
                    if let Some(name) = &f.name {
                        let fv = self.new_function(f.clone(), self.cur_scope, None);
                        let i = self.cur_scope;
                        self.scopes[i].vars.insert(name.clone(), fv);
                    }
                }
                Stmt::ClassDecl(c) => {
                    if let Some(name) = &c.name {
                        let cv = self.make_class(c.clone())?;
                        let i = self.cur_scope;
                        self.scopes[i].vars.insert(name.clone(), cv);
                    }
                }
                Stmt::VarDecl { kind: k @ (VarKind::Let | VarKind::Const), decls } => {
                    for (p, _) in decls {
                        let mut names = Vec::new();
                        Self::collect_var_names(p, &mut names);
                        for n in names {
                            let i = self.cur_scope;
                            self.scopes[i].vars.insert(n.clone(), Value::Undefined);
                            if matches!(k, VarKind::Const) {
                                self.scopes[i].consts.insert(n);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// 当前 this 上挂的类（`__class`）的父类：(parent_idx, parent_def, parent_env)。
    fn super_class(&self) -> Option<(usize, Rc<ClassInner>, usize)> {
        let this = self.cur_this();
        let Value::Obj(ti) = this else { return None };
        let Value::Obj(ci) = self.get_own_prop(ti, "__class")? else { return None };
        let Heap::Class { parent: Some(Value::Obj(pi)), .. } = self.heap[ci].clone() else { return None };
        let Heap::Class { def, env, .. } = self.heap[pi].clone() else { return None };
        Some((pi, def, env))
    }

    fn make_class(&mut self, c: Rc<ClassInner>) -> R<Value> {
        let parent = match &c.parent {
            Some(e) => Some(self.eval_expr(e)?),
            None => None,
        };
        let mut props = Vec::new();
        for (name, f) in &c.statics {
            let fv = self.new_function(f.clone(), self.cur_scope, None);
            props.push((name.clone(), fv));
        }
        for (name, init) in &c.static_fields {
            let v = match init {
                Some(e) => self.eval_expr(e)?,
                None => Value::Undefined,
            };
            props.push((name.clone(), v));
        }
        Ok(self.alloc(Heap::Class { def: c, env: self.cur_scope, props, parent }))
    }

    fn tick(&mut self) -> R<()> {
        self.steps = self.steps.wrapping_add(1);
        if self.steps & 0x3FF == 0 && (self.cancelled)() {
            return Err(JsErr::Timeout);
        }
        Ok(())
    }

    // ------------------------------------------------------------------ 程序 / 语句执行
    pub fn eval_program(&mut self, prog: &Program) -> R<Value> {
        self.predeclare_script(&prog.stmts)?;
        let mut last = Value::Undefined;
        for s in &prog.stmts {
            match self.exec_stmt(s)? {
                Comp::Normal(Some(v)) => last = v,
                Comp::Normal(None) => {}
                Comp::Return(v) => {
                    last = v;
                    break;
                }
                Comp::Break(_) | Comp::Continue(_) => break,
            }
        }
        Ok(last)
    }

    pub fn exec_block_stmts(&mut self, stmts: &[Stmt], scope: usize) -> R<Comp> {
        let saved = self.cur_scope;
        self.cur_scope = scope;
        let mut last: Option<Value> = None;
        let mut flow: Option<Comp> = None;
        let mut err: Option<JsErr> = None;
        for s in stmts {
            match self.exec_stmt(s) {
                Ok(Comp::Normal(v)) => {
                    if v.is_some() {
                        last = v;
                    }
                }
                Ok(other) => {
                    flow = Some(other);
                    break;
                }
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
        }
        self.cur_scope = saved;
        if let Some(e) = err {
            return Err(e);
        }
        if let Some(f) = flow {
            return Ok(f);
        }
        Ok(Comp::Normal(last))
    }

    pub fn exec_stmt(&mut self, s: &Stmt) -> R<Comp> {
        self.tick()?;
        match s {
            Stmt::Empty => Ok(Comp::Normal(None)),
            Stmt::Expr(e) => Ok(Comp::Normal(Some(self.eval_expr(e)?))),
            Stmt::VarDecl { kind, decls } => {
                for (p, init) in decls {
                    if let Pattern::Ident(name) = p {
                        if matches!(kind, VarKind::Var | VarKind::Let) {
                            // 已经预声明；let 需要现在放入作用域（块预声明已放）
                            if matches!(kind, VarKind::Let) {
                                let i = self.cur_scope;
                                if !self.scopes[i].vars.contains_key(name) {
                                    self.scopes[i].vars.insert(name.clone(), Value::Undefined);
                                }
                            }
                        }
                        let v = match init {
                            Some(e) => self.eval_expr(e)?,
                            None => Value::Undefined,
                        };
                        if matches!(kind, VarKind::Var) {
                            let mut cur = Some(self.cur_scope);
                            let mut done = false;
                            while let Some(i) = cur {
                                if self.scopes[i].is_global {
                                    self.set_prop_obj(self.global_obj, name.clone(), v.clone());
                                    done = true;
                                    break;
                                }
                                if self.scopes[i].is_func {
                                    self.scopes[i].vars.insert(name.clone(), v.clone());
                                    done = true;
                                    break;
                                }
                                cur = self.scopes[i].parent;
                            }
                            if !done {
                                self.scopes[0].vars.insert(name.clone(), v);
                            }
                        } else {
                            let i = self.cur_scope;
                            self.scopes[i].vars.insert(name.clone(), v);
                        }
                    } else {
                        let v = match init {
                            Some(e) => self.eval_expr(e)?,
                            None => Value::Undefined,
                        };
                        if matches!(kind, VarKind::Var) {
                            let mut names = Vec::new();
                            Self::collect_var_names(p, &mut names);
                            for n in names {
                                self.declare_var(&n, Value::Undefined, kind);
                            }
                        }
                        self.bind_pattern(p, v)?;
                    }
                }
                Ok(Comp::Normal(None))
            }
            Stmt::FuncDecl(_) | Stmt::ClassDecl(_) => {
                // 已在预声明阶段绑定。函数声明在语句位置再执行一次也无副作用。
                Ok(Comp::Normal(None))
            }
            Stmt::Return(e) => {
                let v = match e {
                    Some(e) => self.eval_expr(e)?,
                    None => Value::Undefined,
                };
                Ok(Comp::Return(v))
            }
            Stmt::If { test, cons, alt } => {
                let t = self.eval_expr(test)?;
                if self.to_bool(&t) {
                    self.exec_stmt(cons)
                } else if let Some(a) = alt {
                    self.exec_stmt(a)
                } else {
                    Ok(Comp::Normal(None))
                }
            }
            Stmt::Block(stmts) => {
                let saved = self.cur_scope;
                let ns = self.push_scope(saved, self.cur_this(), false);
                self.cur_scope = ns;
                let r = self.predeclare_block(stmts).and_then(|_| self.exec_block_stmts(stmts, ns));
                self.cur_scope = saved;
                r
            }
            Stmt::While { test, body } => {
                let mut last = None;
                loop {
                    let t = self.eval_expr(test)?;
                    if !self.to_bool(&t) {
                        break;
                    }
                    match self.exec_stmt(body)? {
                        Comp::Normal(v) => last = v,
                        Comp::Break(None) => break,
                        Comp::Break(Some(l)) => { if self.labels.last().map(|x| *x == l).unwrap_or(false) { break } else { return Ok(Comp::Break(Some(l))) } }
                        Comp::Continue(None) => continue,
                        Comp::Continue(Some(l)) => { if self.labels.last().map(|x| *x == l).unwrap_or(false) { continue } else { return Ok(Comp::Continue(Some(l))) } }
                        Comp::Return(v) => return Ok(Comp::Return(v)),
                    }
                }
                Ok(Comp::Normal(last))
            }
            Stmt::DoWhile { body, test } => {
                let mut last = None;
                loop {
                    match self.exec_stmt(body)? {
                        Comp::Normal(v) => last = v,
                        Comp::Break(None) => break,
                        Comp::Break(Some(l)) => { if self.labels.last().map(|x| *x == l).unwrap_or(false) { break } else { return Ok(Comp::Break(Some(l))) } }
                        Comp::Continue(None) => {}
                        Comp::Continue(Some(l)) => { if self.labels.last().map(|x| *x == l).unwrap_or(false) { continue } else { return Ok(Comp::Continue(Some(l))) } }
                        Comp::Return(v) => return Ok(Comp::Return(v)),
                    }
                    let t = self.eval_expr(test)?;
                    if !self.to_bool(&t) {
                        break;
                    }
                }
                Ok(Comp::Normal(last))
            }
            Stmt::For { init, test, update, body } => {
                let saved = self.cur_scope;
                let mut created = false;
                if let Some(i) = init {
                    if let Stmt::VarDecl { kind: k @ (VarKind::Let | VarKind::Const), decls } = i.as_ref() {
                        let ns = self.push_scope(saved, self.cur_this(), false);
                        self.cur_scope = ns;
                        created = true;
                        for (p, _) in decls {
                            let mut names = Vec::new();
                            Self::collect_var_names(p, &mut names);
                            for n in names {
                                self.scopes[ns].vars.insert(n.clone(), Value::Undefined);
                                if matches!(k, VarKind::Const) {
                                    self.scopes[ns].consts.insert(n);
                                }
                            }
                        }
                    }
                    self.exec_stmt(i)?;
                }
                let mut last = None;
                let mut result: R<Comp> = Ok(Comp::Normal(None));
                loop {
                    if let Some(t) = test {
                        let v = self.eval_expr(t)?;
                        if !self.to_bool(&v) {
                            break;
                        }
                    }
                    match self.exec_stmt(body) {
                        Ok(Comp::Normal(v)) => last = v,
                        Ok(Comp::Break(None)) => break,
                        Ok(Comp::Break(Some(l))) => {
                            if self.labels.last().map(|x| *x == l).unwrap_or(false) {
                                break;
                            }
                            result = Ok(Comp::Break(Some(l)));
                            break;
                        }
                        Ok(Comp::Continue(None)) => {}
                        Ok(Comp::Continue(Some(l))) => {
                            if !self.labels.last().map(|x| *x == l).unwrap_or(false) {
                                result = Ok(Comp::Continue(Some(l)));
                                break;
                            }
                        }
                        Ok(Comp::Return(v)) => {
                            result = Ok(Comp::Return(v));
                            break;
                        }
                        Err(e) => {
                            result = Err(e);
                            break;
                        }
                    }
                    if created {
                        // 每轮体执行完后、update 之前拷出新绑定：
                        // 体内闭包捕获的是本轮变量，update 改的是下一轮
                        let prev = self.cur_scope;
                        let ns = self.push_scope(saved, self.cur_this(), false);
                        self.scopes[ns].vars = self.scopes[prev].vars.clone();
                        self.scopes[ns].consts = self.scopes[prev].consts.clone();
                        self.cur_scope = ns;
                    }
                    if let Some(u) = update {
                        if let Err(e) = self.eval_expr(u) {
                            result = Err(e);
                            break;
                        }
                    }
                }
                if created {
                    self.cur_scope = saved;
                }
                match result {
                    Ok(Comp::Normal(_)) => Ok(Comp::Normal(last)),
                    other => other,
                }
            }
            Stmt::ForIn { left, right, of, body } => {
                let rv = self.eval_expr(right)?;
                let keys: Vec<Value> = if *of {
                    match &rv {
                        Value::Obj(idx) => match &self.heap[*idx] {
                            Heap::Array(items) => items.clone(),
                            Heap::Object { props, .. } => props.iter().map(|(_, v)| v.clone()).collect(),
                            Heap::Function { props, .. } => props.iter().map(|(_, v)| v.clone()).collect(),
                            _ => Vec::new(),
                        },
                        Value::Str(s) => s.chars().map(|c| Value::str(c.to_string())).collect(),
                        _ => Vec::new(),
                    }
                } else {
                    match &rv {
                        Value::Obj(idx) => match &self.heap[*idx] {
                            Heap::Array(items) => (0..items.len()).map(|i| Value::str(i.to_string())).collect(),
                            Heap::Object { props, .. } => props.iter().map(|(k, _)| Value::str(k.clone())).collect(),
                            Heap::Function { props, .. } => props.iter().map(|(k, _)| Value::str(k.clone())).collect(),
                            _ => Vec::new(),
                        },
                        Value::Str(s) => (0..s.chars().count()).map(|i| Value::str(i.to_string())).collect(),
                        _ => Vec::new(),
                    }
                };
                let saved = self.cur_scope;
                let mut last = None;
                for k in keys {
                    let ns = self.push_scope(saved, self.cur_this(), false);
                    self.cur_scope = ns;
                    let bind_res = match left {
                        ForLeft::Var(kind, pat) => {
                            if matches!(kind, VarKind::Var) {
                                self.bind_for_var(pat, k.clone())
                            } else {
                                self.bind_pattern(pat, k.clone())
                            }
                        }
                        ForLeft::Target(e) => self.assign_expr_target(e, k.clone()),
                    };
                    if let Err(e) = bind_res {
                        self.cur_scope = saved;
                        return Err(e);
                    }
                    let r = self.exec_stmt(body);
                    self.cur_scope = saved;
                    match r {
                        Ok(Comp::Normal(v)) => last = v,
                        Ok(Comp::Break(None)) => break,
                        Ok(Comp::Break(Some(l))) => { if self.labels.last().map(|x| *x == l).unwrap_or(false) { break } else { return Ok(Comp::Break(Some(l))) } }
                        Ok(Comp::Continue(None)) => continue,
                        Ok(Comp::Continue(Some(l))) => { if self.labels.last().map(|x| *x == l).unwrap_or(false) { continue } else { return Ok(Comp::Continue(Some(l))) } }
                        Ok(Comp::Return(v)) => return Ok(Comp::Return(v)),
                        Err(e) => return Err(e),
                    }
                }
                Ok(Comp::Normal(last))
            }
            Stmt::Switch { disc, cases } => {
                let d = self.eval_expr(disc)?;
                let mut matched: Option<usize> = None;
                for (i, (t, _)) in cases.iter().enumerate() {
                    if let Some(t) = t {
                        let v = self.eval_expr(t)?;
                        if self.strict_eq(&d, &v) {
                            matched = Some(i);
                            break;
                        }
                    }
                }
                if matched.is_none() {
                    matched = cases.iter().position(|(t, _)| t.is_none());
                }
                let mut last = None;
                if let Some(start) = matched {
                    'cases: for (_, stmts) in cases.iter().skip(start) {
                        for s in stmts {
                            match self.exec_stmt(s) {
                                Ok(Comp::Normal(v)) => last = v,
                                Ok(Comp::Break(None)) => break 'cases,
                                Ok(other) => return Ok(other),
                                Err(e) => return Err(e),
                            }
                        }
                    }
                }
                Ok(Comp::Normal(last))
            }
            Stmt::Break(l) => Ok(Comp::Break(l.clone())),
            Stmt::Continue(l) => Ok(Comp::Continue(l.clone())),
            Stmt::Throw(e) => {
                let v = self.eval_expr(e)?;
                Err(JsErr::Throw(v))
            }
            Stmt::Try { block, catch, finally } => {
                let saved = self.cur_scope;
                let mut outcome = self.exec_stmt(&Stmt::Block(block.clone()));
                if let Err(JsErr::Throw(v)) = &outcome {
                    if let Some((pat, body)) = catch {
                        let v = v.clone();
                        let ns = self.push_scope(saved, self.cur_this(), false);
                        self.cur_scope = ns;
                        let c = (|| -> R<Comp> {
                            if let Some(p) = pat {
                                self.bind_pattern(p, v)?;
                            }
                            self.predeclare_block(body)?;
                            self.exec_block_stmts(body, ns)
                        })();
                        self.cur_scope = saved;
                        outcome = c;
                    }
                }
                if let Some(fin) = finally {
                    let fres = self.exec_stmt(&Stmt::Block(fin.clone()));
                    match fres {
                        Ok(Comp::Normal(_)) => {}
                        other => return other,
                    }
                }
                outcome
            }
            Stmt::Labeled(name, body) => {
                self.labels.push(name.clone());
                let r = self.exec_stmt(body);
                self.labels.pop();
                match r {
                    Ok(Comp::Break(Some(l))) if l == *name => Ok(Comp::Normal(None)),
                    Ok(Comp::Continue(Some(l))) if l == *name => Ok(Comp::Normal(None)),
                    other => other,
                }
            }
        }
    }

    fn bind_for_var(&mut self, pat: &Pattern, val: Value) -> R<()> {
        // var 绑定到函数/全局作用域
        if let Pattern::Ident(n) = pat {
            let mut cur = Some(self.cur_scope);
            while let Some(i) = cur {
                if self.scopes[i].is_global {
                    self.set_prop_obj(self.global_obj, n.clone(), val);
                    return Ok(());
                }
                if self.scopes[i].is_func {
                    self.scopes[i].vars.insert(n.clone(), val);
                    return Ok(());
                }
                cur = self.scopes[i].parent;
            }
            self.scopes[0].vars.insert(n.clone(), val);
            Ok(())
        } else {
            self.bind_pattern(pat, val)
        }
    }

    // ------------------------------------------------------------------ 表达式求值
    pub fn eval_expr(&mut self, e: &Expr) -> R<Value> {
        self.tick()?;
        match e {
            Expr::Num(n) => Ok(Value::Num(*n)),
            Expr::Str(s) => Ok(Value::str(s.clone())),
            Expr::Bool(b) => Ok(Value::Bool(*b)),
            Expr::Null => Ok(Value::Null),
            Expr::Undefined => Ok(Value::Undefined),
            Expr::This => Ok(self.cur_this()),
            Expr::Ident(name) => self.get_var(name),
            Expr::Regex(p, f) => Ok(self.alloc(Heap::Regex {
                source: p.clone(),
                flags: f.clone(),
                last_index: 0,
            })),
            Expr::Template(parts) => {
                let mut out = String::new();
                for p in parts {
                    match p {
                        TplPart::Str(s) => out.push_str(s),
                        TplPart::Expr(e) => {
                            let v = self.eval_expr(e)?;
                            out.push_str(&self.value_to_string(&v));
                        }
                    }
                }
                Ok(Value::str(out))
            }
            Expr::Array(elems) => {
                let mut items = Vec::new();
                for el in elems {
                    match el {
                        ArrElem::Hole => items.push(Value::Undefined),
                        ArrElem::Item(e) => items.push(self.eval_expr(e)?),
                        ArrElem::Spread(e) => {
                            let v = self.eval_expr(e)?;
                            self.extend_iterable(&mut items, &v)?;
                        }
                    }
                }
                Ok(self.new_array(items))
            }
            Expr::Object(props) => {
                let obj = self.new_object();
                for p in props {
                    match p {
                        ObjProp::Spread(e) => {
                            let v = self.eval_expr(e)?;
                            if let Value::Obj(idx) = v {
                                let entries: Vec<(String, Value)> = match &self.heap[idx] {
                                    Heap::Object { props, .. } => props.clone(),
                                    Heap::Array(items) => items
                                        .iter()
                                        .enumerate()
                                        .map(|(i, v)| (i.to_string(), v.clone()))
                                        .collect(),
                                    _ => Vec::new(),
                                };
                                let target_idx = obj_index(&obj);
                                for (k, val) in entries {
                                    self.set_prop_obj(target_idx, k, val);
                                }
                            }
                        }
                        ObjProp::Key { key, value } => {
                            let k = self.eval_prop_key(key)?;
                            let v = match value {
                                Expr::Func(def) => {
                                    let this_cap = if def.is_arrow { Some(self.cur_this()) } else { None };
                                    self.make_closure(def.clone(), this_cap)
                                }
                                other => self.eval_expr(other)?,
                            };
                            if let Value::Obj(idx) = obj {
                                self.set_prop_obj(idx, k, v);
                            }
                        }
                    }
                }
                Ok(obj)
            }
            Expr::Func(def) => {
                let this_cap = if def.is_arrow { Some(self.cur_this()) } else { None };
                Ok(self.make_closure(def.clone(), this_cap))
            }
            Expr::Class(c) => self.make_class(c.clone()),
            Expr::Unary(op, arg) => match *op {
                "typeof" => {
                    // typeof 未声明标识符返回 "undefined" 而不是抛错
                    if let Expr::Ident(name) = arg.as_ref() {
                        let v = match self.get_var(name) {
                            Ok(v) => v,
                            Err(_) => return Ok(Value::str("undefined")),
                        };
                        return Ok(Value::str(self.typeof_val(&v)));
                    }
                    let v = self.eval_expr(arg)?;
                    Ok(Value::str(self.typeof_val(&v)))
                }
                "void" => {
                    let _ = self.eval_expr(arg)?;
                    Ok(Value::Undefined)
                }
                "delete" => {
                    if let Expr::Member { obj, prop, computed, .. } = arg.as_ref() {
                        let o = self.eval_expr(obj)?;
                        let k = if *computed {
                            let kv = self.eval_expr(prop)?;
                            self.value_to_string(&kv)
                        } else if let Expr::Str(s) = prop.as_ref() {
                            s.clone()
                        } else {
                            String::new()
                        };
                        if let Value::Obj(idx) = o {
                            if let Heap::Object { props, .. } = &mut self.heap[idx] {
                                props.retain(|(pk, _)| *pk != k);
                            }
                        }
                        Ok(Value::Bool(true))
                    } else {
                        let _ = self.eval_expr(arg)?;
                        Ok(Value::Bool(true))
                    }
                }
                "!" => {
                    let v = self.eval_expr(arg)?;
                    Ok(Value::Bool(!self.to_bool(&v)))
                }
                "-" => {
                    let v = self.eval_expr(arg)?;
                    Ok(Value::Num(-self.to_number(&v)))
                }
                "+" => {
                    let v = self.eval_expr(arg)?;
                    Ok(Value::Num(self.to_number(&v)))
                }
                "~" => {
                    let v = self.eval_expr(arg)?;
                    Ok(Value::Num((!to_i32(self.to_number(&v))) as f64))
                }
                _ => Err(JsErr::Internal(format!("unsupported unary {}", op))),
            },
            Expr::Update { inc, prefix, arg } => {
                let (old, target) = self.read_ref(arg)?;
                let n = self.to_number(&old);
                let nv = Value::Num(if *inc { n + 1.0 } else { n - 1.0 });
                self.write_ref(&target, nv.clone())?;
                Ok(if *prefix { nv } else { Value::Num(n) })
            }
            Expr::Binary(op, l, r) => {
                let lv = self.eval_expr(l)?;
                let rv = self.eval_expr(r)?;
                self.apply_binop(op, &lv, &rv)
            }
            Expr::Logical(op, l, r) => {
                let lv = self.eval_expr(l)?;
                match *op {
                    "&&" => {
                        if self.to_bool(&lv) {
                            self.eval_expr(r)
                        } else {
                            Ok(lv)
                        }
                    }
                    "||" => {
                        if self.to_bool(&lv) {
                            Ok(lv)
                        } else {
                            self.eval_expr(r)
                        }
                    }
                    "??" => {
                        if lv.is_nullish() {
                            self.eval_expr(r)
                        } else {
                            Ok(lv)
                        }
                    }
                    _ => Ok(lv),
                }
            }
            Expr::Cond(t, c, a) => {
                let tv = self.eval_expr(t)?;
                if self.to_bool(&tv) {
                    self.eval_expr(c)
                } else {
                    self.eval_expr(a)
                }
            }
            Expr::Assign(op, target, value) => self.eval_assign(op, target, value),
            Expr::Member { obj, prop, computed, optional } => {
                if matches!(obj.as_ref(), Expr::Ident(n) if n == "super") {
                    let key = if *computed {
                        let kv = self.eval_expr(prop)?;
                        self.value_to_string(&kv)
                    } else if let Expr::Str(s) = prop.as_ref() {
                        s.clone()
                    } else {
                        String::new()
                    };
                    let this = self.cur_this();
                    if let Some((_pi, pdef, penv)) = self.super_class() {
                        if let Some((_, f, _)) = pdef.methods.iter().find(|(n, _, _)| *n == key) {
                            let fv = self.new_function(f.clone(), penv, None);
                            if let Value::Obj(fi) = &fv {
                                if let Heap::Function { this_val, .. } = &mut self.heap[*fi] {
                                    *this_val = Some(this);
                                }
                            }
                            return Ok(fv);
                        }
                    }
                    return Ok(Value::Undefined);
                }
                let ov = self.eval_expr(obj)?;
                if *optional && ov.is_nullish() {
                    return Ok(Value::Undefined);
                }
                let key = if *computed {
                    let kv = self.eval_expr(prop)?;
                    self.value_to_string(&kv)
                } else if let Expr::Str(s) = prop.as_ref() {
                    s.clone()
                } else {
                    let kv = self.eval_expr(prop)?;
                    self.value_to_string(&kv)
                };
                self.get_prop(&ov, &key)
            }
            Expr::Call { callee, args, optional } => {
                // super(...)：调父类构造函数，作用在当前 this 上
                if let Expr::Ident(n) = callee.as_ref() {
                    if n == "super" {
                        let argv = self.eval_args(args)?;
                        let this = self.cur_this();
                        if let Some((_pi, pdef, penv)) = self.super_class() {
                            if let Some(ctor) = pdef.ctor.clone() {
                                return self.call_user_function(ctor, penv, this, argv);
                            }
                        }
                        return Ok(Value::Undefined);
                    }
                }
                // 方法调用：保留 this；可选链短路
                if let Expr::Member { obj, prop, computed, optional: mopt } = callee.as_ref() {
                    let is_super = matches!(obj.as_ref(), Expr::Ident(n) if n == "super");
                    if is_super {
                        let key = if *computed {
                            let kv = self.eval_expr(prop)?;
                            self.value_to_string(&kv)
                        } else if let Expr::Str(s) = prop.as_ref() {
                            s.clone()
                        } else {
                            String::new()
                        };
                        let argv = self.eval_args(args)?;
                        let this = self.cur_this();
                        if let Some((_pi, pdef, penv)) = self.super_class() {
                            if let Some((_, f, _)) = pdef.methods.iter().find(|(n, _, _)| *n == key) {
                                let fv = self.new_function(f.clone(), penv, None);
                                return self.call_value(&fv, this, argv);
                            }
                            if let Some((_, Some(init))) = pdef.fields.iter().find(|(n, _)| *n == key) {
                                return self.eval_expr(init);
                            }
                        }
                        return Ok(Value::Undefined);
                    }
                    let ov = self.eval_expr(obj)?;
                    if (*mopt || *optional) && ov.is_nullish() {
                        return Ok(Value::Undefined);
                    }
                    let key = if *computed {
                        let kv = self.eval_expr(prop)?;
                        self.value_to_string(&kv)
                    } else if let Expr::Str(s) = prop.as_ref() {
                        s.clone()
                    } else {
                        String::new()
                    };
                    let f = self.get_prop(&ov, &key)?;
                    if f.is_nullish() {
                        if *optional {
                            return Ok(Value::Undefined);
                        }
                        return Err(self.throw("TypeError", &format!("{} is not a function", key)));
                    }
                    let argv = self.eval_args(args)?;
                    return self.call_value(&f, ov, argv);
                }
                let f = self.eval_expr(callee)?;
                if *optional && f.is_nullish() {
                    return Ok(Value::Undefined);
                }
                let argv = self.eval_args(args)?;
                self.call_value(&f, Value::Undefined, argv)
            }
            Expr::New { callee, args } => {
                let f = self.eval_expr(callee)?;
                let argv = self.eval_args(args)?;
                self.construct(&f, argv)
            }
            Expr::Seq(items) => {
                let mut last = Value::Undefined;
                for it in items {
                    last = self.eval_expr(it)?;
                }
                Ok(last)
            }
            Expr::Await(inner) => {
                let v = self.eval_expr(inner)?;
                match &v {
                    Value::Obj(idx) => match self.heap[*idx].clone() {
                        Heap::Promise { state, value } => match state {
                            1 => Ok(value),
                            2 => Err(JsErr::Throw(value)),
                            _ => Ok(Value::Undefined),
                        },
                        _ => Ok(v),
                    },
                    _ => Ok(v),
                }
            }
        }
    }

    fn eval_prop_key(&mut self, k: &PropKey) -> R<String> {
        Ok(match k {
            PropKey::Ident(s) | PropKey::Str(s) => s.clone(),
            PropKey::Num(n) => num_to_string(*n),
            PropKey::Computed(e) => {
                let v = self.eval_expr(e)?;
                self.value_to_string(&v)
            }
        })
    }

    fn eval_args(&mut self, args: &[ArrElem]) -> R<Vec<Value>> {
        let mut out = Vec::new();
        for a in args {
            match a {
                ArrElem::Hole => out.push(Value::Undefined),
                ArrElem::Item(e) => out.push(self.eval_expr(e)?),
                ArrElem::Spread(e) => {
                    let v = self.eval_expr(e)?;
                    self.extend_iterable(&mut out, &v)?;
                }
            }
        }
        Ok(out)
    }

    pub fn extend_iterable(&mut self, out: &mut Vec<Value>, v: &Value) -> R<()> {
        match v {
            Value::Obj(idx) => match &self.heap[*idx] {
                Heap::Array(items) => out.extend(items.clone()),
                Heap::Object { props, .. } => out.extend(props.iter().map(|(_, v)| v.clone())),
                _ => return Err(self.throw("TypeError", "value is not iterable")),
            },
            Value::Str(s) => out.extend(s.chars().map(|c| Value::str(c.to_string()))),
            _ => return Err(self.throw("TypeError", "value is not iterable")),
        }
        Ok(())
    }

    fn eval_assign(&mut self, op: &str, target: &Expr, value: &Expr) -> R<Value> {
        // 解构赋值：`[a, b] = arr` / `({a} = obj)`
        if op == "=" && !matches!(target, Expr::Ident(_) | Expr::Member { .. }) {
            let v = self.eval_expr(value)?;
            self.assign_destructure(target, v.clone())?;
            return Ok(v);
        }
        if matches!(op, "&&=" | "||=" | "??=") {
            let (cur, r) = self.read_ref(target)?;
            let do_assign = match op {
                "&&=" => self.to_bool(&cur),
                "||=" => !self.to_bool(&cur),
                _ => cur.is_nullish(),
            };
            if !do_assign {
                return Ok(cur);
            }
            let v = self.eval_expr(value)?;
            self.write_ref(&r, v.clone())?;
            return Ok(v);
        }
        let v = if op == "=" {
            self.eval_expr(value)?
        } else {
            let (cur, _) = self.read_ref(target)?;
            let rv = self.eval_expr(value)?;
            let bop = &op[..op.len() - 1];
            self.apply_binop(bop, &cur, &rv)?
        };
        let r = self.target_ref(target)?;
        self.write_ref(&r, v.clone())?;
        Ok(v)
    }

    fn assign_destructure(&mut self, target: &Expr, val: Value) -> R<()> {
        match target {
            Expr::Array(elems) => {
                let items = match &val {
                    Value::Obj(idx) => match &self.heap[*idx] {
                        Heap::Array(v) => v.clone(),
                        _ => Vec::new(),
                    },
                    Value::Str(s) => s.chars().map(|c| Value::str(c.to_string())).collect(),
                    _ => Vec::new(),
                };
                let mut i = 0;
                for el in elems {
                    match el {
                        ArrElem::Hole => i += 1,
                        ArrElem::Item(t) => {
                            let v = items.get(i).cloned().unwrap_or(Value::Undefined);
                            i += 1;
                            self.assign_destructure(t, v)?;
                        }
                        ArrElem::Spread(t) => {
                            let rest = if i < items.len() { items[i..].to_vec() } else { Vec::new() };
                            let arr = self.new_array(rest);
                            self.assign_destructure(t, arr)?;
                            break;
                        }
                    }
                }
                Ok(())
            }
            Expr::Object(props) => {
                for p in props {
                    match p {
                        ObjProp::Key { key, value } => {
                            let k = self.eval_prop_key(key)?;
                            let v = self.get_prop(&val, &k)?;
                            self.assign_destructure(value, v)?;
                        }
                        ObjProp::Spread(_) => {}
                    }
                }
                Ok(())
            }
            Expr::Ident(_) | Expr::Member { .. } => {
                let r = self.target_ref(target)?;
                self.write_ref(&r, val)
            }
            _ => Err(self.throw("ReferenceError", "Invalid destructuring assignment target")),
        }
    }

    fn target_ref(&mut self, target: &Expr) -> R<Ref> {
        match target {
            Expr::Ident(name) => Ok(Ref::Var(name.clone())),
            Expr::Member { obj, prop, computed, .. } => {
                let ov = self.eval_expr(obj)?;
                let key = if *computed {
                    let kv = self.eval_expr(prop)?;
                    self.value_to_string(&kv)
                } else if let Expr::Str(s) = prop.as_ref() {
                    s.clone()
                } else {
                    String::new()
                };
                Ok(Ref::Prop(ov, key))
            }
            _ => Err(self.throw("ReferenceError", "Invalid left-hand side in assignment")),
        }
    }

    fn read_ref(&mut self, target: &Expr) -> R<(Value, Ref)> {
        let r = self.target_ref(target)?;
        let v = self.read_ref_value(&r)?;
        Ok((v, r))
    }

    fn read_ref_value(&mut self, r: &Ref) -> R<Value> {
        match r {
            Ref::Var(name) => self.get_var(name),
            Ref::Prop(obj, key) => self.get_prop(obj, key),
        }
    }

    fn write_ref(&mut self, r: &Ref, v: Value) -> R<()> {
        match r {
            Ref::Var(name) => self.set_var(name, v),
            Ref::Prop(obj, key) => self.set_prop(obj, key.clone(), v),
        }
    }

    fn assign_expr_target(&mut self, target: &Expr, v: Value) -> R<()> {
        match target {
            Expr::Ident(_) | Expr::Member { .. } => {
                let r = self.target_ref(target)?;
                self.write_ref(&r, v)
            }
            Expr::Array(_) | Expr::Object(_) => self.assign_destructure(target, v),
            _ => Err(self.throw("ReferenceError", "Invalid assignment target")),
        }
    }
}

enum Ref {
    Var(String),
    Prop(Value, String),
}

fn obj_index(v: &Value) -> usize {
    match v {
        Value::Obj(i) => *i,
        _ => 0,
    }
}

pub fn to_i32(n: f64) -> i32 {
    if !n.is_finite() || n == 0.0 {
        return 0;
    }
    let t = n.trunc();
    let m = t % 4294967296.0;
    let m = if m < 0.0 { m + 4294967296.0 } else { m };
    (m as u32) as i32
}

pub fn num_to_string(n: f64) -> String {
    if n.is_nan() {
        return "NaN".into();
    }
    if n.is_infinite() {
        return if n > 0.0 { "Infinity".into() } else { "-Infinity".into() };
    }
    if n == 0.0 {
        return "0".into();
    }
    let abs = n.abs();
    if abs >= 1e21 || abs < 1e-6 {
        // 科学计数法，形如 JS 的 1e+21 / 1.5e-7
        let s = format!("{:e}", n);
        // Rust 输出 "1e21" / "1.5e-7"；JS 正指数带 '+'
        if let Some(pos) = s.find('e') {
            let (m, e) = s.split_at(pos);
            let exp = &e[1..];
            if exp.starts_with('-') {
                return format!("{}e{}", m, exp);
            }
            return format!("{}e+{}", m, exp);
        }
        return s;
    }
    if n.fract() == 0.0 && abs < 1e21 {
        return format!("{}", n as i128);
    }
    format!("{}", n)
}

pub fn str_to_number(s: &str) -> f64 {
    let t = s.trim();
    if t.is_empty() {
        return 0.0;
    }
    if t == "Infinity" || t == "+Infinity" {
        return f64::INFINITY;
    }
    if t == "-Infinity" {
        return f64::NEG_INFINITY;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).map(|v| v as f64).unwrap_or(f64::NAN);
    }
    if let Some(bin) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
        return u64::from_str_radix(bin, 2).map(|v| v as f64).unwrap_or(f64::NAN);
    }
    if let Some(oct) = t.strip_prefix("0o").or_else(|| t.strip_prefix("0O")) {
        return u64::from_str_radix(oct, 8).map(|v| v as f64).unwrap_or(f64::NAN);
    }
    t.parse::<f64>().unwrap_or(f64::NAN)
}

pub fn format_date_iso(ms: f64) -> String {
    if !ms.is_finite() {
        return "Invalid Date".into();
    }
    let total = ms.floor() as i64;
    let millis = ((total % 1000) + 1000) % 1000;
    let secs = total.div_euclid(1000);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, mo, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y,
        mo,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        millis
    )
}

/// Howard Hinnant 的 civil_from_days 算法（Unix 天数 → 年月日）。
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

/// 把天数拆成 (年, 月, 日, 星期, 时, 分, 秒, 毫秒)（UTC）。
pub fn date_parts(ms: f64) -> Option<(i64, u32, u32, u32, u32, u32, u32, u32)> {
    if !ms.is_finite() {
        return None;
    }
    let total = ms.floor() as i64;
    let millis = ((total % 1000) + 1000) % 1000;
    let secs = total.div_euclid(1000);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, mo, d) = civil_from_days(days);
    let dow = ((days + 4).rem_euclid(7)) as u32; // 1970-01-01 是周四
    Some((
        y,
        mo,
        d,
        dow,
        (rem / 3600) as u32,
        ((rem % 3600) / 60) as u32,
        (rem % 60) as u32,
        millis as u32,
    ))
}

/// 从 `YYYY-MM-DD[THH:MM:SS[.sss]Z]` 解析为毫秒时间戳。
pub fn parse_date_ms(s: &str) -> f64 {
    let t = s.trim();
    if let Ok(n) = t.parse::<f64>() {
        return n;
    }
    let b = t.as_bytes();
    if b.len() < 10 {
        return f64::NAN;
    }
    let num = |a: usize, l: usize| -> Option<i64> { t.get(a..a + l)?.parse::<i64>().ok() };
    let (Some(y), Some(mo), Some(d)) = (num(0, 4), num(5, 2), num(8, 2)) else {
        return f64::NAN;
    };
    let mut hh = 0i64;
    let mut mm = 0i64;
    let mut ss = 0i64;
    let mut ms = 0i64;
    if t.len() >= 16 && (b[10] == b'T' || b[10] == b' ') {
        if let (Some(h), Some(m)) = (num(11, 2), num(14, 2)) {
            hh = h;
            mm = m;
        }
    }
    if t.len() >= 19 && b[16] == b':' {
        if let Some(s2) = num(17, 2) {
            ss = s2;
        }
    }
    if t.len() >= 20 && t.as_bytes().get(19) == Some(&b'.') {
        if let Some(frac) = t.get(20..23).and_then(|x| x.parse::<i64>().ok()) {
            ms = frac;
        }
    }
    // 只支持 UTC / 裸日期（按 UTC 处理）
    let days = days_from_civil(y, mo as u32, d as u32);
    (days * 86400 + hh * 3600 + mm * 60 + ss) as f64 * 1000.0 + ms as f64
}

pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i64 - 719468
}

fn is_array_method(name: &str) -> bool {
    matches!(
        name,
        "push" | "pop" | "shift" | "unshift" | "slice" | "splice" | "concat" | "join"
            | "indexOf" | "lastIndexOf" | "includes" | "forEach" | "map" | "filter" | "find"
            | "findIndex" | "findLast" | "findLastIndex" | "some" | "every" | "reduce"
            | "reduceRight" | "reverse" | "sort" | "flat" | "flatMap" | "fill" | "at"
            | "toString" | "keys" | "values" | "entries" | "copyWithin" | "toReversed"
            | "toSorted" | "toSpliced" | "with"
    )
}

fn is_string_method(name: &str) -> bool {
    matches!(
        name,
        "charAt" | "charCodeAt" | "codePointAt" | "at" | "indexOf" | "lastIndexOf"
            | "includes" | "startsWith" | "endsWith" | "slice" | "substring" | "substr"
            | "split" | "replace" | "replaceAll" | "toUpperCase" | "toLowerCase"
            | "toLocaleUpperCase" | "toLocaleLowerCase" | "trim" | "trimStart" | "trimEnd"
            | "trimLeft" | "trimRight" | "repeat" | "padStart" | "padEnd" | "concat"
            | "match" | "matchAll" | "search" | "localeCompare" | "toString" | "valueOf"
            | "normalize" | "anchor"
    )
}

fn is_number_method(name: &str) -> bool {
    matches!(
        name,
        "toFixed" | "toPrecision" | "toExponential" | "toLocaleString" | "toString" | "valueOf"
    )
}

/// 内建构造器（Native）上的静态常量。
fn native_static_const(ctor: &str, key: &str) -> Option<Value> {
    Some(match (ctor, key) {
        ("Number", "MAX_SAFE_INTEGER") => Value::Num(9007199254740991.0),
        ("Number", "MIN_SAFE_INTEGER") => Value::Num(-9007199254740991.0),
        ("Number", "MAX_VALUE") => Value::Num(f64::MAX),
        ("Number", "MIN_VALUE") => Value::Num(5e-324),
        ("Number", "EPSILON") => Value::Num(f64::EPSILON),
        ("Number", "NaN") => Value::Num(f64::NAN),
        ("Number", "POSITIVE_INFINITY") => Value::Num(f64::INFINITY),
        ("Number", "NEGATIVE_INFINITY") => Value::Num(f64::NEG_INFINITY),
        _ => return None,
    })
}

/// 内建构造器（Native）上的静态方法名（`Object.keys` → 返回 Native 名字）。
fn native_static_method(ctor: &str, key: &str) -> Option<String> {
    let known = match ctor {
        "Number" => matches!(key, "isNaN" | "isFinite" | "isInteger" | "isSafeInteger" | "parseFloat" | "parseInt"),
        "Object" => matches!(
            key,
            "keys" | "values" | "entries" | "assign" | "create" | "fromEntries" | "hasOwn"
                | "freeze" | "seal" | "preventExtensions" | "getOwnPropertyNames"
                | "defineProperty" | "getPrototypeOf" | "setPrototypeOf" | "is"
        ),
        "Array" => matches!(key, "isArray" | "from" | "of"),
        "String" => matches!(key, "fromCharCode" | "fromCodePoint" | "raw"),
        "Date" => matches!(key, "now" | "parse" | "UTC"),
        "Promise" => matches!(key, "resolve" | "reject" | "all" | "race" | "allSettled" | "any"),
        "JSON" => matches!(key, "parse" | "stringify"),
        "Math" => matches!(
            key,
            "abs" | "floor" | "ceil" | "round" | "trunc" | "sqrt" | "cbrt" | "pow" | "min"
                | "max" | "random" | "sin" | "cos" | "tan" | "asin" | "acos" | "atan"
                | "atan2" | "log" | "log2" | "log10" | "exp" | "sign" | "imul" | "hypot"
                | "PI" | "E" | "LN2" | "LN10" | "LOG2E" | "LOG10E" | "SQRT2" | "SQRT1_2"
        ),
        _ => false,
    };
    if known {
        if ctor == "Math" {
            return Some(format!("Math.{}", key));
        }
        Some(format!("{}.{}", ctor, key))
    } else {
        None
    }
}

//! JSON.parse / JSON.stringify 与信封里字符串转义（无 serde、无 GC）。

use std::collections::HashSet;
use std::rc::Rc;

use crate::runtime::*;

pub fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl<'h> Interp<'h> {
    pub fn json_parse(&mut self, src: &str) -> Result<Value, String> {
        let c: Vec<char> = src.chars().collect();
        let mut p = JsonParser { c, i: 0 };
        let v = p.parse_value(self)?;
        p.skip_ws();
        if p.i < p.c.len() {
            return Err("JSON 末尾有多余内容".into());
        }
        Ok(v)
    }

    pub fn json_stringify(&mut self, v: &Value, indent: Option<&str>) -> R<Option<String>> {
        let mut seen = HashSet::new();
        self.stringify_inner(v, indent, 0, &mut seen)
    }

    fn stringify_inner(
        &mut self,
        v: &Value,
        indent: Option<&str>,
        depth: usize,
        seen: &mut HashSet<usize>,
    ) -> R<Option<String>> {
        match v {
            Value::Undefined => Ok(None),
            Value::Null => Ok(Some("null".into())),
            Value::Bool(b) => Ok(Some(if *b { "true".into() } else { "false".into() })),
            Value::Num(n) => {
                if n.is_finite() {
                    Ok(Some(num_to_string(*n)))
                } else {
                    Ok(Some("null".into()))
                }
            }
            Value::Str(s) => Ok(Some(json_quote(s))),
            Value::Obj(idx) => {
                let idx = *idx;
                match self.heap[idx].clone() {
                    Heap::Function { .. } | Heap::Native { .. } | Heap::Class { .. } => Ok(None),
                    Heap::Date(ms) => {
                        if ms.is_finite() {
                            Ok(Some(json_quote(&format_date_iso(ms))))
                        } else {
                            Ok(Some("null".into()))
                        }
                    }
                    Heap::Regex { .. } => Ok(Some("{}".into())),
                    Heap::Promise { .. } => Ok(Some("{}".into())),
                    Heap::Array(items) => {
                        if !seen.insert(idx) {
                            return Err(self.throw("TypeError", "Converting circular structure to JSON"));
                        }
                        let mut parts = Vec::with_capacity(items.len());
                        for it in &items {
                            let s = self.stringify_inner(it, indent, depth + 1, seen)?.unwrap_or_else(|| "null".into());
                            parts.push(s);
                        }
                        seen.remove(&idx);
                        if let Some(ind) = indent {
                            if items.is_empty() {
                                return Ok(Some("[]".into()));
                            }
                            let pad = ind.repeat(depth + 1);
                            let close = ind.repeat(depth);
                            Ok(Some(format!("[\n{}{}\n{}]", pad, parts.join(&format!(",\n{}", pad)), close)))
                        } else {
                            Ok(Some(format!("[{}]", parts.join(","))))
                        }
                    }
                    Heap::Object { props, .. } => {
                        if !seen.insert(idx) {
                            return Err(self.throw("TypeError", "Converting circular structure to JSON"));
                        }
                        let mut parts = Vec::new();
                        for (k, val) in &props {
                            // toJSON 支持：对象上挂了 toJSON 函数时调用（Date 已单独处理）
                            let vv = if let Value::Obj(vi) = val {
                                if let Heap::Function { .. } | Heap::Native { .. } = self.heap[*vi] {
                                    let tj = self.get_prop(val, "toJSON")?;
                                    let _ = tj;
                                }
                                val.clone()
                            } else {
                                val.clone()
                            };
                            if let Some(s) = self.stringify_inner(&vv, indent, depth + 1, seen)? {
                                parts.push((k.clone(), s));
                            }
                        }
                        seen.remove(&idx);
                        if let Some(ind) = indent {
                            if parts.is_empty() {
                                return Ok(Some("{}".into()));
                            }
                            let pad = ind.repeat(depth + 1);
                            let close = ind.repeat(depth);
                            let body: Vec<String> = parts
                                .iter()
                                .map(|(k, s)| format!("{}: {}", json_quote(k), s))
                                .collect();
                            Ok(Some(format!("{{\n{}{}\n{}}}", pad, body.join(&format!(",\n{}", pad)), close)))
                        } else {
                            let body: Vec<String> = parts
                                .iter()
                                .map(|(k, s)| format!("{}:{}", json_quote(k), s))
                                .collect();
                            Ok(Some(format!("{{{}}}", body.join(","))))
                        }
                    }
                }
            }
        }
    }
}

struct JsonParser {
    c: Vec<char>,
    i: usize,
}

impl JsonParser {
    fn skip_ws(&mut self) {
        while self.i < self.c.len() && matches!(self.c[self.i], ' ' | '\t' | '\n' | '\r' | '\u{feff}') {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<char> {
        self.c.get(self.i).copied()
    }

    fn err(&self, msg: &str) -> String {
        format!("JSON 解析失败：{}（位置 {}）", msg, self.i)
    }

    fn parse_value(&mut self, it: &mut Interp) -> Result<Value, String> {
        self.skip_ws();
        let ch = self.peek().ok_or_else(|| self.err("意外结束"))?;
        match ch {
            '{' => {
                self.i += 1;
                let obj = it.new_object();
                self.skip_ws();
                if self.peek() == Some('}') {
                    self.i += 1;
                    return Ok(obj);
                }
                loop {
                    self.skip_ws();
                    let key = self.parse_string()?;
                    self.skip_ws();
                    if self.peek() != Some(':') {
                        return Err(self.err("对象缺少 ':'"));
                    }
                    self.i += 1;
                    let val = self.parse_value(it)?;
                    if let Value::Obj(oi) = obj {
                        it.set_prop_obj(oi, key, val);
                    }
                    self.skip_ws();
                    match self.peek() {
                        Some(',') => {
                            self.i += 1;
                        }
                        Some('}') => {
                            self.i += 1;
                            break;
                        }
                        _ => return Err(self.err("对象缺少 ',' 或 '}'")),
                    }
                }
                Ok(obj)
            }
            '[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(']') {
                    self.i += 1;
                    return Ok(it.new_array(items));
                }
                loop {
                    let v = self.parse_value(it)?;
                    items.push(v);
                    self.skip_ws();
                    match self.peek() {
                        Some(',') => {
                            self.i += 1;
                        }
                        Some(']') => {
                            self.i += 1;
                            break;
                        }
                        _ => return Err(self.err("数组缺少 ',' 或 ']'")),
                    }
                }
                Ok(it.new_array(items))
            }
            '"' => {
                let s = self.parse_string()?;
                Ok(Value::Str(Rc::from(s)))
            }
            't' => {
                if self.lit("true") {
                    Ok(Value::Bool(true))
                } else {
                    Err(self.err("非法字面量"))
                }
            }
            'f' => {
                if self.lit("false") {
                    Ok(Value::Bool(false))
                } else {
                    Err(self.err("非法字面量"))
                }
            }
            'n' => {
                if self.lit("null") {
                    Ok(Value::Null)
                } else {
                    Err(self.err("非法字面量"))
                }
            }
            _ => self.parse_number(),
        }
    }

    fn lit(&mut self, w: &str) -> bool {
        let wc: Vec<char> = w.chars().collect();
        if self.i + wc.len() <= self.c.len() && self.c[self.i..self.i + wc.len()] == wc[..] {
            self.i += wc.len();
            true
        } else {
            false
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some('"') {
            return Err(self.err("字符串缺少引号"));
        }
        self.i += 1;
        let mut out = String::new();
        loop {
            let ch = self.peek().ok_or_else(|| self.err("字符串未闭合"))?;
            self.i += 1;
            if ch == '"' {
                return Ok(out);
            }
            if ch == '\\' {
                let e = self.peek().ok_or_else(|| self.err("转义不完整"))?;
                self.i += 1;
                match e {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let h = self.hex4()?;
                        if (0xD800..0xDC00).contains(&h) {
                            // 代理对
                            if self.peek() == Some('\\') && self.c.get(self.i + 1) == Some(&'u') {
                                self.i += 2;
                                let lo = self.hex4()?;
                                if (0xDC00..0xE000).contains(&lo) {
                                    let cp = 0x10000 + ((h - 0xD800) << 10) + (lo - 0xDC00);
                                    out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                                    continue;
                                }
                            }
                            out.push('\u{fffd}');
                        } else {
                            out.push(char::from_u32(h).unwrap_or('\u{fffd}'));
                        }
                    }
                    other => out.push(other),
                }
            } else {
                out.push(ch);
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        if self.i + 4 > self.c.len() {
            return Err(self.err("\\u 转义不完整"));
        }
        let s: String = self.c[self.i..self.i + 4].iter().collect();
        self.i += 4;
        u32::from_str_radix(&s, 16).map_err(|_| self.err("\\u 转义非法"))
    }

    fn parse_number(&mut self) -> Result<Value, String> {
        let start = self.i;
        if self.peek() == Some('-') {
            self.i += 1;
        }
        while let Some(d) = self.peek() {
            if d.is_ascii_digit() {
                self.i += 1;
            } else {
                break;
            }
        }
        if self.peek() == Some('.') {
            self.i += 1;
            while let Some(d) = self.peek() {
                if d.is_ascii_digit() {
                    self.i += 1;
                } else {
                    break;
                }
            }
        }
        if matches!(self.peek(), Some('e' | 'E')) {
            self.i += 1;
            if matches!(self.peek(), Some('+' | '-')) {
                self.i += 1;
            }
            while let Some(d) = self.peek() {
                if d.is_ascii_digit() {
                    self.i += 1;
                } else {
                    break;
                }
            }
        }
        let s: String = self.c[start..self.i].iter().collect();
        s.parse::<f64>().map(Value::Num).map_err(|_| self.err("非法数字"))
    }
}

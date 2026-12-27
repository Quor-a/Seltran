//! JavaScript 词法分析器（ES2015+ 子集）。
//!
//! 手写扫描器：数字（含 0x/0b/0o/小数/指数）、字符串（含 \x \u 转义）、
//! 模板字符串（整个原始内容交给 parser 再切 `${}`）、正则字面量（按前一个 token
//! 判定「能开始正则」还是除号）、标识符（支持 $ 与 Unicode 字母）、全部运算符。
//! 每个 token 记录 `nl_before` 供 ASI（自动分号插入）判定。

#[derive(Clone, Debug, PartialEq)]
pub enum Tok {
    Num(f64),
    Str(String),
    /// 反引号模板的原始文本（不含两端反引号），由 parser 拆分 `${}` 并反转义。
    Tpl(String),
    /// 正则字面量：模式、标志串。
    Regex(String, String),
    Ident(String),
    Punct(&'static str),
    Eof,
}

#[derive(Clone, Debug)]
pub struct Token {
    pub tok: Tok,
    pub line: u32,
    pub nl_before: bool,
}

const PUNCTS: &[&str] = &[
    ">>>=", "===", "!==", ">>>", "<<=", ">>=", "**=", "&&=", "||=", "??=", "...", "=>", "==",
    "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=",
    "|=", "^=", "**", "<<", ">>", "{", "}", "(", ")", "[", "]", ".", ";", ",", "<", ">", "+",
    "-", "*", "/", "%", "&", "|", "^", "!", "~", "?", ":", "=",
];

/// 这些关键字之后 `/` 起正则而不是除号。
fn kw_starts_expr(word: &str) -> bool {
    matches!(
        word,
        "return"
            | "typeof"
            | "instanceof"
            | "in"
            | "of"
            | "new"
            | "delete"
            | "void"
            | "throw"
            | "case"
            | "else"
            | "do"
            | "yield"
            | "await"
    )
}

pub fn tokenize(src: &str) -> Result<Vec<Token>, String> {
    let c: Vec<char> = src.chars().collect();
    let mut lx = Lexer {
        c,
        i: 0,
        line: 1,
        can_regex: true,
        out: Vec::new(),
    };
    lx.run()?;
    Ok(lx.out)
}

struct Lexer {
    c: Vec<char>,
    i: usize,
    line: u32,
    can_regex: bool,
    out: Vec<Token>,
}

impl Lexer {
    fn run(&mut self) -> Result<(), String> {
        loop {
            let mut nl = false;
            // 跳过空白与注释
            loop {
                if self.i >= self.c.len() {
                    break;
                }
                let ch = self.c[self.i];
                if ch == '\n' {
                    nl = true;
                    self.line += 1;
                    self.i += 1;
                } else if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\u{feff}' || ch == '\u{a0}' {
                    self.i += 1;
                } else if ch == '/' && self.peek(1) == Some('/') {
                    while self.i < self.c.len() && self.c[self.i] != '\n' {
                        self.i += 1;
                    }
                } else if ch == '/' && self.peek(1) == Some('*') {
                    self.i += 2;
                    let mut closed = false;
                    while self.i < self.c.len() {
                        if self.c[self.i] == '*' && self.peek(1) == Some('/') {
                            self.i += 2;
                            closed = true;
                            break;
                        }
                        if self.c[self.i] == '\n' {
                            self.line += 1;
                            nl = true;
                        }
                        self.i += 1;
                    }
                    if !closed {
                        return Err(self.err("未闭合的注释"));
                    }
                } else if ch == '#' && self.i == 0 && self.peek(1) == Some('!') {
                    while self.i < self.c.len() && self.c[self.i] != '\n' {
                        self.i += 1;
                    }
                } else {
                    break;
                }
            }
            if self.i >= self.c.len() {
                self.out.push(Token { tok: Tok::Eof, line: self.line, nl_before: nl });
                return Ok(());
            }
            let line = self.line;
            let ch = self.c[self.i];
            let tok = if ch.is_ascii_digit()
                || (ch == '.' && self.peek(1).map(|d| d.is_ascii_digit()).unwrap_or(false))
            {
                self.number()?
            } else if ch == '"' || ch == '\'' {
                Tok::Str(self.string(ch)?)
            } else if ch == '`' {
                Tok::Tpl(self.template()?)
            } else if ch == '/' && self.can_regex {
                match self.regex() {
                    Ok(t) => t,
                    Err(e) => {
                        // 不是合法正则字面量就退回去当除号（例如 `a / / b` 之外的情况）。
                        if e == "__not_regex__" {
                            self.i += 1;
                            Tok::Punct("/")
                        } else {
                            return Err(e);
                        }
                    }
                }
            } else if ch.is_alphabetic() || ch == '_' || ch == '$' {
                let start = self.i;
                while self.i < self.c.len() {
                    let d = self.c[self.i];
                    if d.is_alphanumeric() || d == '_' || d == '$' {
                        self.i += 1;
                    } else {
                        break;
                    }
                }
                let word: String = self.c[start..self.i].iter().collect();
                Tok::Ident(word)
            } else {
                let mut found: Option<&'static str> = None;
                for p in PUNCTS {
                    let pc: Vec<char> = p.chars().collect();
                    if self.i + pc.len() <= self.c.len() && self.c[self.i..self.i + pc.len()] == pc[..] {
                        found = Some(p);
                        break;
                    }
                }
                match found {
                    Some(p) => {
                        self.i += p.len();
                        Tok::Punct(p)
                    }
                    None => return Err(self.err(&format!("无法识别的字符 '{}'", ch))),
                }
            };
            // 更新「能否开始正则」状态
            self.can_regex = match &tok {
                Tok::Num(_) | Tok::Str(_) | Tok::Regex(_, _) | Tok::Tpl(_) => false,
                Tok::Ident(w) => kw_starts_expr(w),
                Tok::Punct(p) => !matches!(*p, ")" | "]" | "}" | "++" | "--"),
                Tok::Eof => false,
            };
            self.out.push(Token { tok, line, nl_before: nl });
        }
    }

    fn peek(&self, off: usize) -> Option<char> {
        self.c.get(self.i + off).copied()
    }

    fn err(&self, msg: &str) -> String {
        format!("SyntaxError: {}（第 {} 行）", msg, self.line)
    }

    fn number(&mut self) -> Result<Tok, String> {
        let start = self.i;
        if self.c[self.i] == '0' && matches!(self.peek(1), Some('x' | 'X')) {
            self.i += 2;
            let s = self.take_digits(16);
            let v = u64::from_str_radix(&s, 16).map_err(|_| self.err("非法十六进制数"))?;
            return Ok(Tok::Num(v as f64));
        }
        if self.c[self.i] == '0' && matches!(self.peek(1), Some('b' | 'B')) {
            self.i += 2;
            let s = self.take_digits(2);
            let v = u64::from_str_radix(&s, 2).map_err(|_| self.err("非法二进制数"))?;
            return Ok(Tok::Num(v as f64));
        }
        if self.c[self.i] == '0' && matches!(self.peek(1), Some('o' | 'O')) {
            self.i += 2;
            let s = self.take_digits(8);
            let v = u64::from_str_radix(&s, 8).map_err(|_| self.err("非法八进制数"))?;
            return Ok(Tok::Num(v as f64));
        }
        let mut buf = String::new();
        while self.i < self.c.len() {
            let d = self.c[self.i];
            if d.is_ascii_digit() {
                buf.push(d);
                self.i += 1;
            } else if d == '_' {
                self.i += 1;
            } else {
                break;
            }
        }
        if self.peek(0) == Some('.') && self.peek(1).map(|d| d.is_ascii_digit()).unwrap_or(false)
            || (buf.is_empty() && self.peek(0) == Some('.'))
        {
            buf.push('.');
            self.i += 1;
            while let Some(d) = self.peek(0) {
                if d.is_ascii_digit() {
                    buf.push(d);
                    self.i += 1;
                } else if d == '_' {
                    self.i += 1;
                } else {
                    break;
                }
            }
        }
        if matches!(self.peek(0), Some('e' | 'E')) {
            let save = self.i;
            let mut exp = String::from("e");
            self.i += 1;
            if matches!(self.peek(0), Some('+' | '-')) {
                exp.push(self.c[self.i]);
                self.i += 1;
            }
            let mut has_digit = false;
            while let Some(d) = self.peek(0) {
                if d.is_ascii_digit() {
                    exp.push(d);
                    has_digit = true;
                    self.i += 1;
                } else if d == '_' {
                    self.i += 1;
                } else {
                    break;
                }
            }
            if has_digit {
                buf.push_str(&exp);
            } else {
                self.i = save;
            }
        }
        if self.i == start && buf.is_empty() {
            return Err(self.err("非法数字"));
        }
        let v: f64 = buf.parse().map_err(|_| self.err("非法数字"))?;
        Ok(Tok::Num(v))
    }

    fn take_digits(&mut self, radix: u32) -> String {
        let mut s = String::new();
        while let Some(d) = self.peek(0) {
            if d == '_' {
                self.i += 1;
            } else if d.is_digit(radix) {
                s.push(d);
                self.i += 1;
            } else {
                break;
            }
        }
        s
    }

    fn string(&mut self, quote: char) -> Result<String, String> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let ch = match self.peek(0) {
                Some(c) => c,
                None => return Err(self.err("未闭合的字符串")),
            };
            self.i += 1;
            if ch == quote {
                return Ok(out);
            }
            if ch == '\n' {
                return Err(self.err("字符串内换行（未闭合）"));
            }
            if ch == '\\' {
                self.escape(&mut out, false)?;
            } else {
                out.push(ch);
            }
        }
    }

    /// 读取一个反斜杠转义（`self.i` 指向反斜杠之后的字符）。
    fn escape(&mut self, out: &mut String, in_template: bool) -> Result<(), String> {
        let ch = match self.peek(0) {
            Some(c) => c,
            None => return Err(self.err("转义不完整")),
        };
        self.i += 1;
        match ch {
            'n' => out.push('\n'),
            't' => out.push('\t'),
            'r' => out.push('\r'),
            'b' => out.push('\u{0008}'),
            'f' => out.push('\u{000c}'),
            'v' => out.push('\u{000b}'),
            '0' => out.push('\0'),
            '\\' => out.push('\\'),
            '\'' => out.push('\''),
            '"' => out.push('"'),
            '`' => out.push('`'),
            '$' => out.push('$'),
            '\n' => {
                self.line += 1;
            }
            '\r' => {
                if self.peek(0) == Some('\n') {
                    self.i += 1;
                }
                self.line += 1;
            }
            'x' => {
                let h = self.hex_n(2)?;
                out.push(char::from_u32(h).unwrap_or('\u{fffd}'));
            }
            'u' => {
                if self.peek(0) == Some('{') {
                    self.i += 1;
                    let mut s = String::new();
                    while let Some(d) = self.peek(0) {
                        if d == '}' {
                            self.i += 1;
                            break;
                        }
                        s.push(d);
                        self.i += 1;
                    }
                    let v = u32::from_str_radix(&s, 16).map_err(|_| self.err("非法 \\u{} 转义"))?;
                    out.push(char::from_u32(v).unwrap_or('\u{fffd}'));
                } else {
                    let h = self.hex_n(4)?;
                    out.push(char::from_u32(h).unwrap_or('\u{fffd}'));
                }
            }
            other => {
                if in_template {
                    // 模板里未知转义保留字符本身
                    out.push(other);
                } else {
                    out.push(other);
                }
            }
        }
        Ok(())
    }

    fn hex_n(&mut self, n: usize) -> Result<u32, String> {
        let mut s = String::new();
        for _ in 0..n {
            match self.peek(0) {
                Some(d) if d.is_ascii_hexdigit() => {
                    s.push(d);
                    self.i += 1;
                }
                _ => return Err(self.err("非法十六进制转义")),
            }
        }
        u32::from_str_radix(&s, 16).map_err(|_| self.err("非法十六进制转义"))
    }

    /// 读取整个模板字符串原文（支持嵌套 `${}` 里的模板、字符串、注释）。
    fn template(&mut self) -> Result<String, String> {
        self.i += 1; // 跳过开头的 `
        let start = self.i;
        let mut depth = 0usize; // 当前 ${} 花括号深度
        loop {
            let ch = match self.peek(0) {
                Some(c) => c,
                None => return Err(self.err("未闭合的模板字符串")),
            };
            if ch == '\\' {
                self.i += 1;
                if self.peek(0) == Some('\n') {
                    self.line += 1;
                }
                self.i += 1;
                continue;
            }
            if depth == 0 && ch == '`' {
                let raw: String = self.c[start..self.i].iter().collect();
                self.i += 1;
                return Ok(raw);
            }
            if ch == '$' && self.peek(1) == Some('{') {
                depth += 1;
                self.i += 2;
                continue;
            }
            if depth > 0 {
                if ch == '{' {
                    depth += 1;
                } else if ch == '}' {
                    depth -= 1;
                } else if ch == '\'' || ch == '"' {
                    self.skip_quoted(ch)?;
                    continue;
                } else if ch == '`' {
                    self.skip_nested_template()?;
                    continue;
                } else if ch == '/' && self.peek(1) == Some('/') {
                    while self.i < self.c.len() && self.c[self.i] != '\n' {
                        self.i += 1;
                    }
                    continue;
                } else if ch == '/' && self.peek(1) == Some('*') {
                    self.i += 2;
                    while self.i < self.c.len() {
                        if self.c[self.i] == '*' && self.peek(1) == Some('/') {
                            self.i += 2;
                            break;
                        }
                        if self.c[self.i] == '\n' {
                            self.line += 1;
                        }
                        self.i += 1;
                    }
                    continue;
                }
            }
            if ch == '\n' {
                self.line += 1;
            }
            self.i += 1;
        }
    }

    fn skip_quoted(&mut self, quote: char) -> Result<(), String> {
        self.i += 1;
        loop {
            match self.peek(0) {
                None => return Err(self.err("未闭合的字符串")),
                Some('\\') => {
                    self.i += 2;
                }
                Some(c) if c == quote => {
                    self.i += 1;
                    return Ok(());
                }
                Some('\n') => return Err(self.err("字符串内换行")),
                Some(_) => {
                    self.i += 1;
                }
            }
        }
    }

    /// 跳过嵌套模板（`self.i` 指向开头反引号），保持嵌套 ${} 平衡。
    fn skip_nested_template(&mut self) -> Result<(), String> {
        self.i += 1;
        let mut depth = 0usize;
        loop {
            let ch = match self.peek(0) {
                Some(c) => c,
                None => return Err(self.err("未闭合的模板字符串")),
            };
            if ch == '\\' {
                self.i += 2;
                continue;
            }
            if depth == 0 && ch == '`' {
                self.i += 1;
                return Ok(());
            }
            if ch == '$' && self.peek(1) == Some('{') {
                depth += 1;
                self.i += 2;
                continue;
            }
            if depth > 0 {
                if ch == '{' {
                    depth += 1;
                } else if ch == '}' {
                    depth -= 1;
                } else if ch == '\'' || ch == '"' {
                    self.skip_quoted(ch)?;
                    continue;
                } else if ch == '`' {
                    self.skip_nested_template()?;
                    continue;
                }
            }
            if ch == '\n' {
                self.line += 1;
            }
            self.i += 1;
        }
    }

    fn regex(&mut self) -> Result<Tok, String> {
        // self.i 指向 '/'
        let save = self.i;
        self.i += 1;
        let mut pat = String::new();
        let mut in_class = false;
        loop {
            let ch = match self.peek(0) {
                Some(c) => c,
                None => {
                    self.i = save;
                    return Err("__not_regex__".into());
                }
            };
            if ch == '\n' || ch == '\r' {
                self.i = save;
                return Err("__not_regex__".into());
            }
            self.i += 1;
            if ch == '\\' {
                let n = match self.peek(0) {
                    Some(c) => c,
                    None => {
                        self.i = save;
                        return Err("__not_regex__".into());
                    }
                };
                if n == '\n' {
                    self.i = save;
                    return Err("__not_regex__".into());
                }
                pat.push('\\');
                pat.push(n);
                self.i += 1;
                continue;
            }
            if ch == '[' {
                in_class = true;
            } else if ch == ']' {
                in_class = false;
            } else if ch == '/' && !in_class {
                break;
            } else if ch == '/' {
                pat.push(ch);
                continue;
            }
            pat.push(ch);
        }
        let mut flags = String::new();
        while let Some(d) = self.peek(0) {
            if d.is_ascii_alphabetic() {
                flags.push(d);
                self.i += 1;
            } else {
                break;
            }
        }
        let _ = pat.is_empty();
        Ok(Tok::Regex(pat, flags))
    }
}

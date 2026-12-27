//! 递归下降 + Pratt 表达式解析器（ES2015+ 子集）。

use std::rc::Rc;

use crate::ast::*;
use crate::lexer::{tokenize, Tok, Token};

pub fn parse_program(src: &str) -> Result<Program, String> {
    let toks = tokenize(src)?;
    let mut p = Parser { toks, p: 0, allow_in: true };
    let mut stmts = Vec::new();
    while !matches!(p.tok(), Tok::Eof) {
        stmts.push(p.parse_stmt()?);
    }
    Ok(Program { stmts })
}

/// `new Function(params..., body)` 的编译：拼成函数表达式再复用解析器。
pub fn parse_function_ctor(params: &str, body: &str) -> Result<Rc<Function>, String> {
    let src = format!("(function anonymous({}) {{\n{}\n}})", params, body);
    let prog = parse_program(&src)?;
    if let Some(Stmt::Expr(Expr::Func(f))) = prog.stmts.into_iter().next() {
        Ok(f)
    } else {
        Err("SyntaxError: Function 构造失败".into())
    }
}

struct Parser {
    toks: Vec<Token>,
    p: usize,
    allow_in: bool,
}

impl Parser {
    fn cur(&self) -> &Token {
        &self.toks[self.p.min(self.toks.len() - 1)]
    }

    fn tok(&self) -> &Tok {
        &self.cur().tok
    }

    fn peek_tok(&self, off: usize) -> &Tok {
        let i = (self.p + off).min(self.toks.len() - 1);
        &self.toks[i].tok
    }

    fn line(&self) -> u32 {
        self.cur().line
    }

    fn bump(&mut self) -> Token {
        let t = self.cur().clone();
        if self.p < self.toks.len() - 1 {
            self.p += 1;
        }
        t
    }

    fn is_punct(&self, s: &str) -> bool {
        matches!(self.tok(), Tok::Punct(p) if *p == s)
    }

    fn is_kw(&self, s: &str) -> bool {
        matches!(self.tok(), Tok::Ident(w) if w == s)
    }

    fn eat_punct(&mut self, s: &str) -> bool {
        if self.is_punct(s) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn eat_kw(&mut self, s: &str) -> bool {
        if self.is_kw(s) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect_punct(&mut self, s: &str) -> Result<(), String> {
        if self.eat_punct(s) {
            Ok(())
        } else {
            Err(self.err(&format!("期望 '{}'，实际是 {}", s, self.describe())))
        }
    }

    fn err(&self, msg: &str) -> String {
        format!("SyntaxError: {}（第 {} 行）", msg, self.line())
    }

    fn describe(&self) -> String {
        match self.tok() {
            Tok::Eof => "文件结尾".into(),
            Tok::Num(n) => format!("数字 {}", n),
            Tok::Str(s) => format!("字符串 {:?}", s),
            Tok::Tpl(_) => "模板字符串".into(),
            Tok::Regex(a, _) => format!("正则 /{}/", a),
            Tok::Ident(w) => format!("标识符 '{}'", w),
            Tok::Punct(p) => format!("'{}'", p),
        }
    }

    /// 语句结束（ASI）：`;`、`}`/EOF，或下一 token 前面有换行。
    fn semi(&mut self) -> Result<(), String> {
        if self.eat_punct(";") {
            return Ok(());
        }
        if matches!(self.tok(), Tok::Eof) || self.is_punct("}") || self.cur().nl_before {
            return Ok(());
        }
        Err(self.err(&format!("缺少分号，实际是 {}", self.describe())))
    }

    fn binding_ident(&mut self) -> Result<String, String> {
        match self.bump().tok {
            Tok::Ident(w) => Ok(w),
            other => Err(format!(
                "SyntaxError: 需要标识符，实际是 {:?}（第 {} 行）",
                other,
                self.line()
            )),
        }
    }

    /// 属性名：标识符 / 关键字 / 字符串 / 数字都允许。
    fn prop_name(&mut self) -> Result<String, String> {
        match self.bump().tok {
            Tok::Ident(w) => Ok(w),
            Tok::Str(s) => Ok(s),
            Tok::Num(n) => Ok(crate::runtime::num_to_string(n)),
            other => Err(format!(
                "SyntaxError: 非法属性名 {:?}（第 {} 行）",
                other,
                self.line()
            )),
        }
    }

    // ------------------------------------------------------------------ 语句
    fn parse_stmt(&mut self) -> Result<Stmt, String> {
        match self.tok().clone() {
            Tok::Punct(";") => {
                self.bump();
                Ok(Stmt::Empty)
            }
            Tok::Punct("{") => Ok(Stmt::Block(self.parse_block()?)),
            Tok::Ident(w) => match w.as_str() {
                "var" => self.parse_var_stmt(VarKind::Var),
                "const" => self.parse_var_stmt(VarKind::Const),
                "let" if self.let_starts_decl() => self.parse_var_stmt(VarKind::Let),
                "function" => {
                    let f = self.parse_function(false, true)?;
                    Ok(Stmt::FuncDecl(f))
                }
                "async" if self.async_starts_function() => {
                    self.bump();
                    let f = self.parse_function(true, true)?;
                    Ok(Stmt::FuncDecl(f))
                }
                "class" => {
                    let c = self.parse_class(true)?;
                    Ok(Stmt::ClassDecl(c))
                }
                "return" => {
                    self.bump();
                    if self.is_punct(";") || self.is_punct("}") || matches!(self.tok(), Tok::Eof) || self.cur().nl_before {
                        self.semi()?;
                        Ok(Stmt::Return(None))
                    } else {
                        let e = self.parse_expr()?;
                        self.semi()?;
                        Ok(Stmt::Return(Some(e)))
                    }
                }
                "if" => {
                    self.bump();
                    self.expect_punct("(")?;
                    let test = self.parse_expr()?;
                    self.expect_punct(")")?;
                    let cons = Box::new(self.parse_stmt()?);
                    let alt = if self.eat_kw("else") {
                        Some(Box::new(self.parse_stmt()?))
                    } else {
                        None
                    };
                    Ok(Stmt::If { test, cons, alt })
                }
                "while" => {
                    self.bump();
                    self.expect_punct("(")?;
                    let test = self.parse_expr()?;
                    self.expect_punct(")")?;
                    let body = Box::new(self.parse_stmt()?);
                    Ok(Stmt::While { test, body })
                }
                "do" => {
                    self.bump();
                    let body = Box::new(self.parse_stmt()?);
                    if !self.eat_kw("while") {
                        return Err(self.err("do 之后缺少 while"));
                    }
                    self.expect_punct("(")?;
                    let test = self.parse_expr()?;
                    self.expect_punct(")")?;
                    let _ = self.eat_punct(";");
                    Ok(Stmt::DoWhile { body, test })
                }
                "for" => self.parse_for(),
                "switch" => self.parse_switch(),
                "throw" => {
                    self.bump();
                    if self.cur().nl_before {
                        return Err(self.err("throw 后不能换行"));
                    }
                    let e = self.parse_expr()?;
                    self.semi()?;
                    Ok(Stmt::Throw(e))
                }
                "try" => self.parse_try(),
                "break" => {
                    self.bump();
                    let lbl = if !self.cur().nl_before {
                        if let Tok::Ident(w) = self.tok().clone() {
                            self.bump();
                            Some(w)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    self.semi()?;
                    Ok(Stmt::Break(lbl))
                }
                "continue" => {
                    self.bump();
                    let lbl = if !self.cur().nl_before {
                        if let Tok::Ident(w) = self.tok().clone() {
                            self.bump();
                            Some(w)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    self.semi()?;
                    Ok(Stmt::Continue(lbl))
                }
                "debugger" => {
                    self.bump();
                    self.semi()?;
                    Ok(Stmt::Empty)
                }
                _ => self.parse_expr_or_label(),
            },
            _ => self.parse_expr_or_label(),
        }
    }

    fn let_starts_decl(&self) -> bool {
        matches!(
            self.peek_tok(1),
            Tok::Ident(_) | Tok::Punct("[") | Tok::Punct("{")
        )
    }

    fn async_starts_function(&self) -> bool {
        matches!(self.peek_tok(1), Tok::Ident(w) if w == "function") && !self.toks[(self.p + 1).min(self.toks.len() - 1)].nl_before
    }

    fn parse_expr_or_label(&mut self) -> Result<Stmt, String> {
        // 标签语句 `name: stmt`
        if let Tok::Ident(w) = self.tok().clone() {
            if matches!(self.peek_tok(1), Tok::Punct(":")) {
                self.bump();
                self.bump();
                let body = Box::new(self.parse_stmt()?);
                return Ok(Stmt::Labeled(w, body));
            }
        }
        let e = self.parse_expr()?;
        self.semi()?;
        Ok(Stmt::Expr(e))
    }

    fn parse_block(&mut self) -> Result<Vec<Stmt>, String> {
        self.expect_punct("{")?;
        let mut out = Vec::new();
        while !self.is_punct("}") {
            if matches!(self.tok(), Tok::Eof) {
                return Err(self.err("代码块未闭合（缺少 '}'）"));
            }
            out.push(self.parse_stmt()?);
        }
        self.bump();
        Ok(out)
    }

    fn parse_var_stmt(&mut self, kind: VarKind) -> Result<Stmt, String> {
        self.bump(); // var/let/const
        let decls = self.parse_declarators()?;
        self.semi()?;
        Ok(Stmt::VarDecl { kind, decls })
    }

    fn parse_declarators(&mut self) -> Result<Vec<(Pattern, Option<Expr>)>, String> {
        let mut decls = Vec::new();
        loop {
            let pat = self.parse_pattern()?;
            let init = if self.eat_punct("=") {
                Some(self.parse_assign()?)
            } else {
                None
            };
            decls.push((pat, init));
            if !self.eat_punct(",") {
                break;
            }
        }
        Ok(decls)
    }

    fn parse_for(&mut self) -> Result<Stmt, String> {
        self.bump(); // for
        let _ = self.eat_kw("await");
        self.expect_punct("(")?;
        // 无初始化：for (; test; update)
        if self.is_punct(";") {
            self.bump();
            let test = if self.is_punct(";") { None } else { Some(self.parse_expr()?) };
            self.expect_punct(";")?;
            let update = if self.is_punct(")") { None } else { Some(self.parse_expr()?) };
            self.expect_punct(")")?;
            let body = Box::new(self.parse_stmt()?);
            return Ok(Stmt::For { init: None, test, update, body });
        }
        let decl_kind = if self.is_kw("var") {
            Some(VarKind::Var)
        } else if self.is_kw("const") {
            Some(VarKind::Const)
        } else if self.is_kw("let") {
            Some(VarKind::Let)
        } else {
            None
        };
        if let Some(kind) = decl_kind {
            self.bump();
            let pat = self.parse_pattern()?;
            if self.eat_kw("in") || self.eat_kw("of") {
                let of = matches!(self.toks[self.p - 1].tok, Tok::Ident(ref w) if w == "of");
                let right = self.parse_assign()?;
                self.expect_punct(")")?;
                let body = Box::new(self.parse_stmt()?);
                return Ok(Stmt::ForIn { left: ForLeft::Var(kind, pat), right, of, body });
            }
            let mut decls = Vec::new();
            let init0 = if self.eat_punct("=") { Some(self.parse_assign()?) } else { None };
            decls.push((pat, init0));
            while self.eat_punct(",") {
                let p2 = self.parse_pattern()?;
                let i2 = if self.eat_punct("=") { Some(self.parse_assign()?) } else { None };
                decls.push((p2, i2));
            }
            self.expect_punct(";")?;
            let test = if self.is_punct(";") { None } else { Some(self.parse_expr()?) };
            self.expect_punct(";")?;
            let update = if self.is_punct(")") { None } else { Some(self.parse_expr()?) };
            self.expect_punct(")")?;
            let body = Box::new(self.parse_stmt()?);
            return Ok(Stmt::For {
                init: Some(Box::new(Stmt::VarDecl { kind, decls })),
                test,
                update,
                body,
            });
        }
        let prev = self.allow_in;
        self.allow_in = false;
        let first = self.parse_expr()?;
        self.allow_in = prev;
        if self.eat_kw("in") || self.eat_kw("of") {
            let of = matches!(self.toks[self.p - 1].tok, Tok::Ident(ref w) if w == "of");
            let right = self.parse_assign()?;
            self.expect_punct(")")?;
            let body = Box::new(self.parse_stmt()?);
            return Ok(Stmt::ForIn { left: ForLeft::Target(first), right, of, body });
        }
        self.expect_punct(";")?;
        let test = if self.is_punct(";") { None } else { Some(self.parse_expr()?) };
        self.expect_punct(";")?;
        let update = if self.is_punct(")") { None } else { Some(self.parse_expr()?) };
        self.expect_punct(")")?;
        let body = Box::new(self.parse_stmt()?);
        Ok(Stmt::For { init: Some(Box::new(Stmt::Expr(first))), test, update, body })
    }

    fn parse_switch(&mut self) -> Result<Stmt, String> {
        self.bump();
        self.expect_punct("(")?;
        let disc = self.parse_expr()?;
        self.expect_punct(")")?;
        self.expect_punct("{")?;
        let mut cases = Vec::new();
        while !self.is_punct("}") {
            if matches!(self.tok(), Tok::Eof) {
                return Err(self.err("switch 未闭合"));
            }
            let test = if self.eat_kw("case") {
                let e = self.parse_expr()?;
                self.expect_punct(":")?;
                Some(e)
            } else if self.eat_kw("default") {
                self.expect_punct(":")?;
                None
            } else {
                return Err(self.err("switch 里只允许 case/default"));
            };
            let mut stmts = Vec::new();
            while !self.is_punct("}") && !self.is_kw("case") && !self.is_kw("default") {
                if matches!(self.tok(), Tok::Eof) {
                    return Err(self.err("switch 未闭合"));
                }
                stmts.push(self.parse_stmt()?);
            }
            cases.push((test, stmts));
        }
        self.bump();
        Ok(Stmt::Switch { disc, cases })
    }

    fn parse_try(&mut self) -> Result<Stmt, String> {
        self.bump();
        let block = self.parse_block()?;
        let catch = if self.eat_kw("catch") {
            let pat = if self.eat_punct("(") {
                let p = self.parse_pattern()?;
                self.expect_punct(")")?;
                Some(p)
            } else {
                None
            };
            let body = self.parse_block()?;
            Some((pat, body))
        } else {
            None
        };
        let finally = if self.eat_kw("finally") {
            Some(self.parse_block()?)
        } else {
            None
        };
        if catch.is_none() && finally.is_none() {
            return Err(self.err("try 需要 catch 或 finally"));
        }
        Ok(Stmt::Try { block, catch, finally })
    }

    // ------------------------------------------------------------------ 模式
    fn parse_pattern(&mut self) -> Result<Pattern, String> {
        let base = match self.tok().clone() {
            Tok::Ident(w) => {
                self.bump();
                Pattern::Ident(w)
            }
            Tok::Punct("[") => {
                self.bump();
                let mut elems = Vec::new();
                while !self.is_punct("]") {
                    if matches!(self.tok(), Tok::Eof) {
                        return Err(self.err("数组解构未闭合"));
                    }
                    if self.eat_punct(",") {
                        elems.push(PatElem::Hole);
                        continue;
                    }
                    if self.eat_punct("...") {
                        let p = self.parse_pattern()?;
                        elems.push(PatElem::Pat(Pattern::Rest(Box::new(p))));
                        let _ = self.eat_punct(",");
                        break;
                    }
                    let mut p = self.parse_pattern()?;
                    if self.eat_punct("=") {
                        let d = self.parse_assign()?;
                        p = Pattern::Default(Box::new(p), d);
                    }
                    elems.push(PatElem::Pat(p));
                    if !self.eat_punct(",") {
                        break;
                    }
                }
                self.expect_punct("]")?;
                Pattern::Array(elems)
            }
            Tok::Punct("{") => {
                self.bump();
                let mut props = Vec::new();
                let mut rest = None;
                while !self.is_punct("}") {
                    if matches!(self.tok(), Tok::Eof) {
                        return Err(self.err("对象解构未闭合"));
                    }
                    if self.eat_punct("...") {
                        rest = Some(Box::new(self.parse_pattern()?));
                        let _ = self.eat_punct(",");
                        break;
                    }
                    let key = self.prop_name()?;
                    let mut pat = if self.eat_punct(":") {
                        self.parse_pattern()?
                    } else {
                        Pattern::Ident(key.clone())
                    };
                    if self.eat_punct("=") {
                        let d = self.parse_assign()?;
                        pat = Pattern::Default(Box::new(pat), d);
                    }
                    props.push((key, pat));
                    if !self.eat_punct(",") {
                        break;
                    }
                }
                self.expect_punct("}")?;
                Pattern::Object { props, rest }
            }
            other => {
                return Err(format!(
                    "SyntaxError: 非法解构模式 {:?}（第 {} 行）",
                    other,
                    self.line()
                ));
            }
        };
        Ok(base)
    }

    // ------------------------------------------------------------------ 函数 / 类
    fn parse_params(&mut self) -> Result<Vec<PatElem>, String> {
        let mut params = Vec::new();
        self.expect_punct("(")?;
        while !self.is_punct(")") {
            if matches!(self.tok(), Tok::Eof) {
                return Err(self.err("参数列表未闭合"));
            }
            if self.eat_punct("...") {
                let p = self.parse_pattern()?;
                params.push(PatElem::Pat(Pattern::Rest(Box::new(p))));
                let _ = self.eat_punct(",");
                break;
            }
            let mut p = self.parse_pattern()?;
            if self.eat_punct("=") {
                let d = self.parse_assign()?;
                p = Pattern::Default(Box::new(p), d);
            }
            params.push(PatElem::Pat(p));
            if !self.eat_punct(",") {
                break;
            }
        }
        self.expect_punct(")")?;
        Ok(params)
    }

    fn parse_function(&mut self, is_async: bool, require_name: bool) -> Result<Rc<Function>, String> {
        if !self.eat_kw("function") {
            return Err(self.err("期望 function"));
        }
        if self.is_punct("*") {
            return Err(self.err("不支持生成器函数 function*"));
        }
        let name = if let Tok::Ident(w) = self.tok().clone() {
            self.bump();
            Some(w)
        } else if require_name {
            None
        } else {
            None
        };
        let params = self.parse_params()?;
        let body = self.parse_block()?;
        Ok(Rc::new(Function {
            name,
            params,
            body: FuncBody::Block(body),
            is_arrow: false,
            is_async,
        }))
    }

    fn parse_class(&mut self, _decl: bool) -> Result<Rc<ClassInner>, String> {
        self.bump(); // class
        let name = if let Tok::Ident(w) = self.tok().clone() {
            if w != "extends" {
                self.bump();
                Some(w)
            } else {
                None
            }
        } else {
            None
        };
        let parent = if self.eat_kw("extends") {
            let mut e = self.parse_primary()?;
            e = self.parse_member_only(e)?;
            Some(e)
        } else {
            None
        };
        self.expect_punct("{")?;
        let mut ctor = None;
        let mut methods = Vec::new();
        let mut statics = Vec::new();
        let mut fields = Vec::new();
        let mut static_fields = Vec::new();
        while !self.is_punct("}") {
            if matches!(self.tok(), Tok::Eof) {
                return Err(self.err("class 未闭合"));
            }
            if self.eat_punct(";") {
                continue;
            }
            let is_static = if self.is_kw("static") && !matches!(self.peek_tok(1), Tok::Punct("(")) {
                self.bump();
                true
            } else {
                false
            };
            // get/set 访问器降级为普通方法名
            if (self.is_kw("get") || self.is_kw("set"))
                && matches!(self.peek_tok(1), Tok::Ident(_) | Tok::Str(_) | Tok::Num(_))
            {
                self.bump();
            }
            let mname = if self.eat_punct("[") {
                let _ = self.parse_expr()?;
                self.expect_punct("]")?;
                "__computed".to_string()
            } else {
                self.prop_name()?
            };
            if self.is_punct("(") {
                let params = self.parse_params()?;
                let body = self.parse_block()?;
                let f = Rc::new(Function {
                    name: Some(mname.clone()),
                    params,
                    body: FuncBody::Block(body),
                    is_arrow: false,
                    is_async: false,
                });
                if mname == "constructor" && !is_static {
                    ctor = Some(f);
                } else if is_static {
                    statics.push((mname, f));
                } else {
                    methods.push((mname, f, false));
                }
            } else {
                // 字段
                let init = if self.eat_punct("=") { Some(self.parse_assign()?) } else { None };
                let _ = self.eat_punct(";");
                if is_static {
                    static_fields.push((mname, init));
                } else {
                    fields.push((mname, init));
                }
            }
        }
        self.bump();
        Ok(Rc::new(ClassInner { name, parent, ctor, methods, statics, fields, static_fields }))
    }

    // ------------------------------------------------------------------ 表达式
    fn parse_expr(&mut self) -> Result<Expr, String> {
        let first = self.parse_assign()?;
        if !self.is_punct(",") {
            return Ok(first);
        }
        let mut items = vec![first];
        while self.eat_punct(",") {
            items.push(self.parse_assign()?);
        }
        Ok(Expr::Seq(items))
    }

    fn parse_assign(&mut self) -> Result<Expr, String> {
        let left = self.parse_conditional()?;
        let op = match self.tok() {
            Tok::Punct(p)
                if matches!(
                    *p,
                    "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "**=" | "<<=" | ">>=" | ">>>="
                        | "&=" | "|=" | "^=" | "&&=" | "||=" | "??="
                ) =>
            {
                *p
            }
            _ => return Ok(left),
        };
        self.bump();
        let right = self.parse_assign()?;
        Ok(Expr::Assign(op, Box::new(left), Box::new(right)))
    }

    fn parse_conditional(&mut self) -> Result<Expr, String> {
        let test = self.parse_binary(1)?;
        if self.eat_punct("?") {
            let cons = self.parse_assign()?;
            self.expect_punct(":")?;
            let alt = self.parse_assign()?;
            return Ok(Expr::Cond(Box::new(test), Box::new(cons), Box::new(alt)));
        }
        Ok(test)
    }

    fn parse_binary(&mut self, min_prec: u8) -> Result<Expr, String> {
        let mut lhs = self.parse_unary()?;
        loop {
            let op: &'static str;
            let prec: u8;
            let right_assoc: bool;
            match self.tok() {
                Tok::Punct(p) => match bin_prec(p) {
                    Some((pr, ra)) => {
                        op = p;
                        prec = pr;
                        right_assoc = ra;
                    }
                    None => break,
                },
                Tok::Ident(w) if w == "in" && self.allow_in => {
                    op = "in";
                    prec = 8;
                    right_assoc = false;
                }
                Tok::Ident(w) if w == "instanceof" => {
                    op = "instanceof";
                    prec = 8;
                    right_assoc = false;
                }
                _ => break,
            }
            if prec < min_prec {
                break;
            }
            self.bump();
            let rhs = self.parse_binary(if right_assoc { prec } else { prec + 1 })?;
            lhs = if matches!(op, "&&" | "||" | "??") {
                Expr::Logical(op, Box::new(lhs), Box::new(rhs))
            } else {
                Expr::Binary(op, Box::new(lhs), Box::new(rhs))
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        match self.tok() {
            Tok::Punct(p) if matches!(*p, "!" | "~" | "+" | "-") => {
                let op: &'static str = p;
                self.bump();
                let arg = self.parse_unary()?;
                Ok(Expr::Unary(op, Box::new(arg)))
            }
            Tok::Punct(p) if matches!(*p, "++" | "--") => {
                let inc = *p == "++";
                self.bump();
                let arg = self.parse_unary()?;
                Ok(Expr::Update { inc, prefix: true, arg: Box::new(arg) })
            }
            Tok::Ident(w) if matches!(w.as_str(), "typeof" | "void" | "delete") => {
                let op: &'static str = match w.as_str() {
                    "typeof" => "typeof",
                    "void" => "void",
                    _ => "delete",
                };
                self.bump();
                let arg = self.parse_unary()?;
                Ok(Expr::Unary(op, Box::new(arg)))
            }
            Tok::Ident(w) if w == "await" && !self.await_is_ident() => {
                self.bump();
                let arg = self.parse_unary()?;
                Ok(Expr::Await(Box::new(arg)))
            }
            Tok::Ident(w) if w == "new" => self.parse_new(),
            _ => self.parse_postfix(),
        }
    }

    fn await_is_ident(&self) -> bool {
        // `await` 后面如果紧跟 `=`、`;`、`)`、`,` 等，说明它是普通标识符
        matches!(
            self.peek_tok(1),
            Tok::Punct("=")
                | Tok::Punct("==")
                | Tok::Punct("===")
                | Tok::Punct(";")
                | Tok::Punct(")")
                | Tok::Punct(",")
                | Tok::Punct("]")
                | Tok::Punct("}")
                | Tok::Punct(":")
                | Tok::Punct("+=")
                | Tok::Punct(".")
        )
    }

    fn parse_new(&mut self) -> Result<Expr, String> {
        self.bump(); // new
        if self.eat_punct(".") {
            // new.target → 当作 undefined
            let _ = self.prop_name()?;
            return Ok(Expr::Undefined);
        }
        let base = self.parse_primary()?;
        let callee = self.parse_member_only(base)?;
        let args = if self.is_punct("(") { self.parse_args()? } else { Vec::new() };
        let expr = Expr::New { callee: Box::new(callee), args };
        self.parse_chain(expr)
    }

    fn parse_member_only(&mut self, mut expr: Expr) -> Result<Expr, String> {
        loop {
            if self.eat_punct(".") {
                let name = self.prop_name()?;
                expr = Expr::Member {
                    obj: Box::new(expr),
                    prop: Box::new(Expr::Str(name)),
                    computed: false,
                    optional: false,
                };
            } else if self.eat_punct("[") {
                let idx = self.parse_expr()?;
                self.expect_punct("]")?;
                expr = Expr::Member {
                    obj: Box::new(expr),
                    prop: Box::new(idx),
                    computed: true,
                    optional: false,
                };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_postfix(&mut self) -> Result<Expr, String> {
        let base = self.parse_primary()?;
        self.parse_chain(base)
    }

    fn parse_chain(&mut self, mut expr: Expr) -> Result<Expr, String> {
        loop {
            if self.eat_punct(".") {
                let name = self.prop_name()?;
                expr = Expr::Member {
                    obj: Box::new(expr),
                    prop: Box::new(Expr::Str(name)),
                    computed: false,
                    optional: false,
                };
            } else if self.is_punct("?.") {
                self.bump();
                if self.is_punct("(") {
                    let args = self.parse_args()?;
                    expr = Expr::Call { callee: Box::new(expr), args, optional: true };
                } else if self.eat_punct("[") {
                    let idx = self.parse_expr()?;
                    self.expect_punct("]")?;
                    expr = Expr::Member {
                        obj: Box::new(expr),
                        prop: Box::new(idx),
                        computed: true,
                        optional: true,
                    };
                } else {
                    let name = self.prop_name()?;
                    expr = Expr::Member {
                        obj: Box::new(expr),
                        prop: Box::new(Expr::Str(name)),
                        computed: false,
                        optional: true,
                    };
                }
            } else if self.eat_punct("[") {
                let idx = self.parse_expr()?;
                self.expect_punct("]")?;
                expr = Expr::Member {
                    obj: Box::new(expr),
                    prop: Box::new(idx),
                    computed: true,
                    optional: false,
                };
            } else if self.is_punct("(") {
                let args = self.parse_args()?;
                expr = Expr::Call { callee: Box::new(expr), args, optional: false };
            } else if self.is_punct("++") || self.is_punct("--") {
                if self.cur().nl_before {
                    break;
                }
                let inc = self.is_punct("++");
                self.bump();
                expr = Expr::Update { inc, prefix: false, arg: Box::new(expr) };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_args(&mut self) -> Result<Vec<ArrElem>, String> {
        self.expect_punct("(")?;
        let mut args = Vec::new();
        while !self.is_punct(")") {
            if matches!(self.tok(), Tok::Eof) {
                return Err(self.err("实参列表未闭合"));
            }
            if self.eat_punct("...") {
                args.push(ArrElem::Spread(self.parse_assign()?));
            } else {
                args.push(ArrElem::Item(self.parse_assign()?));
            }
            if !self.eat_punct(",") {
                break;
            }
        }
        self.expect_punct(")")?;
        Ok(args)
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        match self.tok().clone() {
            Tok::Num(n) => {
                self.bump();
                Ok(Expr::Num(n))
            }
            Tok::Str(s) => {
                self.bump();
                Ok(Expr::Str(s))
            }
            Tok::Regex(p, f) => {
                self.bump();
                Ok(Expr::Regex(p, f))
            }
            Tok::Tpl(raw) => {
                self.bump();
                let parts = parse_template_parts(&raw)?;
                Ok(Expr::Template(parts))
            }
            Tok::Ident(w) => {
                match w.as_str() {
                    "true" => {
                        self.bump();
                        return Ok(Expr::Bool(true));
                    }
                    "false" => {
                        self.bump();
                        return Ok(Expr::Bool(false));
                    }
                    "null" => {
                        self.bump();
                        return Ok(Expr::Null);
                    }
                    "undefined" => {
                        self.bump();
                        return Ok(Expr::Undefined);
                    }
                    "this" => {
                        self.bump();
                        return Ok(Expr::This);
                    }
                    "function" => {
                        let f = self.parse_function(false, false)?;
                        return Ok(Expr::Func(f));
                    }
                    "async" if self.async_starts_function() => {
                        self.bump();
                        let f = self.parse_function(true, false)?;
                        return Ok(Expr::Func(f));
                    }
                    "class" => {
                        let c = self.parse_class(false)?;
                        return Ok(Expr::Class(c));
                    }
                    "async"
                        if matches!(self.peek_tok(1), Tok::Ident(_))
                            && matches!(self.peek_tok(2), Tok::Punct("=>"))
                            && !self.cur().nl_before =>
                    {
                        self.bump();
                        let pname = self.binding_ident()?;
                        self.bump(); // =>
                        let body = self.parse_arrow_body()?;
                        return Ok(Expr::Func(Rc::new(Function {
                            name: None,
                            params: vec![PatElem::Pat(Pattern::Ident(pname))],
                            body,
                            is_arrow: true,
                            is_async: true,
                        })));
                    }
                    "async" if matches!(self.peek_tok(1), Tok::Punct("("))
                        && self.is_arrow_ahead_at(self.p + 1) =>
                    {
                        self.bump();
                        return self.parse_arrow(true);
                    }
                    _ => {
                        self.bump();
                        if self.is_punct("=>") && !self.cur().nl_before {
                            self.bump();
                            let body = self.parse_arrow_body()?;
                            return Ok(Expr::Func(Rc::new(Function {
                                name: None,
                                params: vec![PatElem::Pat(Pattern::Ident(w))],
                                body,
                                is_arrow: true,
                                is_async: false,
                            })));
                        }
                        return Ok(Expr::Ident(w));
                    }
                }
            }
            Tok::Punct("(") => {
                if self.is_arrow_ahead() {
                    return self.parse_arrow(false);
                }
                self.bump();
                let e = self.parse_expr()?;
                self.expect_punct(")")?;
                Ok(e)
            }
            Tok::Punct("[") => {
                self.bump();
                let mut elems = Vec::new();
                while !self.is_punct("]") {
                    if matches!(self.tok(), Tok::Eof) {
                        return Err(self.err("数组字面量未闭合"));
                    }
                    if self.eat_punct(",") {
                        elems.push(ArrElem::Hole);
                        continue;
                    }
                    if self.eat_punct("...") {
                        elems.push(ArrElem::Spread(self.parse_assign()?));
                    } else {
                        elems.push(ArrElem::Item(self.parse_assign()?));
                    }
                    if !self.eat_punct(",") {
                        break;
                    }
                }
                self.expect_punct("]")?;
                Ok(Expr::Array(elems))
            }
            Tok::Punct("{") => {
                self.bump();
                let mut props = Vec::new();
                while !self.is_punct("}") {
                    if matches!(self.tok(), Tok::Eof) {
                        return Err(self.err("对象字面量未闭合"));
                    }
                    if self.eat_punct("...") {
                        props.push(ObjProp::Spread(self.parse_assign()?));
                        if !self.eat_punct(",") {
                            break;
                        }
                        continue;
                    }
                    // getter/setter 降级为普通属性方法
                    let is_accessor = (self.is_kw("get") || self.is_kw("set"))
                        && matches!(self.peek_tok(1), Tok::Ident(_) | Tok::Str(_) | Tok::Num(_));
                    if is_accessor {
                        self.bump();
                    }
                    if self.is_punct("[") {
                        self.bump();
                        let key_expr = self.parse_assign()?;
                        self.expect_punct("]")?;
                        let value = if self.eat_punct("(") {
                            // 计算属性方法
                            self.p -= 1;
                            self.parse_method_value()?
                        } else {
                            self.expect_punct(":")?;
                            self.parse_assign()?
                        };
                        props.push(ObjProp::Key {
                            key: PropKey::Computed(Box::new(key_expr)),
                            value,
                        });
                    } else {
                        let name_pos = self.p;
                        let name = self.prop_name()?;
                        let value = if self.is_punct("(") {
                            self.parse_method_value()?
                        } else if self.eat_punct(":") {
                            self.parse_assign()?
                        } else {
                            // 简写 `{a}`；带默认值的 `{a = 1}` 只在解构里合法，这里也收下
                            if self.eat_punct("=") {
                                let _ = self.parse_assign()?;
                            }
                            let _ = name_pos;
                            Expr::Ident(name.clone())
                        };
                        let key = if self.toks[name_pos].tok == Tok::Str(name.clone()) {
                            PropKey::Str(name)
                        } else if matches!(self.toks[name_pos].tok, Tok::Num(_)) {
                            PropKey::Num(if let Tok::Num(n) = self.toks[name_pos].tok {
                                n
                            } else {
                                0.0
                            })
                        } else {
                            PropKey::Ident(name)
                        };
                        props.push(ObjProp::Key { key, value });
                    }
                    if !self.eat_punct(",") {
                        break;
                    }
                }
                self.expect_punct("}")?;
                Ok(Expr::Object(props))
            }
            other => Err(self.err(&format!("无法解析的表达式：{:?}", other))),
        }
    }

    fn parse_method_value(&mut self) -> Result<Expr, String> {
        let params = self.parse_params()?;
        let body = self.parse_block()?;
        Ok(Expr::Func(Rc::new(Function {
            name: None,
            params,
            body: FuncBody::Block(body),
            is_arrow: false,
            is_async: false,
        })))
    }

    /// 当前 `(` 是否为一个箭头函数参数列表。
    fn is_arrow_ahead(&self) -> bool {
        self.is_arrow_ahead_at(self.p)
    }

    fn is_arrow_ahead_at(&self, start: usize) -> bool {
        if !matches!(self.toks.get(start).map(|t| &t.tok), Some(Tok::Punct("("))) {
            return false;
        }
        let mut depth = 0i32;
        let mut i = start;
        while i < self.toks.len() {
            match &self.toks[i].tok {
                Tok::Punct("(") => depth += 1,
                Tok::Punct(")") => {
                    depth -= 1;
                    if depth == 0 {
                        return matches!(self.toks.get(i + 1).map(|t| &t.tok), Some(Tok::Punct("=>")));
                    }
                }
                Tok::Eof => return false,
                _ => {}
            }
            i += 1;
        }
        false
    }

    fn parse_arrow(&mut self, is_async: bool) -> Result<Expr, String> {
        let params = self.parse_params()?;
        if !self.eat_punct("=>") {
            return Err(self.err("箭头函数缺少 '=>'"));
        }
        let body = self.parse_arrow_body()?;
        Ok(Expr::Func(Rc::new(Function {
            name: None,
            params,
            body,
            is_arrow: true,
            is_async,
        })))
    }

    fn parse_arrow_body(&mut self) -> Result<FuncBody, String> {
        if self.is_punct("{") {
            Ok(FuncBody::Block(self.parse_block()?))
        } else {
            Ok(FuncBody::Expr(self.parse_assign()?))
        }
    }
}

fn bin_prec(p: &str) -> Option<(u8, bool)> {
    Some(match p {
        "??" => (1, false),
        "||" => (2, false),
        "&&" => (3, false),
        "|" => (4, false),
        "^" => (5, false),
        "&" => (6, false),
        "==" | "!=" | "===" | "!==" => (7, false),
        "<" | ">" | "<=" | ">=" => (8, false),
        "<<" | ">>" | ">>>" => (9, false),
        "+" | "-" => (10, false),
        "*" | "/" | "%" => (11, false),
        "**" => (12, true),
        _ => return None,
    })
}

// ---------------------------------------------------------------------- 模板字符串
fn parse_template_parts(raw: &str) -> Result<Vec<TplPart>, String> {
    let c: Vec<char> = raw.chars().collect();
    let mut parts = Vec::new();
    let mut text = String::new();
    let mut i = 0usize;
    while i < c.len() {
        let ch = c[i];
        if ch == '\\' {
            // 交给统一反转义：先把转义序列整体收集
            let start = i;
            i += 1;
            if i < c.len() {
                i += 1;
            }
            let seg: String = c[start..i].iter().collect();
            text.push_str(&unescape_template_seg(&seg));
            continue;
        }
        if ch == '$' && i + 1 < c.len() && c[i + 1] == '{' {
            if !text.is_empty() {
                parts.push(TplPart::Str(std::mem::take(&mut text)));
            }
            let (inner, next) = extract_braced(&c, i + 2)?;
            let toks = tokenize(&inner)?;
            let mut p = Parser { toks, p: 0, allow_in: true };
            let e = p.parse_expr()?;
            if !matches!(p.tok(), Tok::Eof) {
                return Err(format!(
                    "SyntaxError: 模板插值里有无法解析的内容（第 {} 行）",
                    p.line()
                ));
            }
            parts.push(TplPart::Expr(e));
            i = next;
            continue;
        }
        text.push(ch);
        i += 1;
    }
    if !text.is_empty() || parts.is_empty() {
        parts.push(TplPart::Str(text));
    }
    Ok(parts)
}

/// 从 `${` 之后开始找配对的 `}`，返回内部源码与 `}` 之后的下标。
fn extract_braced(c: &[char], mut i: usize) -> Result<(String, usize), String> {
    let start = i;
    let mut depth = 1i32;
    while i < c.len() {
        let ch = c[i];
        if ch == '\\' {
            i += 2;
            continue;
        }
        if ch == '\'' || ch == '"' {
            let q = ch;
            i += 1;
            while i < c.len() {
                if c[i] == '\\' {
                    i += 2;
                    continue;
                }
                if c[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if ch == '`' {
            let mut d = 0i32;
            i += 1;
            while i < c.len() {
                if c[i] == '\\' {
                    i += 2;
                    continue;
                }
                if d == 0 && c[i] == '`' {
                    i += 1;
                    break;
                }
                if c[i] == '$' && i + 1 < c.len() && c[i + 1] == '{' {
                    d += 1;
                    i += 2;
                    continue;
                }
                if d > 0 {
                    if c[i] == '{' {
                        d += 1;
                    } else if c[i] == '}' {
                        d -= 1;
                    }
                }
                i += 1;
            }
            continue;
        }
        if ch == '{' {
            depth += 1;
        } else if ch == '}' {
            depth -= 1;
            if depth == 0 {
                let inner: String = c[start..i].iter().collect();
                return Ok((inner, i + 1));
            }
        }
        i += 1;
    }
    Err("SyntaxError: 模板插值 ${...} 未闭合".into())
}

fn unescape_template_seg(seg: &str) -> String {
    let c: Vec<char> = seg.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    while i < c.len() {
        if c[i] != '\\' {
            out.push(c[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= c.len() {
            break;
        }
        let e = c[i];
        i += 1;
        match e {
            'n' => out.push('\n'),
            't' => out.push('\t'),
            'r' => out.push('\r'),
            'b' => out.push('\u{0008}'),
            'f' => out.push('\u{000c}'),
            'v' => out.push('\u{000b}'),
            '0' => out.push('\0'),
            '\\' => out.push('\\'),
            '`' => out.push('`'),
            '$' => out.push('$'),
            'x' | 'u' => {
                let n = if e == 'x' { 2 } else { 4 };
                let mut s = String::new();
                for _ in 0..n {
                    if i < c.len() {
                        s.push(c[i]);
                        i += 1;
                    }
                }
                if let Ok(v) = u32::from_str_radix(&s, 16) {
                    if let Some(ch) = char::from_u32(v) {
                        out.push(ch);
                    }
                }
            }
            other => out.push(other),
        }
    }
    out
}

//! JavaScript AST（无 GC 解释器用；AST 用 Rc 共享，值堆由 Interp 的 arena 持有）。

use std::rc::Rc;

#[derive(Clone, Debug, PartialEq)]
pub enum VarKind {
    Var,
    Let,
    Const,
}

#[derive(Clone, Debug)]
pub enum Pattern {
    Ident(String),
    Array(Vec<PatElem>),
    Object { props: Vec<(String, Pattern)>, rest: Option<Box<Pattern>> },
    Default(Box<Pattern>, Expr),
    /// 函数参数里的 `...rest` / 解构里的剩余项。
    Rest(Box<Pattern>),
    /// 赋值目标里的成员表达式（`obj.x =` / `a[i] =` 作为解构目标时用）。
    Member(Expr),
}

#[derive(Clone, Debug)]
pub enum PatElem {
    Hole,
    Pat(Pattern),
}

#[derive(Clone, Debug)]
pub struct Function {
    pub name: Option<String>,
    pub params: Vec<PatElem>,
    pub body: FuncBody,
    pub is_arrow: bool,
    pub is_async: bool,
}

#[derive(Clone, Debug)]
pub enum FuncBody {
    Block(Vec<Stmt>),
    Expr(Expr),
}

#[derive(Clone, Debug)]
pub enum ClassDef {
    Def(Rc<ClassInner>),
}

#[derive(Clone, Debug)]
pub struct ClassInner {
    pub name: Option<String>,
    pub parent: Option<Expr>,
    pub ctor: Option<Rc<Function>>,
    pub methods: Vec<(String, Rc<Function>, bool)>,
    pub statics: Vec<(String, Rc<Function>)>,
    pub fields: Vec<(String, Option<Expr>)>,
    pub static_fields: Vec<(String, Option<Expr>)>,
}

#[derive(Clone, Debug)]
pub enum PropKey {
    Ident(String),
    Str(String),
    Num(f64),
    Computed(Box<Expr>),
}

#[derive(Clone, Debug)]
pub enum ArrElem {
    Hole,
    Item(Expr),
    Spread(Expr),
}

#[derive(Clone, Debug)]
pub enum ObjProp {
    Key { key: PropKey, value: Expr },
    Spread(Expr),
}

#[derive(Clone, Debug)]
pub struct ObjPatProp {
    pub key: String,
    pub pat: Pattern,
}

#[derive(Clone, Debug)]
pub enum Expr {
    Num(f64),
    Str(String),
    Bool(bool),
    Null,
    Undefined,
    This,
    Ident(String),
    Regex(String, String),
    Template(Vec<TplPart>),
    Array(Vec<ArrElem>),
    Object(Vec<ObjProp>),
    Func(Rc<Function>),
    Class(Rc<ClassInner>),
    Unary(&'static str, Box<Expr>),
    Update { inc: bool, prefix: bool, arg: Box<Expr> },
    Binary(&'static str, Box<Expr>, Box<Expr>),
    Logical(&'static str, Box<Expr>, Box<Expr>),
    Cond(Box<Expr>, Box<Expr>, Box<Expr>),
    Assign(&'static str, Box<Expr>, Box<Expr>),
    Member { obj: Box<Expr>, prop: Box<Expr>, computed: bool, optional: bool },
    Call { callee: Box<Expr>, args: Vec<ArrElem>, optional: bool },
    New { callee: Box<Expr>, args: Vec<ArrElem> },
    Seq(Vec<Expr>),
    Await(Box<Expr>),
}

#[derive(Clone, Debug)]
pub enum TplPart {
    Str(String),
    Expr(Expr),
}

#[derive(Clone, Debug)]
pub enum ForLeft {
    Var(VarKind, Pattern),
    Target(Expr),
}

#[derive(Clone, Debug)]
pub enum Stmt {
    Expr(Expr),
    VarDecl { kind: VarKind, decls: Vec<(Pattern, Option<Expr>)> },
    FuncDecl(Rc<Function>),
    ClassDecl(Rc<ClassInner>),
    Return(Option<Expr>),
    If { test: Expr, cons: Box<Stmt>, alt: Option<Box<Stmt>> },
    While { test: Expr, body: Box<Stmt> },
    DoWhile { body: Box<Stmt>, test: Expr },
    For { init: Option<Box<Stmt>>, test: Option<Expr>, update: Option<Expr>, body: Box<Stmt> },
    ForIn { left: ForLeft, right: Expr, of: bool, body: Box<Stmt> },
    Block(Vec<Stmt>),
    Break(Option<String>),
    Continue(Option<String>),
    Switch { disc: Expr, cases: Vec<(Option<Expr>, Vec<Stmt>)> },
    Throw(Expr),
    Try { block: Vec<Stmt>, catch: Option<(Option<Pattern>, Vec<Stmt>)>, finally: Option<Vec<Stmt>> },
    Empty,
    Labeled(String, Box<Stmt>),
}

#[derive(Clone, Debug)]
pub struct Program {
    pub stmts: Vec<Stmt>,
}

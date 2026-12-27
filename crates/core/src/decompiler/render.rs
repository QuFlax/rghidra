//! Pretty-printing of the structured tree as C.

use super::expr::{un, BinOp, Expr, UnOp};
use super::structure::{Node, Tree};
use super::typing::{self, split_address, Env};
use super::{term_map, Decompiled, Decompiler, FuncIR, Loc, Place, Stmt, Term};
use crate::memory::Addr;
use crate::types::Type;
use crate::analysis::strings;
use crate::program::{CallConv, Program};
use crate::util::sext;
use std::collections::{BTreeMap, HashMap, HashSet};

struct R<'a, 'b> {
    d: &'b Decompiler<'a>,
    ir: &'b FuncIR,
    labels: &'b HashSet<u64>,
    out: String,
    /// Inferred and declared variable types.
    types: BTreeMap<String, Type>,
    globals: HashMap<String, Type>,
    /// Addresses of the instructions behind each output line.
    lines: Vec<Vec<Addr>>,
    at: Vec<Addr>,
    /// Block terminators not yet printed: expression key and addresses.
    terms: Vec<(Vec<String>, Vec<Addr>)>,
}

fn int_type(prog: &Program, size: u8) -> String {
    match size {
        1 => "char".into(),
        2 => "short".into(),
        4 => "int".into(),
        8 => {
            if prog.cc == CallConv::SysV64 {
                "long".into()
            } else {
                "longlong".into()
            }
        }
        n => format!("undefined{}", n),
    }
}

impl<'a, 'b> R<'a, 'b> {
    fn prog(&self) -> &'a Program {
        self.d.prog
    }

    fn env(&self) -> Env<'_, 'a> {
        Env { d: self.d, vars: &self.types, globals: &self.globals }
    }

    /// `type name` for a declaration.
    fn declare(&self, name: &str, size: u8) -> String {
        match self.types.get(name) {
            Some(t) => self.prog().types.declare(t, name),
            None => format!("{} {}", self.type_of(name, size), name),
        }
    }

    /// Attach the addresses of the block whose terminator uses `key`.
    fn claim(&mut self, key: String) {
        if let Some(i) = self.terms.iter().position(|t| t.0.contains(&key)) {
            let (_, a) = self.terms.remove(i);
            self.at.extend(a);
        }
    }

    /// A constant compared with (or passed as) an enumeration.
    fn enum_name(&self, t: &Type, x: &Expr) -> Option<String> {
        let Expr::Const(v, s) = x else { return None };
        let values = self.prog().types.enum_of(t)?;
        let v = sext(*v, *s);
        values.iter().find(|e| e.1 == v).map(|e| e.0.clone())
    }

    /// Render a load through a typed pointer as `p->field`, `p[i]` or `*p`.
    fn member_access(&self, addr: &Expr, size: u8) -> Option<String> {
        let env = self.env();
        let db = &self.prog().types;
        let a = split_address(addr, &|x| env.pointee(x).is_some())?;
        let elem = env.pointee(a.base)?;
        let esize = db.size_of(&elem) as i64;
        if esize == 0 {
            return None;
        }
        let (bt, bp) = self.e(a.base);
        let bt = if bp < 16 { format!("({})", bt) } else { bt };
        let subscript = |k: i64| -> Option<String> {
            match a.index {
                Some((i, scale)) if scale as i64 == esize => {
                    let it = self.e(i).0;
                    Some(match k {
                        0 => it,
                        k if k < 0 => format!("{} - {}", it, -k),
                        k => format!("{} + {}", it, k),
                    })
                }
                Some(_) => None,
                None => Some(k.to_string()),
            }
        };
        if db.struct_of(&elem).is_some() {
            let k = a.offset.div_euclid(esize);
            let (path, _) = db.member_at(&elem, a.offset.rem_euclid(esize) as u64, size as u64)?;
            if a.index.is_none() && k == 0 {
                return Some(format!("{}->{}", bt, path.strip_prefix('.')?));
            }
            return Some(format!("{}[{}]{}", bt, subscript(k)?, path));
        }
        if esize != size as i64 || a.offset % esize != 0 {
            return None;
        }
        let k = a.offset / esize;
        if a.index.is_none() && k == 0 {
            return Some(format!("*{}", bt));
        }
        Some(format!("{}[{}]", bt, subscript(k)?))
    }

    /// C pointer arithmetic is scaled by the element size.
    fn pointer_math(&self, op: BinOp, a: &Expr, b: &Expr) -> Option<(String, u8)> {
        if !matches!(op, BinOp::Add | BinOp::Sub) {
            return None;
        }
        let env = self.env();
        let (p, n, swapped) = if env.pointee(a).is_some() {
            (a, b, false)
        } else if op == BinOp::Add && env.pointee(b).is_some() {
            (b, a, true)
        } else {
            return None;
        };
        if env.pointee(n).is_some() {
            return None;
        }
        let esize = self.prog().types.size_of(&env.pointee(p)?) as i64;
        if esize <= 1 {
            return None;
        }
        let _ = swapped;
        let sign = if op == BinOp::Add { "+" } else { "-" };
        let (pt, pp) = self.e(p);
        if let (Expr::Const(v, s), BinOp::Add) = (n, op) {
            let k = sext(*v, *s);
            let db = &self.prog().types;
            if k > 0 && k < esize {
                if let Some((path, ft)) = db.member_at(&env.pointee(p)?, k as u64, 0) {
                    // a path ending in [0] already is the decayed array
                    let (path, decayed) = match path.strip_suffix("[0]") {
                        Some(p) => (p.to_string(), true),
                        None => (path, matches!(db.resolve(&ft), Type::Array(..))),
                    };
                    let base = format!("{}->{}", if pp < 16 { format!("({})", pt) } else { pt.clone() }, path.strip_prefix('.').unwrap_or(&path));
                    return Some(if decayed { (base, 16) } else { (format!("&{}", base), 15) });
                }
            }
        }
        let pt = if pp < 12 { format!("({})", pt) } else { pt };
        if let Expr::Const(v, s) = n {
            let k = sext(*v, *s);
            if k % esize == 0 {
                let (sign, k) = if k < 0 { (if op == BinOp::Add { "-" } else { "+" }, -k / esize) } else { (sign, k / esize) };
                return Some((format!("{} {} {}", pt, sign, k), 12));
            }
        }
        match n {
            Expr::Bin(BinOp::Mul, i, k, _) if k.konst() == Some(esize as u64) => {
                Some((format!("{} {} {}", pt, sign, self.e(i).0), 12))
            }
            Expr::Bin(BinOp::Shl, i, k, _) if k.konst().map(|k| 1i64 << k.min(62)) == Some(esize) => {
                Some((format!("{} {} {}", pt, sign, self.e(i).0), 12))
            }
            _ => {
                let (nt, np) = self.e(n);
                let nt = if np <= 12 { format!("({})", nt) } else { nt };
                Some((format!("(char *){} {} {}", pt, sign, nt), 12))
            }
        }
    }

    fn type_of(&self, name: &str, size: u8) -> String {
        if self.ir.float_vars.contains(name) {
            return if size == 4 { "float".into() } else { "double".into() };
        }
        if name.starts_with("bVar") {
            return "bool".into();
        }
        if name.starts_with("uVar") {
            return format!("undefined{}", size);
        }
        int_type(self.prog(), size)
    }

    fn cast_type(&self, size: u8) -> String {
        int_type(self.prog(), size)
    }

    fn konst(&self, v: u64, size: u8) -> String {
        let prog = self.prog();
        if size >= 4 && v >= 0x1000 && prog.memory.is_mapped(v) {
            if let Some(s) = self.d.an.strings.get(&v) {
                return s.quoted();
            }
            if let Some(f) = self.d.an.functions.get(&v) {
                return f.name.clone();
            }
            if let Some(imp) = prog.import_at(v) {
                return imp.name.clone();
            }
            if !prog.memory.is_exec(v) {
                if let Some(s) = strings::ascii_at(prog, v, 3) {
                    return s.quoted();
                }
            }
            if let Some(n) = self.d.an.name_for(prog, v) {
                return format!("&{}", n);
            }
            return format!("&DAT_{}", prog.format_addr(v));
        }
        let sv = sext(v, size);
        if sv < 0 && sv > -0x10000 {
            if sv > -10 {
                format!("{}", sv)
            } else {
                format!("-0x{:x}", sv.unsigned_abs())
            }
        } else if v < 10 {
            format!("{}", v)
        } else {
            format!("0x{:x}", v)
        }
    }

    /// A mapped constant used as a base address (never a string literal).
    fn data_addr(&self, v: u64) -> Option<String> {
        let prog = self.prog();
        if v < 0x1000 || !prog.memory.is_mapped(v) {
            return None;
        }
        if let Some(f) = self.d.an.functions.get(&v) {
            return Some(f.name.clone());
        }
        let n = self.d.an.name_for(prog, v).unwrap_or_else(|| format!("DAT_{}", prog.format_addr(v)));
        Some(format!("&{}", n))
    }

    /// `*(T *)(&table + i * sizeof(T))`  ->  `table[i]`
    fn array_index(&self, a: &Expr, size: u8) -> Option<String> {
        let Expr::Bin(BinOp::Add, x, y, _) = a else { return None };
        let (base, idx) = match (&**x, &**y) {
            (Expr::Const(v, _), other) | (other, Expr::Const(v, _)) => (*v, other),
            _ => return None,
        };
        let name = self.data_addr(base)?;
        let name = name.strip_prefix('&')?;
        let idx = match idx {
            Expr::Bin(BinOp::Mul, i, k, _) if k.konst() == Some(size as u64) => (**i).clone(),
            Expr::Bin(BinOp::Shl, i, k, _) if k.konst().map(|k| 1u64 << k.min(63)) == Some(size as u64) => (**i).clone(),
            other if size == 1 => other.clone(),
            _ => return None,
        };
        let idx = match idx {
            Expr::Un(UnOp::SExt | UnOp::ZExt, i, _) => *i,
            other => other,
        };
        Some(format!("{}[{}]", name, self.e(&idx).0))
    }

    /// `&local` / `array` / `&array[3]` for a stack address.
    fn stack_ref(&self, off: i64) -> String {
        if let Some((&start, name)) = self.ir.stack_names.range(..=off).next_back() {
            if let Some(t) = self.types.get(name) {
                let db = &self.prog().types;
                let rel = (off - start) as u64;
                if off == start {
                    return if matches!(db.resolve(t), Type::Array(..)) { name.clone() } else { format!("&{}", name) };
                }
                if rel < db.size_of(t) {
                    if let Some((path, mt)) = db.member_at(t, rel, 0) {
                        let base = format!("{}{}", name, path);
                        return if matches!(db.resolve(&mt), Type::Array(..)) { base } else { format!("&{}", base) };
                    }
                }
            } else if start == off {
                return format!("&{}", name);
            }
        }
        self.stack_addr(off)
    }

    fn stack_addr(&self, off: i64) -> String {
        if off < 0 {
            format!("&local_{:x}", -off)
        } else {
            format!("&in_stack_{:08x}", off)
        }
    }

    /// Render an expression, returning (text, precedence).
    fn e(&self, x: &Expr) -> (String, u8) {
        match x {
            Expr::Const(v, s) => {
                let t = self.konst(*v, *s);
                (t, 16)
            }
            Expr::Var(n, _) => (n.clone(), 16),
            Expr::StackAddr(o, _) => (self.stack_ref(*o), 15),
            Expr::Load(a, s) => {
                if let Some(t) = self.member_access(a, *s) {
                    return (t, 16);
                }
                if let Some(t) = self.array_index(a, *s) {
                    return (t, 16);
                }
                let (at, ap) = self.e(a);
                let at = if ap < 15 { format!("({})", at) } else { at };
                (format!("*({} *){}", self.cast_type(*s), at), 15)
            }
            Expr::Un(op, a, s) => {
                let (t, p) = self.e(a);
                let wrap = |t: String, p: u8| if p < 15 { format!("({})", t) } else { t };
                match op {
                    UnOp::ZExt | UnOp::SExt => (t, p),
                    UnOp::Trunc => (format!("({}){}", self.cast_type(*s), wrap(t, p)), 15),
                    UnOp::Neg | UnOp::FNeg => (format!("-{}", wrap(t, p)), 15),
                    UnOp::Not => (format!("~{}", wrap(t, p)), 15),
                    UnOp::BoolNot => (format!("!{}", wrap(t, p)), 15),
                    UnOp::FAbs => (format!("ABS({})", t), 16),
                    UnOp::FSqrt => (format!("SQRT({})", t), 16),
                    UnOp::I2F | UnOp::F2F => (format!("({}){}", if *s == 4 { "float" } else { "double" }, wrap(t, p)), 15),
                    UnOp::F2I => (format!("({}){}", self.cast_type(*s), wrap(t, p)), 15),
                    UnOp::PopCount => (format!("POPCOUNT({})", t), 16),
                }
            }
            Expr::Bin(op, a, b, _) => self.bin(*op, a, b),
            Expr::Call(n, args, _) => {
                let a: Vec<String> = args.iter().map(|x| self.e(x).0).collect();
                (format!("{}({})", n, a.join(",")), 16)
            }
            Expr::Ternary(cnd, a, b, _) => {
                let (ct, cp) = self.e(cnd);
                let (at, ap) = self.e(a);
                let (bt, bp) = self.e(b);
                let w = |t: String, p: u8| if p <= 3 { format!("({})", t) } else { t };
                (format!("{} ? {} : {}", w(ct, cp), w(at, ap), w(bt, bp)), 3)
            }
        }
    }

    fn bin(&self, op: BinOp, a: &Expr, b: &Expr) -> (String, u8) {
        use BinOp::*;
        let fn_style = |name: &str| -> (String, u8) {
            (format!("{}{}({},{})", name, a.size(), self.e(a).0, self.e(b).0), 16)
        };
        match op {
            Carry => return fn_style("CARRY"),
            SCarry => return fn_style("SCARRY"),
            SBorrow => return fn_style("SBORROW"),
            Piece => return (format!("CONCAT{}{}({},{})", a.size(), b.size(), self.e(a).0, self.e(b).0), 16),
            _ => {}
        }
        if let Some(t) = self.pointer_math(op, a, b) {
            return t;
        }
        if matches!(op, Eq | Ne) {
            if let Some(n) = self.env().of(a).and_then(|t| self.enum_name(&t, b)) {
                let (at, ap) = self.e(a);
                let at = if ap < 9 { format!("({})", at) } else { at };
                return (format!("{} {} {}", at, if op == Eq { "==" } else { "!=" }, n), 9);
            }
        }
        // put constants on the right of comparisons
        if matches!(a, Expr::Const(..)) && !matches!(b, Expr::Const(..)) {
            let mirrored = match op {
                Lt | SLt | FLt => Some(">"),
                Le | SLe | FLe => Some(">="),
                _ => None,
            };
            if let Some(m) = mirrored {
                return self.infix(b, m, a, 10);
            }
        }
        // pointer arithmetic: address constant first, rendered as data address
        if op == Add {
            if let Expr::Const(v, _) = b {
                if !matches!(a, Expr::Const(..)) {
                    if let Some(base) = self.data_addr(*v) {
                        let (at, ap) = self.e(a);
                        let at = if ap <= 12 { format!("({})", at) } else { at };
                        return (format!("{} + {}", base, at), 12);
                    }
                }
            }
        }
        // x + -k  ->  x - k
        if op == Add {
            if let Expr::Const(v, s) = b {
                let sv = sext(*v, *s);
                if sv < 0 && sv > -0x100000 && !self.prog().memory.is_mapped(*v) {
                    let (at, ap) = self.e(a);
                    let at = if ap < 12 { format!("({})", at) } else { at };
                    return (format!("{} - {}", at, self.konst(sv.unsigned_abs(), *s)), 12);
                }
            }
        }
        let (sym, prec) = match op {
            Add | FAdd => ("+", 12),
            Sub | FSub => ("-", 12),
            Mul | FMul => ("*", 13),
            Div | SDiv | FDiv => ("/", 13),
            Rem | SRem => ("%", 13),
            And => ("&", 8),
            Or => ("|", 6),
            Xor => ("^", 7),
            Shl => ("<<", 11),
            Shr | Sar => (">>", 11),
            Eq | FEq => ("==", 9),
            Ne | FNe => ("!=", 9),
            Lt | SLt | FLt => ("<", 10),
            Le | SLe | FLe => ("<=", 10),
            BoolAnd => ("&&", 5),
            BoolOr => ("||", 4),
            _ => ("?", 2),
        };
        self.infix(a, sym, b, prec)
    }

    fn infix(&self, a: &Expr, sym: &str, b: &Expr, prec: u8) -> (String, u8) {
        let (at, ap) = self.e(a);
        let (bt, bp) = self.e(b);
        let at = if ap < prec { format!("({})", at) } else { at };
        let bt = if bp <= prec { format!("({})", bt) } else { bt };
        (format!("{} {} {}", at, sym, bt), prec)
    }

    fn cond(&self, c: &Expr) -> String {
        self.e(c).0
    }

    fn call_args(&self, f: &Expr, args: &[Expr]) -> Vec<String> {
        let proto = typing::call_proto(self.d, f);
        args.iter()
            .enumerate()
            .map(|(i, x)| {
                let t = proto.as_ref().and_then(|p| p.params.get(i)).map(|p| &p.1);
                t.and_then(|t| self.enum_name(t, x)).unwrap_or_else(|| self.e(x).0)
            })
            .collect()
    }

    fn line(&mut self, ind: usize, s: &str) {
        let mut at = std::mem::take(&mut self.at);
        at.sort_unstable();
        at.dedup();
        self.lines.push(at);
        for _ in 0..ind {
            self.out.push_str("  ");
        }
        self.out.push_str(s);
        self.out.push('\n');
    }

    fn callee(&self, f: &Expr) -> String {
        match f {
            Expr::Var(n, _) => n.clone(),
            Expr::Const(v, s) => self.konst(*v, *s),
            other => {
                let (t, _) = self.e(other);
                format!("(*(code *){})", t)
            }
        }
    }

    fn stmt(&mut self, ind: usize, s: &Stmt) {
        match s {
            Stmt::Assign(l, r) => {
                let lt = self.e(l).0;
                let rt = self.env().of(l).and_then(|t| self.enum_name(&t, r)).unwrap_or_else(|| self.e(r).0);
                self.line(ind, &format!("{} = {};", lt, rt));
            }
            Stmt::Call(dst, f, args) => {
                let a = self.call_args(f, args);
                let call = format!("{}({})", self.callee(f), a.join(","));
                match dst {
                    Some(d) => {
                        let dt = self.e(d).0;
                        self.line(ind, &format!("{} = {};", dt, call));
                    }
                    None => self.line(ind, &format!("{};", call)),
                }
            }
            Stmt::Eval(e) => {
                let t = self.e(e).0;
                self.line(ind, &format!("{};", t));
            }
            Stmt::Comment(c) => self.line(ind, &format!("/* {} */", c)),
            Stmt::Nop => {}
        }
    }

    fn nodes(&mut self, ind: usize, nodes: &[Node], top: bool) {
        for (i, n) in nodes.iter().enumerate() {
            let is_last = i + 1 == nodes.len();
            match n {
                Node::Stmts(ss) => {
                    for l in ss {
                        self.at = l.addrs.clone();
                        self.stmt(ind, &l.stmt);
                    }
                }
                Node::Label(a) => {
                    if self.labels.contains(a) {
                        let l = format!("LAB_{}:", self.prog().format_addr(*a));
                        self.line(0, &l);
                    }
                }
                Node::If(c, t, e) => {
                    let ct = self.cond(c);
                    self.claim(format!("{:?}", c));
                    self.line(ind, &format!("if ({}) {{", ct));
                    self.nodes(ind + 1, t, false);
                    let mut els = e;
                    loop {
                        if els.is_empty() {
                            self.line(ind, "}");
                            break;
                        }
                        // else-if chain
                        if els.len() == 1 {
                            if let Node::If(c2, t2, e2) = &els[0] {
                                let ct2 = self.cond(c2);
                                self.claim(format!("{:?}", c2));
                                self.line(ind, &format!("}} else if ({}) {{", ct2));
                                self.nodes(ind + 1, t2, false);
                                els = e2;
                                continue;
                            }
                        }
                        self.line(ind, "} else {");
                        self.nodes(ind + 1, els, false);
                        self.line(ind, "}");
                        break;
                    }
                }
                Node::Loop(b) => {
                    self.line(ind, "while (true) {");
                    self.nodes(ind + 1, b, false);
                    self.line(ind, "}");
                }
                Node::While(c, b) => {
                    let ct = self.cond(c);
                    self.claim(format!("{:?}", c));
                    self.line(ind, &format!("while ({}) {{", ct));
                    self.nodes(ind + 1, b, false);
                    self.line(ind, "}");
                }
                Node::DoWhile(b, c) => {
                    self.line(ind, "do {");
                    self.nodes(ind + 1, b, false);
                    let ct = self.cond(c);
                    self.claim(format!("{:?}", c));
                    self.line(ind, &format!("}} while ({});", ct));
                }
                Node::Switch(e, arms) => {
                    let et = self.e(e).0;
                    self.claim(format!("{:?}", e));
                    self.line(ind, &format!("switch ({}) {{", et));
                    for (vals, body) in arms {
                        for v in vals {
                            self.line(ind, &format!("case {}:", v));
                        }
                        self.nodes(ind + 1, body, false);
                    }
                    self.line(ind, "}");
                }
                Node::Return(e) => match e {
                    Some(x) => {
                        let t = self.e(x).0;
                        self.claim(format!("return {:?}", x));
                        self.line(ind, &format!("return {};", t));
                    }
                    None => {
                        if !(top && is_last) {
                            self.claim("return".into());
                            self.line(ind, "return;");
                        }
                    }
                },
                Node::Break => self.line(ind, "break;"),
                Node::Continue => self.line(ind, "continue;"),
                Node::Goto(a) => {
                    let l = format!("goto LAB_{};", self.prog().format_addr(*a));
                    self.line(ind, &l);
                }
                Node::Halt => {
                    if !top || !is_last {
                        self.line(ind, "/* does not return */");
                    }
                }
                Node::IndirectJump(e) => {
                    let t = self.e(e).0;
                    self.line(ind, "/* WARNING: Could not recover jumptable */");
                    self.line(ind, &format!("(*(code *){})();", t));
                    self.line(ind, "return;");
                }
            }
        }
    }
}

fn collect_node_vars(nodes: &[Node], out: &mut Vec<(String, u8)>) {
    let se = |s: &Stmt, out: &mut Vec<(String, u8)>| match s {
        Stmt::Assign(l, r) => {
            l.collect_vars(out);
            r.collect_vars(out);
        }
        Stmt::Call(d, f, a) => {
            if let Some(d) = d {
                d.collect_vars(out);
            }
            if !matches!(f, Expr::Var(..)) {
                f.collect_vars(out);
            }
            a.iter().for_each(|x| x.collect_vars(out));
        }
        Stmt::Eval(e) => e.collect_vars(out),
        _ => {}
    };
    for n in nodes {
        match n {
            Node::Stmts(ss) => ss.iter().for_each(|l| se(&l.stmt, out)),
            Node::If(c, t, e) => {
                c.collect_vars(out);
                collect_node_vars(t, out);
                collect_node_vars(e, out);
            }
            Node::Loop(b) => collect_node_vars(b, out),
            Node::While(c, b) | Node::DoWhile(b, c) => {
                c.collect_vars(out);
                collect_node_vars(b, out);
            }
            Node::Switch(e, arms) => {
                e.collect_vars(out);
                for (_, b) in arms {
                    collect_node_vars(b, out);
                }
            }
            Node::Return(Some(e)) | Node::IndirectJump(e) => e.collect_vars(out),
            _ => {}
        }
    }
}

fn map_nodes(nodes: &[Node], f: &dyn Fn(&Expr) -> Expr) -> Vec<Node> {
    let ms = |s: &Stmt| -> Stmt {
        match s {
            Stmt::Assign(l, r) => Stmt::Assign(f(l), f(r)),
            Stmt::Call(d, c, a) => Stmt::Call(d.as_ref().map(f), f(c), a.iter().map(f).collect()),
            Stmt::Eval(e) => Stmt::Eval(f(e)),
            other => other.clone(),
        }
    };
    nodes
        .iter()
        .map(|n| match n {
            Node::Stmts(ss) => Node::Stmts(ss.iter().map(|l| super::Line { stmt: ms(&l.stmt), addrs: l.addrs.clone() }).collect()),
            Node::If(c, t, e) => Node::If(f(c), map_nodes(t, f), map_nodes(e, f)),
            Node::Loop(b) => Node::Loop(map_nodes(b, f)),
            Node::While(c, b) => Node::While(f(c), map_nodes(b, f)),
            Node::DoWhile(b, c) => Node::DoWhile(map_nodes(b, f), f(c)),
            Node::Switch(e, arms) => Node::Switch(f(e), arms.iter().map(|(v, b)| (v.clone(), map_nodes(b, f))).collect()),
            Node::Return(Some(e)) => Node::Return(Some(f(e))),
            Node::IndirectJump(e) => Node::IndirectJump(f(e)),
            other => other.clone(),
        })
        .collect()
}

/// Where the shown parameters, locals and referenced globals can be read.
fn places(r: &R, shown: &[(String, String)], autos: &HashMap<String, String>) -> Vec<Place> {
    let (d, ir, db) = (r.d, &*r.ir, &r.d.prog.types);
    let psz = d.prog.ptr_size() as i64;
    let mut out = Vec::new();
    for (name, text) in shown {
        let auto = autos.get(name).unwrap_or(name);
        let param = ir.params.iter().position(|p| p.0 == *name);
        let regs = d.param_regs().len();
        let loc = if let Some(i) = param {
            // Debug information of optimized code names stack slots nothing is
            // ever written to, so only a store seen in the code counts.
            let spill = format!("param_{}", i + 1);
            match ir.spills.iter().find(|s| s.0 == spill) {
                Some(&(_, off)) => Loc::Stack(off),
                None if i < regs => Loc::ParamReg(i),
                // stack arguments sit above the return address (and Win64's home space)
                None => {
                    let home = if d.prog.cc == CallConv::Win64 { 0 } else { regs };
                    Loc::Stack(psz * (1 + (i - home) as i64))
                }
            }
        } else {
            let debug = ir.debug_slots.iter().find(|s| s.0 == *auto).map(|s| s.1);
            let named = || ir.stack_names.iter().find(|s| s.1 == name).map(|s| *s.0);
            let local = || auto.strip_prefix("local_").and_then(|h| i64::from_str_radix(h, 16).ok()).map(|v| -v);
            match debug.or_else(named).or_else(local) {
                Some(off) => Loc::Stack(off),
                None => continue,
            }
        };
        let reg = param.filter(|&i| i < regs);
        let size = ir.params.iter().find(|p| p.0 == *name).map(|p| p.1).or_else(|| ir.var_sizes.get(name).copied()).unwrap_or(psz as u8);
        let ty = r.types.get(name).cloned().or_else(|| db.parse_type(text).ok()).unwrap_or(Type::Int { size, signed: true });
        out.push(Place { name: name.clone(), loc, ty, reg });
    }
    let mut globals: Vec<&String> = ir.globals.iter().collect();
    globals.sort();
    for name in globals {
        // members such as `head.next` are part of the variable itself
        if name.contains(['.', '[']) && ir.globals.contains(name.split(['.', '[']).next().unwrap_or("")) {
            continue;
        }
        let base = name.split(['.', '[']).next().unwrap_or("");
        let Some(addr) = d.addr_of(base) else { continue };
        if d.an.functions.contains_key(&addr) || out.iter().any(|p: &Place| p.name == base) {
            continue;
        }
        let ty = d.prog.data_types.get(&addr).cloned().or_else(|| r.globals.get(name).cloned());
        let size = ir.var_sizes.get(name).copied().unwrap_or(4);
        out.push(Place { name: base.to_string(), loc: Loc::Global(addr), ty: ty.unwrap_or(Type::Int { size, signed: true }), reg: None });
    }
    out
}

pub fn render(d: &Decompiler, ir: &FuncIR, tree: &Tree) -> Decompiled {
    // types, inferred on the IR before the temporaries are renamed
    let global_types: HashMap<String, Type> = ir
        .globals
        .iter()
        .filter_map(|n| Some((n.clone(), d.prog.data_types.get(&d.addr_of(n)?)?.clone())))
        .collect();
    let inferred = typing::infer(d, ir, &ir.var_types, &global_types);
    // Renumber temporaries in order of first appearance: iVar1, lVar2, pVar3...
    let mut seen = Vec::new();
    collect_node_vars(&tree.nodes, &mut seen);
    let mut map: HashMap<String, String> = HashMap::new();
    let mut n = 0;
    // temporaries that only ever hold the result of one kind of library call
    let mut called: HashMap<&str, Option<String>> = HashMap::new();
    for line in ir.blocks.values().flat_map(|b| &b.stmts) {
        let (dest, name) = match (super::names::call_into(&line.stmt), &line.stmt) {
            (Some((dest, f, a)), _) => (dest, super::names::result_name(d.prog, f, a)),
            (None, super::Stmt::Assign(Expr::Var(dest, _), _)) => (dest.as_str(), None),
            _ => continue,
        };
        let e = called.entry(dest).or_insert_with(|| name.clone());
        if *e != name {
            *e = None;
        }
    }
    let renamed_by_user = |v: &str| d.prog.funcs_info.get(&ir.entry).is_some_and(|i| i.vars.contains_key(v));
    let mut taken: HashMap<String, usize> = HashMap::new();
    for (v, _) in &seen {
        if super::is_temp(v) && !map.contains_key(v) {
            n += 1;
            let prefix = if matches!(inferred.get(v), Some(Type::Ptr(_))) { "pVar" } else { &v[..4] };
            let numbered = format!("{}{}", prefix, n);
            let name = match called.get(v.as_str()).cloned().flatten() {
                Some(base) if !renamed_by_user(&numbered) => {
                    let k = taken.entry(base.clone()).or_default();
                    *k += 1;
                    if *k == 1 { base } else { format!("{}_{}", base, k) }
                }
                _ => numbered,
            };
            map.insert(v.clone(), name);
        }
    }
    let mut types: BTreeMap<String, Type> = inferred.into_iter().map(|(k, v)| (map.get(&k).cloned().unwrap_or(k), v)).collect();
    // the user's names and types override everything
    let mut user: HashMap<String, String> = HashMap::new();
    if let Some(info) = d.prog.funcs_info.get(&ir.entry) {
        for (auto, v) in &info.vars {
            let new = if v.name.is_empty() { auto.clone() } else { v.name.clone() };
            if let Some(t) = &v.ty {
                types.remove(auto);
                types.insert(new.clone(), t.clone());
            } else if let Some(t) = types.remove(auto) {
                types.insert(new.clone(), t);
            }
            if new != *auto {
                user.insert(auto.clone(), new);
            }
        }
    }
    let stack_used: std::cell::RefCell<std::collections::BTreeSet<i64>> = Default::default();
    fn note_stack(e: &Expr, out: &std::cell::RefCell<std::collections::BTreeSet<i64>>) {
        match e {
            Expr::StackAddr(o, _) => {
                out.borrow_mut().insert(*o);
            }
            Expr::Load(a, _) | Expr::Un(_, a, _) => note_stack(a, out),
            Expr::Bin(_, a, b, _) => {
                note_stack(a, out);
                note_stack(b, out);
            }
            Expr::Call(_, args, _) => args.iter().for_each(|x| note_stack(x, out)),
            Expr::Ternary(c, a, b, _) => {
                note_stack(c, out);
                note_stack(a, out);
                note_stack(b, out);
            }
            _ => {}
        }
    }
    let both = |e: &Expr| {
        note_stack(e, &stack_used);
        super::rename_vars(&super::rename_vars(e, &map), &user)
    };
    let renamed = |n: &str| -> String {
        let n = map.get(n).map(|s| s.as_str()).unwrap_or(n);
        user.get(n).cloned().unwrap_or_else(|| n.to_string())
    };
    let terms: Vec<(Vec<String>, Vec<Addr>)> = ir
        .order
        .iter()
        .filter_map(|b| ir.blocks.get(b))
        .filter_map(|b| {
            let keys = match term_map(&b.term, &both) {
                Term::Cond(c, ..) | Term::CondTail(c, ..) => vec![format!("{:?}", un(UnOp::BoolNot, c.clone(), 1)), format!("{:?}", c)],
                Term::Switch(e, _) => vec![format!("{:?}", e)],
                Term::Return(Some(e)) => vec![format!("return {:?}", e)],
                Term::Return(None) => vec!["return".into()],
                _ => return None,
            };
            Some((keys, b.term_addrs.clone()))
        })
        .collect();
    let nodes = map_nodes(&tree.nodes, &both);
    let mut ir2 = FuncIR {
        entry: ir.entry,
        name: ir.name.clone(),
        sig: ir.sig.clone(),
        params: ir.params.iter().map(|(n, s)| (renamed(n), *s)).collect(),
        blocks: Default::default(),
        order: vec![],
        preds: Default::default(),
        succs: Default::default(),
        var_sizes: ir.var_sizes.iter().map(|(k, v)| (renamed(k), *v)).collect(),
        float_vars: ir.float_vars.iter().map(|k| renamed(k)).collect(),
        globals: ir.globals.clone(),
        var_types: Default::default(),
        stack_names: ir.stack_names.iter().map(|(k, v)| (*k, renamed(v))).collect(),
        debug_slots: ir.debug_slots.clone(),
        spills: ir.spills.clone(),
    };
    let ir = &mut ir2;
    let tree = Tree { nodes, labels: tree.labels.clone() };
    let tree = &tree;
    let mut r = R {
        d,
        ir,
        labels: &tree.labels,
        out: String::new(),
        types,
        globals: global_types,
        lines: Vec::new(),
        at: Vec::new(),
        terms,
    };
    let prog = d.prog;
    // signature
    let declared_ret = prog.proto_at(ir.entry).and_then(|p| p.ret.clone());
    let ret = match declared_ret {
        _ if ir.sig.ret_size == 0 => "void".to_string(),
        Some(t) => prog.types.type_name(&t),
        None => int_type(prog, ir.sig.ret_size),
    };
    let params: Vec<String> = ir.params.iter().map(|(n, s)| r.declare(n, *s)).collect();
    let ty_text = |r: &R, n: &str, s: u8| r.types.get(n).map(|t| prog.types.type_name(t)).unwrap_or_else(|| r.type_of(n, s));
    let mut shown: Vec<(String, String)> = ir.params.iter().map(|(n, sz)| (n.clone(), ty_text(&r, n, *sz))).collect();
    let head = format!("{} {}({})", ret, ir.name, if params.is_empty() { "void".to_string() } else { params.join(",") });
    r.line(0, &head);
    r.line(0, "{");
    // declarations
    let mut vars = Vec::new();
    collect_node_vars(&tree.nodes, &mut vars);
    let param_names: HashSet<&str> = ir.params.iter().map(|(n, _)| n.as_str()).collect();
    let imports: HashSet<&str> = prog.imports.iter().map(|i| i.name.as_str()).collect();
    let mut decls: BTreeMap<(u8, String), u8> = BTreeMap::new();
    for (n, s) in vars {
        if param_names.contains(n.as_str()) || ir.globals.contains(&n) || imports.contains(n.as_str()) || n.starts_with("in_") {
            continue;
        }
        if d.an.functions.values().any(|f| f.name == n) {
            continue;
        }
        // members of a composite variable declare the variable itself
        let base = n.split(['.', '[']).next().unwrap_or("").to_string();
        if base != n {
            let prog_types = &prog.types;
            let owner = d.prog.funcs_info.get(&ir.entry).and_then(|i| i.stack.values().chain(i.frame_sp.values()).find(|v| v.name == base));
            if let Some(t) = owner.and_then(|v| v.ty.clone()) {
                let size = prog_types.size_of(&t).min(255) as u8;
                r.types.insert(base.clone(), t);
                decls.insert((0, base), size);
            }
            continue;
        }
        let size = ir.var_sizes.get(&n).copied().unwrap_or(s).max(s);
        let rank = if ir.stack_names.values().any(|v| *v == n) {
            0
        } else if n.starts_with("local_") {
            0
        } else if n.starts_with("param_") {
            1
        } else if n.contains("Var") || taken.keys().any(|k| n.starts_with(k.as_str())) {
            3
        } else {
            2
        };
        let e = decls.entry((rank, n)).or_insert(size);
        *e = (*e).max(size);
    }
    for off in stack_used.borrow().iter() {
        if let Some((start, name)) = ir.stack_names.range(..=*off).next_back() {
            if let Some(t) = r.types.get(name) {
                if (*off - start) < prog.types.size_of(t) as i64 {
                    decls.entry((0, name.clone())).or_insert(prog.types.size_of(t).min(255) as u8);
                }
            }
        }
    }
    let mut decl_list: Vec<((u8, String), u8)> = decls.into_iter().collect();
    decl_list.sort_by(|a, b| {
        a.0 .0.cmp(&b.0 .0).then_with(|| {
            // locals: by offset descending like Ghidra; others: natural order
            let ka = a.0 .1.trim_start_matches(|c: char| !c.is_ascii_digit());
            let kb = b.0 .1.trim_start_matches(|c: char| !c.is_ascii_digit());
            if a.0 .0 == 0 {
                u64::from_str_radix(kb, 16).unwrap_or(0).cmp(&u64::from_str_radix(ka, 16).unwrap_or(0))
            } else {
                let pa: String = a.0 .1.chars().take_while(|c| !c.is_ascii_digit()).collect();
                let pb: String = b.0 .1.chars().take_while(|c| !c.is_ascii_digit()).collect();
                pa.cmp(&pb).then(ka.parse::<u64>().unwrap_or(0).cmp(&kb.parse::<u64>().unwrap_or(0)))
            }
        })
    });
    for ((_, n), s) in &decl_list {
        let t = r.declare(n, *s);
        shown.push((n.clone(), ty_text(&r, n, *s)));
        r.line(1, &format!("{};", t));
    }
    if !decl_list.is_empty() {
        r.line(1, "");
    }
    r.nodes(1, &tree.nodes, true);
    r.line(0, "}");
    let autos: HashMap<String, String> = user.iter().map(|(a, n)| (n.clone(), a.clone())).collect();
    let places = places(&r, &shown, &autos);
    Decompiled { code: r.out, lines: r.lines, vars: shown, autos, places }
}

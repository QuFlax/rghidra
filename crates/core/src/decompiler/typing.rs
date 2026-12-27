//! Type propagation over the decompiler IR.

use super::expr::{BinOp, Expr, UnOp};
use super::{term_exprs, Decompiler, FuncIR, Stmt, Term};
use crate::types::{Type, TypeDb};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Is `t` more informative than a plain integer of the same size?
fn informative(t: &Type) -> bool {
    matches!(t, Type::Ptr(_) | Type::Named(_) | Type::Bool | Type::Char | Type::WChar)
}

/// Address split into a base expression, a constant offset and a scaled index.
pub(super) struct Address<'a> {
    pub base: &'a Expr,
    pub offset: i64,
    pub index: Option<(&'a Expr, u64)>,
}

fn scaled(e: &Expr) -> Option<(&Expr, u64)> {
    match e {
        Expr::Bin(BinOp::Mul, i, k, _) => k.konst().map(|k| (&**i, k)),
        Expr::Bin(BinOp::Shl, i, k, _) => k.konst().filter(|k| *k < 32).map(|k| (&**i, 1u64 << k)),
        Expr::Un(UnOp::SExt | UnOp::ZExt, x, _) => scaled(x),
        _ => None,
    }
}

/// Split `p + i*s + k`, choosing as base the operand for which `is_ptr` holds.
pub(super) fn split_address<'a>(e: &'a Expr, is_ptr: &dyn Fn(&Expr) -> bool) -> Option<Address<'a>> {
    let mut terms = Vec::new();
    let mut offset = 0i64;
    fn flatten<'a>(e: &'a Expr, terms: &mut Vec<&'a Expr>, offset: &mut i64) {
        match e {
            Expr::Bin(BinOp::Add, a, b, _) => {
                flatten(a, terms, offset);
                flatten(b, terms, offset);
            }
            Expr::Bin(BinOp::Sub, a, b, _) if b.konst().is_some() => {
                flatten(a, terms, offset);
                if let Expr::Const(v, s) = &**b {
                    *offset = offset.wrapping_sub(crate::util::sext(*v, *s));
                }
            }
            Expr::Const(v, s) => *offset = offset.wrapping_add(crate::util::sext(*v, *s)),
            other => terms.push(other),
        }
    }
    flatten(e, &mut terms, &mut offset);
    let bi = terms.iter().position(|t| is_ptr(t))?;
    let base = terms.remove(bi);
    let index = match terms.as_slice() {
        [] => None,
        [t] => Some(match scaled(t) {
            Some(s) => s,
            None => (*t, 1),
        }),
        _ => return None,
    };
    Some(Address { base, offset, index })
}

pub(super) struct Env<'a, 'p> {
    pub d: &'a Decompiler<'p>,
    pub vars: &'a BTreeMap<String, Type>,
    /// Types of globals referenced by name.
    pub globals: &'a HashMap<String, Type>,
}

impl<'a, 'p> Env<'a, 'p> {
    fn db(&self) -> &'a TypeDb {
        &self.d.prog.types
    }

    /// The pointee when `e` is known to be a pointer.
    pub fn pointee(&self, e: &Expr) -> Option<Type> {
        match self.db().resolve(&self.of(e)?) {
            Type::Ptr(t) => Some(*t),
            Type::Array(t, _) => Some(*t),
            _ => None,
        }
    }

    /// The static type of an expression, when something is known.
    pub fn of(&self, e: &Expr) -> Option<Type> {
        match e {
            Expr::Var(n, _) => self.vars.get(n).or_else(|| self.globals.get(n)).cloned(),
            Expr::Load(a, s) => {
                let ad = split_address(a, &|x| self.pointee(x).is_some())?;
                let pt = self.pointee(ad.base)?;
                let size = self.db().size_of(&pt);
                if size == 0 {
                    return None;
                }
                let off = ad.offset.rem_euclid(size as i64) as u64;
                if off == 0 && size == *s as u64 && self.db().struct_of(&pt).is_none() {
                    return Some(pt);
                }
                self.db().member_at(&pt, off, *s as u64).map(|m| m.1)
            }
            Expr::Un(UnOp::ZExt, x, _) => self.of(x),
            Expr::Ternary(_, a, b, _) => self.of(a).or_else(|| self.of(b)),
            _ => None,
        }
    }
}

/// Proto parameter types of a call target expression.
pub(super) fn call_proto<'p>(d: &Decompiler<'p>, f: &Expr) -> Option<crate::types::Proto> {
    let addr = match f {
        Expr::Var(n, _) => d.addr_of(n)?,
        Expr::Const(v, _) => *v,
        _ => return None,
    };
    d.prog.proto_at(addr).cloned()
}

/// Infer types of variables. `fixed` types come from debug information, the
/// prototype or the user and are never overridden.
pub(super) fn infer(d: &Decompiler, ir: &FuncIR, fixed: &BTreeMap<String, Type>, globals: &HashMap<String, Type>) -> BTreeMap<String, Type> {
    let mut vars = fixed.clone();
    // what the prototype says is returned beats `void *` from allocators
    if let Some(t) = d.prog.proto_at(ir.entry).and_then(|p| p.ret.clone()) {
        for b in ir.blocks.values() {
            if let Term::Return(Some(Expr::Var(n, s))) = &b.term {
                if informative(&t) && d.prog.types.size_of(&t) == *s as u64 {
                    vars.entry(n.clone()).or_insert_with(|| t.clone());
                }
            }
        }
    }
    let db = &d.prog.types;
    let stmts: Vec<&Stmt> = ir.blocks.values().flat_map(|b| b.stmts.iter().map(|l| &l.stmt)).collect();
    let fits = |vars: &BTreeMap<String, Type>, name: &str, t: &Type| -> bool {
        if vars.contains_key(name) || !informative(t) {
            return false;
        }
        match ir.var_sizes.get(name) {
            Some(&s) => db.size_of(t) == s as u64 || db.size_of(t) == 0,
            None => true,
        }
    };
    for _ in 0..6 {
        let mut add: Vec<(String, Type)> = Vec::new();
        for s in &stmts {
            let env = Env { d, vars: &vars, globals };
            match s {
                Stmt::Call(dst, f, args) => {
                    let Some(p) = call_proto(d, f) else { continue };
                    for (a, (_, t)) in args.iter().zip(&p.params) {
                        if let Expr::Var(n, _) = a {
                            add.push((n.clone(), t.clone()));
                        }
                    }
                    if let (Some(Expr::Var(n, _)), Some(t)) = (dst, &p.ret) {
                        add.push((n.clone(), t.clone()));
                    }
                }
                Stmt::Assign(l, r) => {
                    if let Expr::Var(n, _) = l {
                        if let Some(t) = env.of(r) {
                            add.push((n.clone(), t));
                        }
                    }
                    if let Expr::Var(n, _) = r {
                        if let Some(t) = env.of(l) {
                            add.push((n.clone(), t));
                        }
                    }
                }
                _ => {}
            }
        }
        let mut changed = false;
        for (n, t) in add {
            if fits(&vars, &n, &t) {
                vars.insert(n, t);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    weak_pointers(d, ir, &mut vars);
    vars
}

/// A variable that is only dereferenced with one access size (at multiples of
/// it) is declared as a pointer to that size.
fn weak_pointers(d: &Decompiler, ir: &FuncIR, vars: &mut BTreeMap<String, Type>) {
    let psz = d.prog.ptr_size();
    let mut sizes: HashMap<String, HashSet<u8>> = HashMap::new();
    let mut bad: HashSet<String> = HashSet::new();
    let mut steps: HashMap<String, Vec<i64>> = HashMap::new();

    /// `p + i * size` (either order): the pointer variable and the index.
    fn indexed<'x>(x: &'x Expr, y: &'x Expr, size: u8, psz: u8) -> Option<(&'x str, &'x Expr)> {
        let one = |v: &'x Expr, t: &'x Expr| -> Option<(&'x str, &'x Expr)> {
            let Expr::Var(n, vs) = v else { return None };
            if *vs != psz {
                return None;
            }
            let (i, k) = scaled(t)?;
            (k == size as u64).then_some((n.as_str(), i))
        };
        one(x, y).or_else(|| one(y, x))
    }

    fn walk(e: &Expr, ptr_ok: bool, sizes: &mut HashMap<String, HashSet<u8>>, bad: &mut HashSet<String>, psz: u8) {
        match e {
            Expr::Load(a, s) => match &**a {
                Expr::Var(n, vs) if *vs == psz => {
                    sizes.entry(n.clone()).or_default().insert(*s);
                }
                Expr::Bin(BinOp::Add, x, k, _) if matches!(**x, Expr::Var(_, vs) if vs == psz) && k.konst().is_some() => {
                    let n = x.var_name().unwrap().to_string();
                    let off = k.konst().unwrap() as i64;
                    if off % (*s as i64).max(1) != 0 {
                        bad.insert(n.clone());
                    }
                    sizes.entry(n).or_default().insert(*s);
                }
                // p + i * size
                Expr::Bin(BinOp::Add, x, y, _) if indexed(x, y, *s, psz).is_some() => {
                    let (n, idx) = indexed(x, y, *s, psz).unwrap();
                    sizes.entry(n.to_string()).or_default().insert(*s);
                    walk(idx, false, sizes, bad, psz);
                }
                other => walk(other, false, sizes, bad, psz),
            },
            Expr::Var(n, _) => {
                if !ptr_ok {
                    bad.insert(n.clone());
                }
            }
            Expr::Bin(BinOp::Eq | BinOp::Ne, a, b, _) if b.konst() == Some(0) => walk(a, true, sizes, bad, psz),
            Expr::Bin(_, a, b, _) => {
                walk(a, false, sizes, bad, psz);
                walk(b, false, sizes, bad, psz);
            }
            Expr::Un(_, a, _) => walk(a, false, sizes, bad, psz),
            Expr::Call(_, args, _) => args.iter().for_each(|a| walk(a, true, sizes, bad, psz)),
            Expr::Ternary(c, a, b, _) => {
                walk(c, false, sizes, bad, psz);
                walk(a, false, sizes, bad, psz);
                walk(b, false, sizes, bad, psz);
            }
            _ => {}
        }
    }

    for b in ir.blocks.values() {
        for l in &b.stmts {
            match &l.stmt {
                Stmt::Assign(Expr::Var(n, _), r) => match r {
                    Expr::Bin(BinOp::Add, x, k, _) if x.var_name() == Some(n) && k.konst().is_some() => {
                        steps.entry(n.clone()).or_default().push(k.konst().unwrap() as i64);
                    }
                    r => walk(r, true, &mut sizes, &mut bad, psz),
                },
                Stmt::Assign(l, r) => {
                    walk(l, true, &mut sizes, &mut bad, psz);
                    walk(r, true, &mut sizes, &mut bad, psz);
                }
                Stmt::Call(_, f, a) => {
                    walk(f, true, &mut sizes, &mut bad, psz);
                    a.iter().for_each(|x| walk(x, true, &mut sizes, &mut bad, psz));
                }
                Stmt::Eval(e) => walk(e, true, &mut sizes, &mut bad, psz),
                _ => {}
            }
        }
        for e in term_exprs(&b.term) {
            walk(e, true, &mut sizes, &mut bad, psz);
        }
    }
    for (n, s) in sizes {
        if bad.contains(&n) || vars.contains_key(&n) || s.len() != 1 || ir.var_sizes.get(&n).map(|v| *v != psz).unwrap_or(false) {
            continue;
        }
        let size = *s.iter().next().unwrap();
        if size < 4 || steps.get(&n).map(|v| v.iter().any(|k| k % size as i64 != 0)).unwrap_or(false) {
            continue;
        }
        vars.insert(n, Type::ptr(Type::Int { size, signed: true }));
    }
}

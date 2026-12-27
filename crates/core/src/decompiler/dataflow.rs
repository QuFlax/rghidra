//! Data-flow passes over the decompiler IR: copy propagation, dead assignment
//! elimination and splitting of reused variables into independent ones (the
//! practical benefit of SSA form, without keeping phi nodes around).

use super::expr::Expr;
use super::{is_temp, term_exprs, term_map, FuncIR, Line, Stmt};
use crate::memory::Addr;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

fn def_of(s: &Stmt) -> Option<&str> {
    match s {
        Stmt::Assign(Expr::Var(n, _), _) | Stmt::Call(Some(Expr::Var(n, _)), ..) => Some(n),
        _ => None,
    }
}

/// Every expression a statement reads.
fn reads(s: &Stmt) -> Vec<&Expr> {
    match s {
        Stmt::Assign(l, r) => match l {
            Expr::Var(..) => vec![r],
            Expr::Load(a, _) => vec![a, r],
            other => vec![other, r],
        },
        Stmt::Call(_, f, a) => std::iter::once(f).chain(a.iter()).collect(),
        Stmt::Eval(e) => vec![e],
        _ => vec![],
    }
}

fn map_reads(s: &Stmt, f: &dyn Fn(&Expr) -> Expr) -> Stmt {
    match s {
        Stmt::Assign(l, r) => {
            let l = match l {
                Expr::Var(..) => l.clone(),
                other => f(other),
            };
            Stmt::Assign(l, f(r))
        }
        Stmt::Call(d, c, a) => Stmt::Call(d.clone(), f(c), a.iter().map(f).collect()),
        Stmt::Eval(e) => Stmt::Eval(f(e)),
        other => other.clone(),
    }
}

fn vars_in(e: &Expr, out: &mut Vec<String>) {
    let mut v = Vec::new();
    e.collect_vars(&mut v);
    out.extend(v.into_iter().map(|x| x.0));
}

struct Cfg {
    order: Vec<Addr>,
    preds: HashMap<Addr, Vec<Addr>>,
    succs: HashMap<Addr, Vec<Addr>>,
}

fn cfg(ir: &FuncIR) -> Cfg {
    let order: Vec<Addr> = ir.order.iter().copied().filter(|b| ir.blocks.contains_key(b)).collect();
    let mut preds: HashMap<Addr, Vec<Addr>> = order.iter().map(|&b| (b, Vec::new())).collect();
    let mut succs: HashMap<Addr, Vec<Addr>> = order.iter().map(|&b| (b, Vec::new())).collect();
    for &b in &order {
        for &s in ir.succs.get(&b).into_iter().flatten() {
            if ir.blocks.contains_key(&s) {
                preds.get_mut(&s).unwrap().push(b);
                succs.get_mut(&b).unwrap().push(s);
            }
        }
    }
    Cfg { order, preds, succs }
}

// ---------------------------------------------------------------- copy propagation

/// `x = value` facts that hold on every path to a point.
type Copies = BTreeMap<String, Expr>;

fn kill(c: &mut Copies, var: &str) {
    c.remove(var);
    c.retain(|_, e| !e.mentions_var(var));
}

fn transfer(c: &mut Copies, s: &Stmt, cand: &dyn Fn(&str) -> bool) {
    let Some(d) = def_of(s) else { return };
    let d = d.to_string();
    let value = match s {
        Stmt::Assign(Expr::Var(_, size), r) if cand(&d) && r.size() == *size => {
            // the value as it is after substituting what we already know
            let r = substitute(r, c);
            match &r {
                Expr::Const(..) | Expr::StackAddr(..) => Some(r),
                Expr::Var(y, _) if cand(y) && *y != d => Some(r),
                _ => None,
            }
        }
        _ => None,
    };
    kill(c, &d);
    if let Some(v) = value {
        c.insert(d, v);
    }
}

fn substitute(e: &Expr, c: &Copies) -> Expr {
    let mut vs = Vec::new();
    vars_in(e, &mut vs);
    let mut out = e.clone();
    vs.sort();
    vs.dedup();
    for v in vs {
        if let Some(with) = c.get(&v) {
            out = out.replace_var(&v, with);
        }
    }
    out
}

fn propagate(ir: &mut FuncIR, cand: &dyn Fn(&str) -> bool) -> bool {
    let g = cfg(ir);
    let mut out: HashMap<Addr, Option<Copies>> = g.order.iter().map(|&b| (b, None)).collect();
    let mut ins: HashMap<Addr, Copies> = HashMap::new();
    for _ in 0..50 {
        let mut changed = false;
        for &b in &g.order {
            let inn = if b == ir.entry {
                Copies::new()
            } else {
                // intersection over predecessors that have been visited
                let mut it = g.preds[&b].iter().filter_map(|p| out[p].as_ref());
                match it.next() {
                    Some(first) => {
                        let mut acc = first.clone();
                        for o in it {
                            acc.retain(|k, v| o.get(k) == Some(v));
                        }
                        acc
                    }
                    None => Copies::new(),
                }
            };
            let mut c = inn.clone();
            for l in &ir.blocks[&b].stmts {
                transfer(&mut c, &l.stmt, cand);
            }
            ins.insert(b, inn);
            if out[&b].as_ref() != Some(&c) {
                out.insert(b, Some(c));
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut changed = false;
    for &b in &g.order {
        let mut c = ins.remove(&b).unwrap_or_default();
        let blk = ir.blocks.get_mut(&b).unwrap();
        for l in blk.stmts.iter_mut() {
            let ns = map_reads(&l.stmt, &|e| substitute(e, &c));
            transfer(&mut c, &ns, cand);
            if ns != l.stmt {
                l.stmt = ns;
                changed = true;
            }
        }
        let nt = term_map(&blk.term, &|e| substitute(e, &c));
        if format!("{:?}", nt) != format!("{:?}", blk.term) {
            blk.term = nt;
            changed = true;
        }
    }
    changed
}

// ---------------------------------------------------------------- dead assignments

fn eliminate(ir: &mut FuncIR, cand: &dyn Fn(&str) -> bool) -> bool {
    let g = cfg(ir);
    let mut live_in: HashMap<Addr, BTreeSet<String>> = g.order.iter().map(|&b| (b, BTreeSet::new())).collect();
    let block_in = |ir: &FuncIR, b: Addr, live: &BTreeSet<String>| -> BTreeSet<String> {
        let blk = &ir.blocks[&b];
        let mut live = live.clone();
        let mut v = Vec::new();
        term_exprs(&blk.term).iter().for_each(|e| vars_in(e, &mut v));
        live.extend(v);
        for l in blk.stmts.iter().rev() {
            if let Some(d) = def_of(&l.stmt) {
                live.remove(d);
            }
            let mut v = Vec::new();
            reads(&l.stmt).iter().for_each(|e| vars_in(e, &mut v));
            live.extend(v);
        }
        live
    };
    let live_out = |live_in: &HashMap<Addr, BTreeSet<String>>, b: Addr| -> BTreeSet<String> {
        g.succs[&b].iter().flat_map(|s| live_in[s].iter().cloned()).collect()
    };
    for _ in 0..100 {
        let mut changed = false;
        for &b in g.order.iter().rev() {
            let n = block_in(ir, b, &live_out(&live_in, b));
            if n != live_in[&b] {
                live_in.insert(b, n);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut changed = false;
    for &b in &g.order {
        let mut live = live_out(&live_in, b);
        let blk = ir.blocks.get_mut(&b).unwrap();
        let mut v = Vec::new();
        term_exprs(&blk.term).iter().for_each(|e| vars_in(e, &mut v));
        live.extend(v);
        for l in blk.stmts.iter_mut().rev() {
            if let Some(d) = def_of(&l.stmt).map(|d| d.to_string()) {
                if cand(&d) && !live.contains(&d) {
                    match &l.stmt {
                        Stmt::Assign(_, r) => {
                            l.stmt = if r.has_call() { Stmt::Eval(r.clone()) } else { Stmt::Nop };
                            changed = true;
                        }
                        Stmt::Call(Some(_), f, a) => {
                            l.stmt = Stmt::Call(None, f.clone(), a.clone());
                            changed = true;
                        }
                        _ => {}
                    }
                }
                live.remove(&d);
            }
            let mut v = Vec::new();
            reads(&l.stmt).iter().for_each(|e| vars_in(e, &mut v));
            live.extend(v);
        }
        super::drop_nops(blk);
    }
    changed
}

// ---------------------------------------------------------------- splitting

/// Definition sites: statement (block, index), or the value on function entry.
type Site = (Addr, usize);
const ENTRY_SITE: Site = (0, usize::MAX);

fn find(p: &mut [usize], mut i: usize) -> usize {
    while p[i] != i {
        p[i] = p[p[i]];
        i = p[i];
    }
    i
}

/// Give each independent def-use web of a variable its own name.
fn split(ir: &mut FuncIR, cand: &dyn Fn(&str) -> bool) {
    let g = cfg(ir);
    let mut vars: BTreeSet<String> = BTreeSet::new();
    for b in ir.blocks.values() {
        for l in &b.stmts {
            if let Some(d) = def_of(&l.stmt) {
                if cand(d) {
                    vars.insert(d.to_string());
                }
            }
        }
    }
    let mut fresh = ir
        .var_sizes
        .keys()
        .filter(|n| is_temp(n))
        .filter_map(|n| n[4..].parse::<usize>().ok())
        .max()
        .unwrap_or(0);

    for var in vars {
        let mut sites: Vec<Site> = vec![ENTRY_SITE];
        for &b in &g.order {
            for (i, l) in ir.blocks[&b].stmts.iter().enumerate() {
                if def_of(&l.stmt) == Some(&var) {
                    sites.push((b, i));
                }
            }
        }
        if sites.len() < 2 {
            continue;
        }
        let index: HashMap<Site, usize> = sites.iter().enumerate().map(|(i, s)| (*s, i)).collect();
        // reaching definitions for this variable
        let mut out: HashMap<Addr, BTreeSet<usize>> = g.order.iter().map(|&b| (b, BTreeSet::new())).collect();
        let last_def = |b: Addr| sites.iter().enumerate().filter(|(_, s)| s.0 == b && s.1 != usize::MAX).max_by_key(|(_, s)| s.1).map(|(i, _)| i);
        let inset = |out: &HashMap<Addr, BTreeSet<usize>>, b: Addr| -> BTreeSet<usize> {
            let mut s: BTreeSet<usize> = g.preds[&b].iter().flat_map(|p| out[p].iter().copied()).collect();
            if b == ir.entry {
                s.insert(0);
            }
            s
        };
        loop {
            let mut changed = false;
            for &b in &g.order {
                let n = match last_def(b) {
                    Some(d) => BTreeSet::from([d]),
                    None => inset(&out, b),
                };
                if n != out[&b] {
                    out.insert(b, n);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        // union all definitions that reach a common use
        let mut parent: Vec<usize> = (0..sites.len()).collect();
        let mut uses: Vec<(Addr, usize, usize)> = Vec::new(); // (block, stmt or len for term, web rep)
        for &b in &g.order {
            let mut cur = inset(&out, b);
            let blk = &ir.blocks[&b];
            let mut note = |parent: &mut Vec<usize>, cur: &BTreeSet<usize>, i: usize| {
                let mut it = cur.iter();
                let Some(&first) = it.next() else { return };
                for &o in it {
                    let (a, c) = (find(parent, first), find(parent, o));
                    parent[a.max(c)] = a.min(c);
                }
                uses.push((b, i, first));
            };
            for (i, l) in blk.stmts.iter().enumerate() {
                if reads(&l.stmt).iter().any(|e| e.mentions_var(&var)) {
                    note(&mut parent, &cur, i);
                }
                if let Some(&s) = index.get(&(b, i)) {
                    cur = BTreeSet::from([s]);
                }
            }
            if term_exprs(&blk.term).iter().any(|e| e.mentions_var(&var)) {
                note(&mut parent, &cur, blk.stmts.len());
            }
        }
        let webs: BTreeSet<usize> = (0..sites.len()).map(|i| find(&mut parent, i)).collect();
        if webs.len() < 2 {
            continue;
        }
        // the web holding the entry value (or else the first one) keeps the name
        let entry_web = find(&mut parent, 0);
        let entry_used = uses.iter().any(|u| find(&mut parent, u.2) == entry_web);
        let keep = if entry_used || !is_temp(&var) { entry_web } else { *webs.iter().find(|w| **w != entry_web).unwrap_or(&entry_web) };
        let size = ir.var_sizes.get(&var).copied();
        let mut names: HashMap<usize, String> = HashMap::new();
        for &w in &webs {
            if w == keep || (w == entry_web && !entry_used) {
                continue;
            }
            fresh += 1;
            let prefix = if is_temp(&var) {
                var[..4].to_string()
            } else {
                match size.unwrap_or(4) {
                    1 => "cVar",
                    2 => "sVar",
                    4 => "iVar",
                    8 => "lVar",
                    _ => "uVar",
                }
                .to_string()
            };
            let name = format!("{}{}", prefix, fresh);
            if let Some(s) = size {
                ir.var_sizes.insert(name.clone(), s);
            }
            if ir.float_vars.contains(&var) {
                ir.float_vars.insert(name.clone());
            }
            names.insert(w, name);
        }
        // rewrite definitions and uses
        let mut used_at: HashSet<(Addr, usize)> = HashSet::new();
        for (b, i, rep) in uses {
            if !used_at.insert((b, i)) {
                continue;
            }
            let w = find(&mut parent, rep);
            let Some(new) = names.get(&w) else { continue };
            let blk = ir.blocks.get_mut(&b).unwrap();
            let f = |e: &Expr| rename_one(e, &var, new);
            if i == blk.stmts.len() {
                blk.term = term_map(&blk.term, &f);
            } else {
                blk.stmts[i].stmt = map_reads(&blk.stmts[i].stmt, &f);
            }
        }
        for (s, site) in sites.iter().enumerate().skip(1) {
            let w = find(&mut parent, s);
            let Some(new) = names.get(&w) else { continue };
            let Line { stmt, .. } = &mut ir.blocks.get_mut(&site.0).unwrap().stmts[site.1];
            match stmt {
                Stmt::Assign(Expr::Var(n, _), _) | Stmt::Call(Some(Expr::Var(n, _)), ..) => *n = new.clone(),
                _ => {}
            }
        }
    }
}

fn rename_one(e: &Expr, from: &str, to: &str) -> Expr {
    let map: HashMap<String, String> = HashMap::from([(from.to_string(), to.to_string())]);
    super::rename_vars(e, &map)
}

/// Run all passes. `params` are the parameter names: they are variables too.
pub(super) fn optimize(ir: &mut FuncIR) {
    let params: HashSet<String> = ir.params.iter().map(|p| p.0.clone()).collect();
    // stack variables may have their address taken, so they are left alone
    let stack: HashSet<String> = ir.stack_names.values().cloned().collect();
    let cand = move |n: &str| is_temp(n) || (params.contains(n) && !stack.contains(n));
    for _ in 0..4 {
        let a = propagate(ir, &cand);
        let b = eliminate(ir, &cand);
        if !a && !b {
            break;
        }
    }
    split(ir, &cand);
}

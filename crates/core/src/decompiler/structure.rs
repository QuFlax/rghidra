//! Control-flow structuring: turns the block graph into if/else, loops and switches,
//! falling back to goto for irreducible flow.

use super::expr::{un, Expr, UnOp};
use super::{FuncIR, Line, Stmt, Term};
use crate::memory::Addr;
use std::collections::{BTreeSet, HashMap, HashSet};

#[derive(Clone, Debug)]
pub enum Node {
    Stmts(Vec<Line>),
    If(Expr, Vec<Node>, Vec<Node>),
    Loop(Vec<Node>),
    While(Expr, Vec<Node>),
    DoWhile(Vec<Node>, Expr),
    Switch(Expr, Vec<(Vec<u64>, Vec<Node>)>),
    Return(Option<Expr>),
    Break,
    Continue,
    Goto(Addr),
    Label(Addr),
    Halt,
    IndirectJump(Expr),
}

pub struct Tree {
    pub nodes: Vec<Node>,
    pub labels: HashSet<Addr>,
}

struct LoopInfo {
    header: Addr,
    body: HashSet<Addr>,
    follow: Option<Addr>,
}

/// Cooper–Harvey–Kennedy dominators over an RPO numbering.
fn dominators(order: &[usize], preds: &[Vec<usize>], entry: usize) -> Vec<Option<usize>> {
    let n = preds.len();
    let mut rpo_num = vec![usize::MAX; n];
    for (i, &b) in order.iter().enumerate() {
        rpo_num[b] = i;
    }
    let mut idom: Vec<Option<usize>> = vec![None; n];
    idom[entry] = Some(entry);
    let mut changed = true;
    while changed {
        changed = false;
        for &b in order.iter() {
            if b == entry {
                continue;
            }
            let mut new: Option<usize> = None;
            for &p in &preds[b] {
                if idom[p].is_none() {
                    continue;
                }
                new = Some(match new {
                    None => p,
                    Some(mut x) => {
                        let mut y = p;
                        while x != y {
                            while rpo_num[x] > rpo_num[y] {
                                x = idom[x].unwrap();
                            }
                            while rpo_num[y] > rpo_num[x] {
                                y = idom[y].unwrap();
                            }
                        }
                        x
                    }
                });
            }
            if new.is_some() && idom[b] != new {
                idom[b] = new;
                changed = true;
            }
        }
    }
    idom
}

fn dfs_order(start: usize, succs: &[Vec<usize>]) -> Vec<usize> {
    let mut seen = vec![false; succs.len()];
    let mut post = Vec::new();
    let mut stack = vec![(start, 0usize)];
    seen[start] = true;
    while let Some((b, i)) = stack.pop() {
        if i < succs[b].len() {
            stack.push((b, i + 1));
            let s = succs[b][i];
            if !seen[s] {
                seen[s] = true;
                stack.push((s, 0));
            }
        } else {
            post.push(b);
        }
    }
    post.reverse();
    post
}

struct Builder<'a> {
    ir: &'a FuncIR,
    ipdom: HashMap<Addr, Addr>,
    loops: HashMap<Addr, LoopInfo>,
    emitted: HashSet<Addr>,
    labels: HashSet<Addr>,
}

impl<'a> Builder<'a> {
    fn escape(&mut self, t: Addr, stack: &[Addr]) -> Option<Node> {
        let h = *stack.last()?;
        let l = &self.loops[&h];
        if t == l.header {
            return Some(Node::Continue);
        }
        if !l.body.contains(&t) {
            if Some(t) == l.follow {
                return Some(Node::Break);
            }
            self.labels.insert(t);
            return Some(Node::Goto(t));
        }
        None
    }

    fn region(&mut self, start: Addr, stop: Option<Addr>, stack: &mut Vec<Addr>) -> Vec<Node> {
        let mut out = Vec::new();
        let mut cur = Some(start);
        let mut guard = 0;
        while let Some(b) = cur {
            guard += 1;
            if guard > 100_000 {
                break;
            }
            if Some(b) == stop {
                break;
            }
            if let Some(&h) = stack.last() {
                if b == h && self.emitted.contains(&b) {
                    out.push(Node::Continue);
                    break;
                }
                if !self.loops[&h].body.contains(&b) {
                    if Some(b) == self.loops[&h].follow {
                        out.push(Node::Break);
                    } else {
                        self.labels.insert(b);
                        out.push(Node::Goto(b));
                    }
                    break;
                }
            }
            if self.emitted.contains(&b) || !self.ir.blocks.contains_key(&b) {
                self.labels.insert(b);
                out.push(Node::Goto(b));
                break;
            }
            if self.loops.contains_key(&b) && !stack.contains(&b) {
                stack.push(b);
                let body = self.region(b, None, stack);
                stack.pop();
                out.push(Node::Loop(body));
                cur = self.loops[&b].follow;
                if let Some(f) = cur {
                    if self.emitted.contains(&f) {
                        self.labels.insert(f);
                        out.push(Node::Goto(f));
                        break;
                    }
                }
                continue;
            }
            self.emitted.insert(b);
            out.push(Node::Label(b));
            let blk = &self.ir.blocks[&b];
            if !blk.stmts.is_empty() {
                out.push(Node::Stmts(blk.stmts.clone()));
            }
            match blk.term.clone() {
                Term::Return(e) => {
                    out.push(Node::Return(e));
                    cur = None;
                }
                Term::Halt => {
                    out.push(Node::Halt);
                    cur = None;
                }
                Term::IndirectJump(e) => {
                    out.push(Node::IndirectJump(e));
                    cur = None;
                }
                Term::Goto(t) => cur = Some(t),
                Term::CondTail(c, f, args, ret, fall) => {
                    let call = Expr::Call(render_callee(&f), args, ret.unwrap_or(4));
                    let body = if ret.is_some() {
                        vec![Node::Return(Some(call))]
                    } else {
                        vec![Node::Stmts(vec![Line { stmt: Stmt::Eval(call), addrs: blk.term_addrs.clone() }]), Node::Return(None)]
                    };
                    out.push(Node::If(c, body, vec![]));
                    cur = Some(fall);
                }
                Term::Cond(c, t, f) => {
                    if t == f {
                        cur = Some(t);
                        continue;
                    }
                    if let Some(n) = self.escape(t, stack) {
                        out.push(Node::If(c, vec![n], vec![]));
                        cur = Some(f);
                        continue;
                    }
                    if let Some(n) = self.escape(f, stack) {
                        out.push(Node::If(un(UnOp::BoolNot, c, 1), vec![n], vec![]));
                        cur = Some(t);
                        continue;
                    }
                    let join = self.ipdom.get(&b).copied();
                    let inner_stop = join.or(stop);
                    let then = if Some(t) == join { vec![] } else { self.region(t, inner_stop, stack) };
                    let els = if Some(f) == join { vec![] } else { self.region(f, inner_stop, stack) };
                    out.push(Node::If(c, then, els));
                    cur = join;
                    if let Some(j) = join {
                        if self.emitted.contains(&j) && Some(j) != stop {
                            if let Some(n) = self.escape(j, stack) {
                                out.push(n);
                            } else {
                                self.labels.insert(j);
                                out.push(Node::Goto(j));
                            }
                            break;
                        }
                    }
                }
                Term::Switch(e, cases) => {
                    let join = self.ipdom.get(&b).copied();
                    let mut sorted = cases.clone();
                    sorted.sort_by_key(|(_, t)| *t);
                    let mut arms = Vec::new();
                    for (vals, t) in sorted {
                        let mut body = if Some(t) == join {
                            vec![]
                        } else if let Some(n) = self.escape(t, stack) {
                            vec![n]
                        } else {
                            self.region(t, join.or(stop), stack)
                        };
                        if !ends_flow(&body) {
                            body.push(Node::Break);
                        }
                        arms.push((vals, body));
                    }
                    arms.sort_by_key(|(v, _)| v.first().copied().unwrap_or(0));
                    out.push(Node::Switch(e, arms));
                    cur = join;
                }
            }
        }
        out
    }
}

fn render_callee(e: &Expr) -> String {
    match e {
        Expr::Var(n, _) => n.clone(),
        _ => "(*indirect)".into(),
    }
}

fn ends_flow(nodes: &[Node]) -> bool {
    matches!(
        nodes.iter().rev().find(|n| !matches!(n, Node::Label(_))),
        Some(Node::Return(_) | Node::Break | Node::Continue | Node::Goto(_) | Node::Halt | Node::IndirectJump(_))
    )
}

pub fn structure(ir: &FuncIR) -> Tree {
    let addrs: Vec<Addr> = ir.order.clone();
    let idx: HashMap<Addr, usize> = addrs.iter().enumerate().map(|(i, a)| (*a, i)).collect();
    let n = addrs.len();
    let exit = n;
    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n + 1];
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n + 1];
    for (i, a) in addrs.iter().enumerate() {
        let ss: Vec<usize> = ir.succs[a].iter().filter_map(|s| idx.get(s).copied()).collect();
        if ss.is_empty() || matches!(ir.blocks[a].term, Term::Return(_) | Term::Halt | Term::IndirectJump(_)) {
            succs[i].push(exit);
            preds[exit].push(i);
        }
        for s in ss {
            if !succs[i].contains(&s) {
                succs[i].push(s);
                preds[s].push(i);
            }
        }
    }
    // dominators
    let order: Vec<usize> = (0..n).collect();
    let idom = dominators(&order, &preds, 0);
    let dominates = |a: usize, mut b: usize| -> bool {
        loop {
            if a == b {
                return true;
            }
            match idom[b] {
                Some(p) if p != b => b = p,
                _ => return false,
            }
        }
    };
    // post-dominators (on the reversed graph from the virtual exit)
    let rorder = dfs_order(exit, &preds);
    let pidom = dominators(&rorder, &succs, exit);
    let mut ipdom = HashMap::new();
    for i in 0..n {
        if let Some(p) = pidom[i] {
            if p != exit && p != i {
                ipdom.insert(addrs[i], addrs[p]);
            }
        }
    }
    // natural loops
    let mut loops: HashMap<Addr, LoopInfo> = HashMap::new();
    for s in 0..n {
        for &h in &succs[s] {
            if h < n && dominates(h, s) {
                let mut body: BTreeSet<usize> = BTreeSet::new();
                body.insert(h);
                let mut work = vec![s];
                while let Some(x) = work.pop() {
                    if body.insert(x) {
                        for &p in &preds[x] {
                            if p < n {
                                work.push(p);
                            }
                        }
                    }
                }
                let e = loops.entry(addrs[h]).or_insert_with(|| LoopInfo { header: addrs[h], body: HashSet::new(), follow: None });
                for b in body {
                    e.body.insert(addrs[b]);
                }
            }
        }
    }
    // loop follow: the most common exit target, preferring the header's post-dominator
    let headers: Vec<Addr> = loops.keys().copied().collect();
    for h in headers {
        let body = loops[&h].body.clone();
        let mut exits: Vec<Addr> = Vec::new();
        for b in &body {
            for s in &ir.succs[b] {
                if !body.contains(s) && ir.blocks.contains_key(s) {
                    exits.push(*s);
                }
            }
        }
        let follow = if let Some(p) = ipdom.get(&h).filter(|p| exits.contains(p)) {
            Some(*p)
        } else {
            let mut counts: HashMap<Addr, usize> = HashMap::new();
            for e in &exits {
                *counts.entry(*e).or_default() += 1;
            }
            counts.into_iter().max_by_key(|(a, c)| (*c, std::cmp::Reverse(*a))).map(|(a, _)| a)
        };
        loops.get_mut(&h).unwrap().follow = follow;
    }

    let mut b = Builder { ir, ipdom, loops, emitted: HashSet::new(), labels: HashSet::new() };
    let mut stack = Vec::new();
    let mut nodes = b.region(ir.entry, None, &mut stack);
    // Any blocks never reached by the structured walk (shouldn't happen) are appended.
    for a in &ir.order {
        if !b.emitted.contains(a) && b.labels.contains(a) {
            let more = b.region(*a, None, &mut stack);
            nodes.extend(more);
        }
    }
    let labels = b.labels.clone();
    let nodes = simplify(nodes);
    Tree { nodes, labels }
}

fn simplify(nodes: Vec<Node>) -> Vec<Node> {
    let mut out: Vec<Node> = Vec::new();
    for n in nodes {
        let n = match n {
            Node::If(c, t, e) => {
                let t = simplify(t);
                let e = simplify(e);
                let t_empty = t.iter().all(|x| matches!(x, Node::Label(_)));
                let e_empty = e.iter().all(|x| matches!(x, Node::Label(_)));
                if t_empty && e_empty {
                    continue;
                }
                if t_empty {
                    let mut e2 = t;
                    e2.extend(e);
                    Node::If(un(UnOp::BoolNot, c, 1), e2, vec![])
                } else if !e_empty && ends_flow(&t) {
                    // if (c) { ...; return; } else { B }  ->  if (c) {...; return;}  B
                    out.push(Node::If(c, t, vec![]));
                    out.extend(e);
                    continue;
                } else {
                    Node::If(c, t, e)
                }
            }
            Node::Loop(body) => loop_form(simplify(body)),
            Node::Switch(e, arms) => Node::Switch(e, arms.into_iter().map(|(v, b)| (v, simplify(b))).collect()),
            other => other,
        };
        out.push(n);
    }
    out
}

fn first_real(body: &[Node]) -> Option<usize> {
    body.iter().position(|n| !matches!(n, Node::Label(_)))
}

fn loop_form(mut body: Vec<Node>) -> Node {
    // drop a trailing `continue`
    while matches!(body.last(), Some(Node::Continue)) {
        body.pop();
    }
    // do { ... } while (c):  body ends with  if (c) continue;  break;
    if body.len() >= 2 {
        let l = body.len();
        if matches!(body[l - 1], Node::Break) {
            if let Node::If(c, t, e) = &body[l - 2] {
                if e.is_empty() && t.len() == 1 && matches!(t[0], Node::Continue) {
                    let c = c.clone();
                    body.truncate(l - 2);
                    return Node::DoWhile(body, c);
                }
            }
        }
    }
    // while (c) { ... }: body starts with  if (!c) break;
    if let Some(i) = first_real(&body) {
        if let Node::If(c, t, e) = &body[i] {
            if e.is_empty() && t.len() == 1 && matches!(t[0], Node::Break) && !body[..i].iter().any(|n| !matches!(n, Node::Label(_))) {
                let c = un(UnOp::BoolNot, c.clone(), 1);
                let mut rest: Vec<Node> = body[..i].to_vec();
                rest.extend(body[i + 1..].iter().cloned());
                return Node::While(c, rest);
            }
        }
    }
    // do { ... } while (c): body ends with  if (!c) break;
    if let Some(Node::If(c, t, e)) = body.last() {
        if e.is_empty() && t.len() == 1 && matches!(t[0], Node::Break) {
            let c = un(UnOp::BoolNot, c.clone(), 1);
            body.pop();
            return Node::DoWhile(body, c);
        }
    }
    Node::Loop(body)
}

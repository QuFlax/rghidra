//! Expression trees for the decompiler, with algebraic / flag-pattern simplification.

use crate::util::{mask, sext};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnOp {
    Neg,
    Not,
    BoolNot,
    ZExt,
    SExt,
    Trunc,
    FNeg,
    FAbs,
    FSqrt,
    I2F,
    F2F,
    F2I,
    PopCount,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    SDiv,
    Rem,
    SRem,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
    Eq,
    Ne,
    Lt,
    Le,
    SLt,
    SLe,
    Carry,
    SCarry,
    SBorrow,
    BoolAnd,
    BoolOr,
    FAdd,
    FSub,
    FMul,
    FDiv,
    FEq,
    FNe,
    FLt,
    FLe,
    Piece,
}

impl BinOp {
    pub fn is_compare(self) -> bool {
        use BinOp::*;
        matches!(self, Eq | Ne | Lt | Le | SLt | SLe | Carry | SCarry | SBorrow | BoolAnd | BoolOr | FEq | FNe | FLt | FLe)
    }
    pub fn is_float(self) -> bool {
        use BinOp::*;
        matches!(self, FAdd | FSub | FMul | FDiv)
    }
    fn commutative(self) -> bool {
        use BinOp::*;
        matches!(self, Add | Mul | And | Or | Xor | Eq | Ne | BoolAnd | BoolOr | FEq | FNe | FAdd | FMul)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Const(u64, u8),
    Var(String, u8),
    /// Address of a stack location: (offset from the stack pointer at entry, pointer size).
    StackAddr(i64, u8),
    Load(Box<Expr>, u8),
    Un(UnOp, Box<Expr>, u8),
    Bin(BinOp, Box<Expr>, Box<Expr>, u8),
    Call(String, Vec<Expr>, u8),
    Ternary(Box<Expr>, Box<Expr>, Box<Expr>, u8),
}

use BinOp as B;
use Expr::*;

impl Expr {
    pub fn size(&self) -> u8 {
        match self {
            Const(_, s) | Var(_, s) | StackAddr(_, s) | Load(_, s) | Un(_, _, s) | Bin(_, _, _, s) | Call(_, _, s)
            | Ternary(_, _, _, s) => *s,
        }
    }

    pub fn konst(&self) -> Option<u64> {
        match self {
            Const(v, _) => Some(*v),
            _ => None,
        }
    }

    pub fn is_bool(&self) -> bool {
        match self {
            Bin(op, ..) => op.is_compare(),
            Un(UnOp::BoolNot, ..) => true,
            _ => false,
        }
    }

    pub fn var_name(&self) -> Option<&str> {
        match self {
            Var(n, _) => Some(n),
            _ => None,
        }
    }

    /// Visit every sub-expression.
    pub fn any(&self, f: &dyn Fn(&Expr) -> bool) -> bool {
        if f(self) {
            return true;
        }
        match self {
            Load(a, _) | Un(_, a, _) => a.any(f),
            Bin(_, a, b, _) => a.any(f) || b.any(f),
            Call(_, args, _) => args.iter().any(|x| x.any(f)),
            Ternary(c, a, b, _) => c.any(f) || a.any(f) || b.any(f),
            _ => false,
        }
    }

    /// Number of nodes, counting at most up to `limit` (cheap on huge trees).
    pub fn node_count(&self, limit: usize) -> usize {
        fn go(e: &Expr, n: &mut usize, limit: usize) {
            if *n >= limit {
                return;
            }
            *n += 1;
            match e {
                Load(a, _) | Un(_, a, _) => go(a, n, limit),
                Bin(_, a, b, _) => {
                    go(a, n, limit);
                    go(b, n, limit);
                }
                Call(_, args, _) => args.iter().for_each(|x| go(x, n, limit)),
                Ternary(c, a, b, _) => {
                    go(c, n, limit);
                    go(a, n, limit);
                    go(b, n, limit);
                }
                _ => {}
            }
        }
        let mut n = 0;
        go(self, &mut n, limit);
        n
    }

    pub fn mentions_var(&self, name: &str) -> bool {
        self.any(&|e| matches!(e, Var(n, _) if n == name))
    }

    pub fn has_load(&self) -> bool {
        self.any(&|e| matches!(e, Load(..)))
    }

    pub fn has_call(&self) -> bool {
        self.any(&|e| matches!(e, Call(..)))
    }

    /// Rewrite every occurrence of variable `name` with `with`.
    pub fn replace_var(&self, name: &str, with: &Expr) -> Expr {
        match self {
            Var(n, _) if n == name => with.clone(),
            Load(a, s) => load(a.replace_var(name, with), *s),
            Un(op, a, s) => un(*op, a.replace_var(name, with), *s),
            Bin(op, a, b, s) => bin(*op, a.replace_var(name, with), b.replace_var(name, with), *s),
            Call(n, args, s) => Call(n.clone(), args.iter().map(|x| x.replace_var(name, with)).collect(), *s),
            Ternary(c, a, b, s) => Ternary(
                Box::new(c.replace_var(name, with)),
                Box::new(a.replace_var(name, with)),
                Box::new(b.replace_var(name, with)),
                *s,
            ),
            other => other.clone(),
        }
    }

    pub fn count_var(&self, name: &str, n: &mut usize) {
        match self {
            Var(v, _) if v == name => *n += 1,
            Load(a, _) | Un(_, a, _) => a.count_var(name, n),
            Bin(_, a, b, _) => {
                a.count_var(name, n);
                b.count_var(name, n)
            }
            Call(_, args, _) => args.iter().for_each(|x| x.count_var(name, n)),
            Ternary(c, a, b, _) => {
                c.count_var(name, n);
                a.count_var(name, n);
                b.count_var(name, n)
            }
            _ => {}
        }
    }

    pub fn collect_vars(&self, out: &mut Vec<(String, u8)>) {
        match self {
            Var(v, s) => out.push((v.clone(), *s)),
            Load(a, _) | Un(_, a, _) => a.collect_vars(out),
            Bin(_, a, b, _) => {
                a.collect_vars(out);
                b.collect_vars(out)
            }
            Call(_, args, _) => args.iter().for_each(|x| x.collect_vars(out)),
            Ternary(c, a, b, _) => {
                c.collect_vars(out);
                a.collect_vars(out);
                b.collect_vars(out)
            }
            _ => {}
        }
    }
}

pub fn c(v: u64, size: u8) -> Expr {
    Const(v & mask(size), size)
}

pub fn var(name: &str, size: u8) -> Expr {
    Var(name.to_string(), size)
}

pub fn load(a: Expr, size: u8) -> Expr {
    Load(Box::new(a), size)
}

fn truth(b: bool) -> Expr {
    Const(b as u64, 1)
}

/// `res` computes `a - b` (in any of the normalized forms)?
fn is_sub_of(res: &Expr, a: &Expr, b: &Expr) -> bool {
    if *res == bin(B::Sub, a.clone(), b.clone(), res.size()) {
        return true;
    }
    match res {
        Bin(B::Sub, x, y, _) => **x == *a && **y == *b,
        Bin(B::Add, x, y, s) => {
            if **x != *a {
                return false;
            }
            match (&**y, b) {
                (Const(k, _), Const(bv, _)) => *k == bv.wrapping_neg() & mask(*s),
                (Un(UnOp::Neg, inner, _), _) => **inner == *b,
                _ => false,
            }
        }
        _ => *res == *a && matches!(b, Const(0, _)),
    }
}


/// Match `trunc(ext(x) * m >> sh)`: the high half of a widening multiply used
/// for division by a constant. Returns (x, m, sh, signed_ext, mul_expr).
fn magic_parts(e: &Expr) -> Option<(Expr, u64, u64, bool, Expr)> {
    let Un(UnOp::Trunc, inner, _) = e else { return None };
    let Bin(B::Shr | B::Sar, m, sh, _) = &**inner else { return None };
    let sh = sh.konst()?;
    let Bin(B::Mul, ext, mk, _) = &**m else { return None };
    let mk = mk.konst()?;
    let (signed, x) = match &**ext {
        Un(UnOp::SExt, x, _) => (true, (**x).clone()),
        Un(UnOp::ZExt, x, _) => (false, (**x).clone()),
        _ => return None,
    };
    let bits = x.size() as u64 * 8;
    if sh < bits || sh >= 2 * bits || e.size() != x.size() {
        return None;
    }
    Some((x, mk, sh, signed, (**m).clone()))
}

/// Divisor `d` such that `m == ceil(2^sh / d)`.
fn magic_divisor(m: u64, sh: u64) -> Option<u64> {
    if m == 0 || sh >= 127 {
        return None;
    }
    let p: u128 = 1u128 << sh;
    let d = ((p + (m as u128) / 2) / m as u128) as u64;
    if d < 2 {
        return None;
    }
    let ceil = (p + d as u128 - 1) / d as u128;
    if ceil == m as u128 {
        Some(d)
    } else {
        None
    }
}

/// Recognize a comparison pair (a, b) being compared for equality in either order.
fn eq_pair<'a>(e: &'a Expr, op: BinOp) -> Option<(&'a Expr, &'a Expr)> {
    match e {
        Bin(o, a, b, _) if *o == op => Some((a, b)),
        _ => None,
    }
}

fn same_pair(x: (&Expr, &Expr), a: &Expr, b: &Expr) -> bool {
    (x.0 == a && x.1 == b) || (x.0 == b && x.1 == a)
}

fn fold_bin(op: BinOp, x: u64, y: u64, size: u8, in_size: u8) -> Option<u64> {
    let m = mask(size);
    let bits = in_size as u32 * 8;
    let sx = sext(x, in_size);
    let sy = sext(y, in_size);
    Some(match op {
        B::Add => x.wrapping_add(y) & m,
        B::Sub => x.wrapping_sub(y) & m,
        B::Mul => x.wrapping_mul(y) & m,
        B::Div => {
            if y == 0 {
                return None;
            }
            x / y
        }
        B::SDiv => {
            if y == 0 {
                return None;
            }
            (sx.wrapping_div(sy) as u64) & m
        }
        B::Rem => {
            if y == 0 {
                return None;
            }
            x % y
        }
        B::SRem => {
            if y == 0 {
                return None;
            }
            (sx.wrapping_rem(sy) as u64) & m
        }
        B::And => x & y,
        B::Or => x | y,
        B::Xor => x ^ y,
        B::Shl => {
            if y >= 64 {
                0
            } else {
                (x << y) & m
            }
        }
        B::Shr => {
            if y >= 64 {
                0
            } else {
                x >> y
            }
        }
        B::Sar => ((sx >> y.min(63)) as u64) & m,
        B::Eq => (x == y) as u64,
        B::Ne => (x != y) as u64,
        B::Lt => (x < y) as u64,
        B::Le => (x <= y) as u64,
        B::SLt => (sx < sy) as u64,
        B::SLe => (sx <= sy) as u64,
        B::Carry => (x.wrapping_add(y) & mask(in_size) < x) as u64,
        B::SCarry => {
            let r = sext(x.wrapping_add(y), in_size);
            ((sx >= 0) == (sy >= 0) && (r >= 0) != (sx >= 0)) as u64
        }
        B::SBorrow => {
            let r = sext(x.wrapping_sub(y), in_size);
            ((sx >= 0) != (sy >= 0) && (r >= 0) != (sx >= 0)) as u64
        }
        B::BoolAnd => ((x != 0) && (y != 0)) as u64,
        B::BoolOr => ((x != 0) || (y != 0)) as u64,
        B::Piece if bits < 64 => ((x << bits) | y) & m,
        _ => return None,
    })
}

pub fn un(op: UnOp, a: Expr, size: u8) -> Expr {
    use UnOp::*;
    let asz = a.size();
    if let Const(v, _) = a {
        match op {
            Neg => return c(v.wrapping_neg(), size),
            Not => return c(!v, size),
            BoolNot => return truth(v == 0),
            ZExt => return c(v, size),
            SExt => return c(sext(v, asz) as u64, size),
            Trunc => return c(v, size),
            PopCount => return c(v.count_ones() as u64, size),
            _ => {}
        }
    }
    match op {
        ZExt | SExt => {
            if asz == size {
                return a;
            }
            if asz > size {
                return un(Trunc, a, size);
            }
            if let Un(inner, x, _) = &a {
                if *inner == op || (*inner == ZExt && op == SExt) {
                    return un(*inner, (**x).clone(), size);
                }
            }
            if a.is_bool() && op == ZExt {
                // booleans widen implicitly
                return Un(ZExt, Box::new(a), size);
            }
        }
        Trunc => {
            if asz == size {
                return a;
            }
            if asz < size {
                return un(ZExt, a, size);
            }
            match &a {
                Un(ZExt | SExt, x, _) => {
                    let xs = x.size();
                    if xs == size {
                        return (**x).clone();
                    }
                    if xs > size {
                        return un(Trunc, (**x).clone(), size);
                    }
                    return un(ZExt, (**x).clone(), size);
                }
                Un(Trunc, x, _) => return un(Trunc, (**x).clone(), size),
                Bin(o @ (B::Add | B::Sub | B::Mul | B::And | B::Or | B::Xor), x, y, _) => {
                    return bin(*o, un(Trunc, (**x).clone(), size), un(Trunc, (**y).clone(), size), size);
                }
                Bin(B::Shl, x, y, _) => {
                    return bin(B::Shl, un(Trunc, (**x).clone(), size), (**y).clone(), size);
                }
                Un(o @ (Neg | Not), x, _) => return un(*o, un(Trunc, (**x).clone(), size), size),
                Bin(o @ (B::SDiv | B::Div | B::SRem | B::Rem), x, y, _) => {
                    // trunc(sext(a) / sext(b)) -> a / b
                    if let (Un(e1, xa, _), Un(e2, ya, _)) = (&**x, &**y) {
                        if xa.size() == size && (*e1 == SExt || *e1 == ZExt) && (*e2 == SExt || *e2 == ZExt) {
                            let ya = un(Trunc, (**ya).clone(), size);
                            return bin(*o, (**xa).clone(), ya, size);
                        }
                    }
                }
                Bin(B::Shr, ..) if magic_parts(&Un(Trunc, Box::new(a.clone()), size)).map(|p| !p.3).unwrap_or(false) => {
                    let (x, m, sh, _, _) = magic_parts(&Un(Trunc, Box::new(a.clone()), size)).unwrap();
                    if let Some(d) = magic_divisor(m, sh) {
                        return bin(B::Div, x, c(d, size), size);
                    }
                    return Un(Trunc, Box::new(a), size);
                }
                Bin(B::Shr | B::Sar, x, y, _) => {
                    // trunc(zext(v) >> k) where k >= bits(v) -> 0 / sign
                    if let (Un(ZExt, inner, _), Some(k)) = (&**x, y.konst()) {
                        if k >= inner.size() as u64 * 8 {
                            return c(0, size);
                        }
                    }
                }
                Ternary(cond, x, y, _) => {
                    return Ternary(
                        cond.clone(),
                        Box::new(un(Trunc, (**x).clone(), size)),
                        Box::new(un(Trunc, (**y).clone(), size)),
                        size,
                    )
                }
                _ => {}
            }
        }
        BoolNot => match a {
            Un(BoolNot, x, _) => return *x,
            Bin(o, x, y, s) => {
                let inv = match o {
                    B::Eq => Some((B::Ne, false)),
                    B::Ne => Some((B::Eq, false)),
                    B::Lt => Some((B::Le, true)),
                    B::Le => Some((B::Lt, true)),
                    B::SLt => Some((B::SLe, true)),
                    B::SLe => Some((B::SLt, true)),
                    B::FEq => Some((B::FNe, false)),
                    B::FNe => Some((B::FEq, false)),
                    B::FLt => Some((B::FLe, true)),
                    B::FLe => Some((B::FLt, true)),
                    _ => None,
                };
                if let Some((n, swap)) = inv {
                    return if swap { bin(n, *y, *x, s) } else { bin(n, *x, *y, s) };
                }
                if o == B::BoolAnd || o == B::BoolOr {
                    // De Morgan only when it simplifies both sides into comparisons
                    let nx = un(BoolNot, (*x).clone(), 1);
                    let ny = un(BoolNot, (*y).clone(), 1);
                    if !matches!(nx, Un(BoolNot, ..)) && !matches!(ny, Un(BoolNot, ..)) {
                        return bin(if o == B::BoolAnd { B::BoolOr } else { B::BoolAnd }, nx, ny, 1);
                    }
                }
                return Un(BoolNot, Box::new(Bin(o, x, y, s)), 1);
            }
            other => return Un(BoolNot, Box::new(other), 1),
        },
        Neg => {
            if let Un(Neg, x, _) = a {
                return *x;
            }
        }
        Not => {
            if let Un(Not, x, _) = a {
                return *x;
            }
        }
        _ => {}
    }
    Un(op, Box::new(a), size)
}

pub fn bin(op: BinOp, a: Expr, b: Expr, size: u8) -> Expr {
    let asz = a.size();
    // Constant folding.
    if let (Const(x, _), Const(y, _)) = (&a, &b) {
        if let Some(v) = fold_bin(op, *x, *y, size, asz) {
            return c(v, if op.is_compare() { 1 } else { size });
        }
    }
    // Canonical: constants on the right for commutative ops.
    if op.commutative() && matches!(a, Const(..)) && !matches!(b, Const(..)) {
        return bin(op, b, a, size);
    }
    let bk = b.konst();
    match op {
        B::Add => {
            if bk == Some(0) {
                return a;
            }
            if let (StackAddr(o, ps), Some(k)) = (&a, bk) {
                return StackAddr(o.wrapping_add(sext(k, size)), *ps);
            }
            if let (StackAddr(o, ps), Const(..)) = (&b, &a) {
                return StackAddr(o.wrapping_add(sext(a.konst().unwrap(), size)), *ps);
            }
            if let (Bin(B::Add, x, y, _), Some(k2)) = (&a, bk) {
                if let Some(k1) = y.konst() {
                    return bin(B::Add, (**x).clone(), c(k1.wrapping_add(k2), size), size);
                }
            }
            if let Un(UnOp::Neg, y, _) = &b {
                return bin(B::Sub, a.clone(), (**y).clone(), size);
            }
            // x + x*k -> x*(k+1);  (x << k) + x -> x*(2^k+1)
            for (p, q) in [(&a, &b), (&b, &a)] {
                match q {
                    Bin(B::Mul, x, k, _) if **x == *p => {
                        if let Some(k) = k.konst() {
                            return bin(B::Mul, p.clone(), c(k.wrapping_add(1), size), size);
                        }
                    }
                    Bin(B::Shl, x, k, _) if **x == *p => {
                        if let Some(k) = k.konst().filter(|k| *k < 32) {
                            return bin(B::Mul, p.clone(), c((1u64 << k) + 1, size), size);
                        }
                    }
                    _ => {}
                }
            }
            if a == b && !matches!(a, Const(..)) {
                return bin(B::Mul, a.clone(), c(2, size), size);
            }
            // signed magic division:  hi(x*m) + (x*m >>> 63)  ->  x / d
            for (p, q) in [(&a, &b), (&b, &a)] {
                if let Some((x, m, sh, true, mul)) = magic_parts(p) {
                    if let Un(UnOp::Trunc, sign, _) = q {
                        if let Bin(B::Shr, m2, k, _) = &**sign {
                            if **m2 == mul && k.konst() == Some(mul.size() as u64 * 8 - 1) {
                                if let Some(d) = magic_divisor(m, sh) {
                                    return bin(B::SDiv, x, c(d, size), size);
                                }
                            }
                        }
                    }
                }
            }
        }
        B::Sub => {
            if a == b {
                return c(0, size);
            }
            if let Some(k) = bk {
                if let StackAddr(o, ps) = &a {
                    return StackAddr(o.wrapping_sub(sext(k, size)), *ps);
                }
                return bin(B::Add, a, c(k.wrapping_neg(), size), size);
            }
            if let (StackAddr(x, _), StackAddr(y, _)) = (&a, &b) {
                return c((x - y) as u64, size);
            }
            // 32-bit signed magic division:  hi(x*m) - (x >> 31)  ->  x / d
            if let Some((x, m, sh, true, _)) = magic_parts(&a) {
                if let Bin(B::Sar, x2, k, _) = &b {
                    if **x2 == x && k.konst() == Some(x.size() as u64 * 8 - 1) {
                        if let Some(d) = magic_divisor(m, sh) {
                            return bin(B::SDiv, x, c(d, size), size);
                        }
                    }
                }
            }
            // x - (x / d) * d  ->  x % d
            if let Bin(B::Mul, q, d, _) = &b {
                if let Bin(o @ (B::SDiv | B::Div), x, d2, _) = &**q {
                    if **x == a && d == d2 {
                        let r = if *o == B::SDiv { B::SRem } else { B::Rem };
                        return bin(r, a.clone(), (**d).clone(), size);
                    }
                }
            }
        }
        B::Mul => {
            if bk == Some(1) {
                return a;
            }
            if bk == Some(0) {
                return c(0, size);
            }
            if let (Bin(B::Mul, x, y, _), Some(k2)) = (&a, bk) {
                if let Some(k1) = y.konst() {
                    return bin(B::Mul, (**x).clone(), c(k1.wrapping_mul(k2), size), size);
                }
            }
        }
        B::And => {
            if bk == Some(0) {
                return c(0, size);
            }
            if bk == Some(mask(size)) || a == b {
                return a;
            }
            if let (StackAddr(o, ps), Some(k)) = (&a, bk) {
                // stack alignment: treat entry SP as aligned
                return StackAddr(o & sext(k, size), *ps);
            }
            if let (Un(UnOp::ZExt, x, _), Some(k)) = (&a, bk) {
                if k == mask(x.size()) {
                    return a;
                }
            }
            if a.is_bool() && bk == Some(1) {
                return a;
            }
        }
        B::Or => {
            if bk == Some(0) || a == b {
                return a;
            }
        }
        B::Xor => {
            if bk == Some(0) {
                return a;
            }
            if a == b {
                return c(0, size);
            }
            if bk == Some(mask(size)) {
                return un(UnOp::Not, a, size);
            }
        }
        B::Shl | B::Shr | B::Sar => {
            if bk == Some(0) {
                return a;
            }
        }
        B::Eq | B::Ne => {
            let is_eq = op == B::Eq;
            if a == b {
                return truth(is_eq);
            }
            // (x + k1) == k2  ->  x == k2 - k1
            if let (Bin(B::Add, x, y, s), Some(k2)) = (&a, bk) {
                if let Some(k1) = y.konst() {
                    return bin(op, (**x).clone(), c(k2.wrapping_sub(k1), *s), 1);
                }
            }
            // (a - b) == 0 -> a == b
            if let (Bin(B::Sub, x, y, _), Some(0)) = (&a, bk) {
                return bin(op, (**x).clone(), (**y).clone(), 1);
            }
            // boolean vs constant
            if a.is_bool() {
                if let Some(k) = bk {
                    let want_true = (k != 0) == is_eq;
                    return if want_true { a } else { un(UnOp::BoolNot, a, 1) };
                }
            }
            // SF ==/!= OF after a subtraction:  signed less-than.
            if let (Bin(B::SLt, res, z, _), Bin(B::SBorrow, x, y, _)) = (&a, &b) {
                if z.konst() == Some(0) && is_sub_of(res, x, y) {
                    return if is_eq { bin(B::SLe, (**y).clone(), (**x).clone(), 1) } else { bin(B::SLt, (**x).clone(), (**y).clone(), 1) };
                }
            }
            if let (Bin(B::SBorrow, x, y, _), Bin(B::SLt, res, z, _)) = (&a, &b) {
                if z.konst() == Some(0) && is_sub_of(res, x, y) {
                    return if is_eq { bin(B::SLe, (**y).clone(), (**x).clone(), 1) } else { bin(B::SLt, (**x).clone(), (**y).clone(), 1) };
                }
            }
            // SF ==/!= OF after an addition (x + y < 0 vs scarry)  ->  x < -y
            if let (Bin(B::SLt, res, z, _), Bin(B::SCarry, x, y, _)) = (&a, &b) {
                if z.konst() == Some(0) {
                    if let Bin(B::Add, rx, ry, _) = &**res {
                        if rx == x && ry == y {
                            let ny = un(UnOp::Neg, (**y).clone(), y.size());
                            return if is_eq { bin(B::SLe, ny, (**x).clone(), 1) } else { bin(B::SLt, (**x).clone(), ny, 1) };
                        }
                    }
                }
            }
        }
        B::Lt => {
            if bk == Some(0) {
                return truth(false);
            }
            if a.konst() == Some(0) {
                return bin(B::Ne, b, c(0, asz), 1);
            }
        }
        B::Le => {
            if a.konst() == Some(0) {
                return truth(true);
            }
            if bk == Some(0) {
                return bin(B::Eq, a, b, 1);
            }
        }
        B::SLt | B::SLe => {
            // (a - b) < 0 stays; nothing else
        }
        B::BoolAnd | B::BoolOr => {
            let is_and = op == B::BoolAnd;
            for (x, y) in [(&a, &b), (&b, &a)] {
                if let Some(k) = y.konst() {
                    return if (k != 0) == is_and { x.clone() } else { truth(!is_and) };
                }
            }
            if a == b {
                return a;
            }
            // Combine comparisons of the same operands.
            for (x, y) in [(&a, &b), (&b, &a)] {
                if is_and {
                    // a != b && b <= a  ->  b < a      (also signed / float)
                    if let Some(ne) = eq_pair(x, B::Ne).or_else(|| eq_pair(x, B::FNe)) {
                        for (le, lt) in [(B::Le, B::Lt), (B::SLe, B::SLt), (B::FLe, B::FLt)] {
                            if let Some((p, q)) = eq_pair(y, le) {
                                if same_pair(ne, p, q) {
                                    return bin(lt, p.clone(), q.clone(), 1);
                                }
                            }
                        }
                    }
                } else {
                    // a < b || a == b  ->  a <= b
                    if let Some(eq) = eq_pair(x, B::Eq).or_else(|| eq_pair(x, B::FEq)) {
                        for (lt, le) in [(B::Lt, B::Le), (B::SLt, B::SLe), (B::FLt, B::FLe)] {
                            if let Some((p, q)) = eq_pair(y, lt) {
                                if same_pair(eq, p, q) {
                                    return bin(le, p.clone(), q.clone(), 1);
                                }
                            }
                        }
                    }
                }
            }
        }
        B::Piece => {
            let lo_sz = b.size();
            // (x >> (bits-1)) : x   ->  sext(x)
            if let Bin(B::Sar, x, k, _) = &a {
                if **x == b && k.konst() == Some(lo_sz as u64 * 8 - 1) {
                    return un(UnOp::SExt, b, size);
                }
            }
            if a.konst() == Some(0) {
                return un(UnOp::ZExt, b, size);
            }
        }
        _ => {}
    }
    let rsize = if op.is_compare() { 1 } else { size };
    Bin(op, Box::new(a), Box::new(b), rsize)
}

pub fn ternary(cond: Expr, a: Expr, b: Expr) -> Expr {
    if let Some(k) = cond.konst() {
        return if k != 0 { a } else { b };
    }
    if a == b {
        return a;
    }
    let s = a.size().max(b.size());
    Ternary(Box::new(cond), Box::new(a), Box::new(b), s)
}

/// SubPiece: take `size` bytes starting at byte `off`.
pub fn subpiece(a: Expr, off: u64, size: u8) -> Expr {
    if off == 0 {
        return un(UnOp::Trunc, a, size);
    }
    let asz = a.size();
    let shifted = bin(B::Shr, a, c(off * 8, asz), asz);
    un(UnOp::Trunc, shifted, size)
}

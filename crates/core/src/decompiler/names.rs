//! Names that say what a value is, taken from the library call it came from.

use super::{Decompiler, Expr, Stmt};
use crate::analysis::Analysis;
use crate::memory::Addr;
use crate::program::Program;
use std::collections::{BTreeMap, HashMap};

/// Calls whose result, or an argument, is worth naming after.
const APIS: &[(&str, &str)] = &[
    ("LoadLibrary", "hModule"),
    ("GetModuleHandle", "hModule"),
    ("GetProcAddress", "pfn"),
    ("CreateFile", "hFile"),
    ("fopen", "fp"),
    ("malloc", "pMem"),
    ("calloc", "pMem"),
    ("realloc", "pMem"),
    ("HeapAlloc", "pMem"),
    ("VirtualAlloc", "pMem"),
    ("LocalAlloc", "pMem"),
    ("GlobalAlloc", "pMem"),
    ("strlen", "len"),
    ("wcslen", "len"),
    ("GetProcessHeap", "hHeap"),
    ("GetStdHandle", "hStd"),
    ("CreateThread", "hThread"),
    ("CreateMutex", "hMutex"),
    ("CreateEvent", "hEvent"),
    ("CreateWindowEx", "hWnd"),
    ("FindWindow", "hWnd"),
    ("GetCommandLine", "cmdLine"),
    ("getenv", "envValue"),
    ("GetLastError", "lastError"),
    ("GetTickCount", "ticks"),
];

fn api(callee: &str) -> Option<(&'static str, &'static str)> {
    let n = callee.trim_start_matches("__imp_").trim_start_matches('_');
    let n = n.split('@').next().unwrap_or(n);
    APIS.iter().copied().find(|(a, _)| {
        // the ANSI, wide and extended forms are the same function
        n.strip_prefix(a).is_some_and(|rest| matches!(rest, "" | "A" | "W" | "ExA" | "ExW" | "Ex" | "64"))
    })
}

/// A short string constant in the program, narrow or wide.
fn string_at(prog: &Program, e: &Expr) -> Option<String> {
    let Expr::Const(a, _) = e else { return None };
    let step = if prog.memory.read_u8(a.checked_add(1)?) == Some(0) { 2 } else { 1 };
    let mut s = String::new();
    for i in 0..80 {
        match prog.memory.read_u8(a + i * step)? {
            0 => break,
            c if (32..127).contains(&c) => s.push(c as char),
            _ => return None,
        }
    }
    (!s.is_empty()).then_some(s)
}

fn word(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect()
}

/// What to call the result of `callee(args)`.
pub(crate) fn result_name(prog: &Program, callee: &str, args: &[Expr]) -> Option<String> {
    let (api, plain) = api(callee)?;
    match api {
        "LoadLibrary" | "GetModuleHandle" => {
            if let Some(s) = args.first().and_then(|a| string_at(prog, a)) {
                let file = s.rsplit(['\\', '/']).next().unwrap_or(&s).to_ascii_lowercase();
                let stem = file.strip_suffix(".dll").unwrap_or(&file);
                return Some(format!("h_{}", word(stem)));
            }
        }
        "GetProcAddress" => {
            if let Some(s) = args.get(1).and_then(|a| string_at(prog, a)) {
                return Some(format!("pfn_{}", word(&s)));
            }
        }
        _ => {}
    }
    Some(plain.to_string())
}

/// The call a statement makes into a variable: (destination, callee, arguments).
pub(crate) fn call_into(s: &Stmt) -> Option<(&str, &str, &[Expr])> {
    match s {
        Stmt::Call(Some(Expr::Var(d, _)), Expr::Var(f, _), a) => Some((d, f, a)),
        Stmt::Assign(Expr::Var(d, _), Expr::Call(f, a, _)) => Some((d, f, a)),
        _ => None,
    }
}

/// Global variables that keep the result of such a call, and their names.
pub(crate) fn globals(prog: &Program, an: &Analysis) -> BTreeMap<Addr, String> {
    let dec = Decompiler::new(prog, an);
    let is_api = |to: Addr| {
        // the call goes to the import, to its thunk or through its table slot
        let import = prog.import_at(to).or_else(|| prog.import_at(prog.read_ptr(to)?));
        import.is_some_and(|i| api(&i.name).is_some()) || an.functions.get(&to).is_some_and(|f| api(&f.name).is_some())
    };
    let calls_one = |from: &Addr| an.xrefs_from.get(from).into_iter().flatten().any(|x| is_api(x.to));
    // address -> name, or nothing where the stores disagree
    let mut found: BTreeMap<Addr, Option<String>> = BTreeMap::new();
    for f in an.functions.values() {
        if f.thunk.is_some() || !f.blocks.values().any(|b| b.insns.iter().any(calls_one)) {
            continue;
        }
        let Some(ir) = dec.build_ir(f, 0) else { continue };
        let mut held: HashMap<String, String> = HashMap::new();
        for line in ir.order.iter().filter_map(|b| ir.blocks.get(b)).flat_map(|b| &b.stmts) {
            let (dest, name) = match (call_into(&line.stmt), &line.stmt) {
                (Some((d, f, a)), _) => (d, result_name(prog, f, a)),
                (None, Stmt::Assign(Expr::Var(d, _), Expr::Var(v, _))) => (d.as_str(), held.get(v).cloned()),
                _ => continue,
            };
            let Some(name) = name else {
                held.remove(dest);
                continue;
            };
            if !ir.globals.contains(dest) {
                held.insert(dest.to_string(), name);
                continue;
            }
            let Some(a) = crate::patch::resolve_name(prog, an, dest) else { continue };
            if prog.symbols.name_at(a).is_some() || matches!(name.as_str(), "len" | "lastError" | "ticks") {
                continue;
            }
            let e = found.entry(a).or_insert_with(|| Some(name.clone()));
            if e.as_deref() != Some(name.as_str()) {
                *e = None;
            }
        }
    }
    let mut taken: HashMap<String, usize> = HashMap::new();
    found
        .into_iter()
        .filter_map(|(a, n)| {
            let n = format!("g_{}", n?);
            let k = taken.entry(n.clone()).or_default();
            *k += 1;
            Some((a, if *k == 1 { n } else { format!("{}_{}", n, k) }))
        })
        .collect()
}

//! Dynamic analyzers on the built-in debugger: which code a run executes, and
//! which library functions it calls with what. Both really run the program.

use crate::live::{self, Cmd, Event};
use rghidra::analysis::Analysis;
use rghidra::program::{Format, Program};
use rghidra::Addr;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Calls logged from one place before it is no longer watched.
const PER_SITE: u64 = 200;
const MAX_CALLS: usize = 5000;
/// Functions whose first argument is a buffer they fill: its contents before
/// the call are leftovers, so only the address is shown.
const FILLS_FIRST: &[&str] = &["strcpy", "strncpy", "wcscpy", "wcsncpy", "lstrcpyA", "lstrcpyW", "sprintf", "snprintf", "swprintf", "memcpy", "memmove", "memset", "gets", "fgets"];

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Coverage,
    Calls,
}

#[derive(Clone, Copy, PartialEq)]
enum ArgKind {
    Number,
    Text,
    Wide,
    Unknown,
}

struct Site {
    callee: String,
    caller: String,
    args: Vec<ArgKind>,
}

/// Everything a run needs, so it can go to another thread.
pub struct Plan {
    kind: Kind,
    config: live::Config,
    sites: BTreeMap<Addr, Site>,
    /// Coverage: block start -> instructions of the block and function entry.
    blocks: BTreeMap<Addr, (Vec<Addr>, Addr)>,
    functions: BTreeMap<Addr, String>,
}

pub struct Call {
    pub site: Addr,
    pub text: String,
}

#[derive(Default)]
pub struct Report {
    pub kind: Option<Kind>,
    /// Instructions of the blocks that ran.
    pub covered: BTreeSet<Addr>,
    /// Per function: entry, name, blocks run, blocks in all.
    pub functions: Vec<(Addr, String, usize, usize)>,
    pub calls: Vec<Call>,
    /// How the run ended.
    pub ending: String,
}

impl Report {
    pub fn summary(&self) -> String {
        match self.kind {
            Some(Kind::Coverage) => {
                let run: usize = self.functions.iter().map(|f| f.2).sum();
                let all: usize = self.functions.iter().map(|f| f.3).sum();
                let used = self.functions.iter().filter(|f| f.2 > 0).count();
                format!("{} of {} blocks ran ({:.0}%), {} of {} functions; {}", run, all, 100.0 * run as f64 / all.max(1) as f64, used, self.functions.len(), self.ending)
            }
            _ => format!("{} library call(s); {}", self.calls.len(), self.ending),
        }
    }
}

pub fn plan(kind: Kind, path: &Path, prog: &Program, an: &Analysis, args: &str) -> Result<Plan, String> {
    if prog.format != Format::Pe || !prog.arch.is_64() || !cfg!(all(windows, target_arch = "x86_64")) {
        return Err("dynamic analysis runs 64-bit Windows programs only".into());
    }
    let functions: BTreeMap<Addr, String> = an.functions.values().map(|f| (f.entry, f.name.clone())).collect();
    let mut sites = BTreeMap::new();
    let mut blocks = BTreeMap::new();
    match kind {
        Kind::Coverage => {
            for f in an.functions.values() {
                for b in f.blocks.values().filter(|b| prog.memory.is_exec(b.start)) {
                    blocks.insert(b.start, (b.insns.clone(), f.entry));
                }
            }
        }
        Kind::Calls => {
            // imports, and library functions linked into the program
            let mut names: BTreeSet<&str> = prog.imports.iter().map(|i| i.name.as_str()).collect();
            names.extend(an.functions.values().filter(|f| f.thunk.is_none() && prog.protos.get(&f.name).is_some()).map(|f| f.name.as_str()));
            for name in names {
                let proto = prog.protos.get(name);
                let mut args = match proto {
                    Some(p) => {
                        let mut kinds: Vec<ArgKind> = p
                            .params
                            .iter()
                            .map(|(_, t)| {
                                let t = prog.types.type_name(t);
                                if t.contains("wchar") && t.contains('*') {
                                    ArgKind::Wide
                                } else if t.contains("char") && t.contains('*') && !t.contains("unsigned") {
                                    ArgKind::Text
                                } else {
                                    ArgKind::Number
                                }
                            })
                            .collect();
                        if p.variadic {
                            kinds.resize(4.max(kinds.len()), ArgKind::Unknown);
                        }
                        kinds.truncate(4);
                        kinds
                    }
                    None => vec![ArgKind::Unknown; 4],
                };
                if let Some(first) = args.first_mut().filter(|_| FILLS_FIRST.contains(&name)) {
                    *first = ArgKind::Number;
                }
                for site in rghidra::analyzers::call_sites(prog, an, name) {
                    let caller = an.function_containing(site).map(|f| f.name.clone()).unwrap_or_default();
                    sites.insert(site, Site { callee: name.to_string(), caller, args: args.clone() });
                }
            }
        }
    }
    let breakpoints: Vec<Addr> = blocks.keys().chain(sites.keys()).copied().collect();
    if breakpoints.is_empty() {
        return Err("there is nothing to watch: no code or no library calls were found".into());
    }
    let config = live::Config { path: path.to_path_buf(), args: args.to_string(), preferred_base: prog.image_base, entry: None, breakpoints };
    Ok(Plan { kind, config, sites, blocks, functions })
}

/// The string at the start of `bytes`, if it looks like one.
fn text_of(bytes: &[u8], wide: bool) -> Option<String> {
    let units: Vec<u32> = if wide { bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]) as u32).collect() } else { bytes.iter().map(|&b| b as u32).collect() };
    let end = units.iter().position(|&c| c == 0);
    let s: String = units[..end.unwrap_or(units.len())].iter().map(|&c| char::from_u32(c).unwrap_or('\u{fffd}')).collect();
    let printable = !s.is_empty() && s.chars().all(|c| !c.is_control() || "\r\n\t".contains(c)) && !s.contains('\u{fffd}');
    printable.then(|| format!("{}{:?}{}", if wide { "L" } else { "" }, s, if end.is_none() { "..." } else { "" }))
}

/// Run the program and watch it, for at most `timeout` or until `cancel`.
pub fn run(plan: Plan, timeout: Duration, cancel: &AtomicBool) -> Result<Report, String> {
    let deadline = Instant::now() + timeout;
    let h = live::start(plan.config.clone());
    let mut report = Report { kind: Some(plan.kind), ..Default::default() };
    let mut hit: BTreeSet<Addr> = BTreeSet::new();
    let mut counts: BTreeMap<Addr, u64> = BTreeMap::new();
    let mut delta = 0u64;
    let mut stopping: Option<&str> = None;
    loop {
        if stopping.is_none() {
            if cancel.load(Ordering::Relaxed) {
                stopping = Some("cancelled");
            } else if Instant::now() > deadline {
                stopping = Some("stopped after the time limit");
            }
            if stopping.is_some() {
                h.send(Cmd::Stop);
            }
        }
        let event = match h.rx.recv_timeout(Duration::from_millis(100)) {
            Ok(e) => e,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(_) => return Err("the debugger stopped unexpectedly".into()),
        };
        match event {
            Event::Started { delta: d, .. } => delta = d,
            Event::Failed(e) => return Err(e),
            Event::Exited(code) => {
                report.ending = match stopping {
                    Some(why) => why.to_string(),
                    None => format!("the program exited with code {}", code),
                };
                break;
            }
            Event::Stopped(s) => {
                if stopping.is_some() {
                    h.send(Cmd::Stop);
                    continue;
                }
                if s.reason.starts_with("unhandled exception") {
                    stopping = Some("the program crashed with an unhandled exception");
                    h.send(Cmd::Stop);
                    continue;
                }
                let at = s.pc.wrapping_sub(delta);
                if s.reason == "breakpoint" {
                    match plan.kind {
                        Kind::Coverage => {
                            hit.insert(at);
                            // once is enough
                            h.send(Cmd::ClearBp(at));
                        }
                        Kind::Calls => {
                            if let Some(site) = plan.sites.get(&at) {
                                let mut args = Vec::new();
                                for (kind, reg) in site.args.iter().zip(["RCX", "RDX", "R8", "R9"]) {
                                    let v = s.reg(reg);
                                    let text = match kind {
                                        ArgKind::Number => None,
                                        _ if v < 0x10000 => None,
                                        k => {
                                            h.send(Cmd::Read(v, 96));
                                            read_reply(&h).and_then(|b| text_of(&b, *k == ArgKind::Wide))
                                        }
                                    };
                                    args.push(text.unwrap_or_else(|| if v < 10 { v.to_string() } else { format!("{:#x}", v) }));
                                }
                                let n = counts.entry(at).or_default();
                                *n += 1;
                                report.calls.push(Call { site: at, text: format!("{}({})  from {}", site.callee, args.join(", "), site.caller) });
                                if *n >= PER_SITE || report.calls.len() >= MAX_CALLS {
                                    h.send(Cmd::ClearBp(at));
                                }
                            }
                        }
                    }
                }
                h.send(Cmd::Continue);
            }
            _ => {}
        }
    }
    if plan.kind == Kind::Coverage {
        let mut per: BTreeMap<Addr, (usize, usize)> = BTreeMap::new();
        for (start, (insns, func)) in &plan.blocks {
            let e = per.entry(*func).or_default();
            e.1 += 1;
            if hit.contains(start) {
                e.0 += 1;
                report.covered.extend(insns.iter().copied());
            }
        }
        report.functions = per.into_iter().map(|(a, (run, all))| (a, plan.functions.get(&a).cloned().unwrap_or_default(), run, all)).collect();
    }
    Ok(report)
}

fn read_reply(h: &live::Handle) -> Option<Vec<u8>> {
    loop {
        match h.rx.recv_timeout(Duration::from_secs(5)).ok()? {
            Event::Memory(_, _, bytes) => return Some(bytes),
            Event::Exited(_) | Event::Failed(_) => return None,
            _ => {}
        }
    }
}

#[cfg(all(test, windows, target_arch = "x86_64"))]
mod tests {
    use super::*;

    fn traced(kind: Kind) -> (Report, Analysis) {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/bin/test_pdb_pe64.exe");
        let prog = rghidra::loader::load_file(&path, &Default::default()).unwrap();
        let an = Analysis::run(&prog);
        let plan = plan(kind, &path, &prog, &an, "").unwrap();
        (run(plan, Duration::from_secs(60), &AtomicBool::new(false)).unwrap(), an)
    }

    #[test]
    fn coverage_of_a_real_run() {
        let (r, an) = traced(Kind::Coverage);
        assert!(r.ending.contains("exited"), "{}", r.ending);
        for name in ["main", "fill", "make_node", "sum_list"] {
            let f = r.functions.iter().find(|f| f.1 == name).unwrap();
            assert!(f.2 > 0, "{} did not run", name);
            assert!(r.covered.contains(&an.functions[&f.0].entry));
        }
        assert!(r.functions.iter().any(|f| f.2 == 0), "not everything runs");
    }

    #[test]
    fn library_calls_of_a_real_run() {
        let (r, _) = traced(Kind::Calls);
        let calls: Vec<&str> = r.calls.iter().map(|c| c.text.as_str()).collect();
        assert!(calls.iter().any(|c| c.starts_with("strcpy(0x") && c.contains("test_pdb_pe64") && c.contains("make_node")), "{:#?}", calls);
    }
}

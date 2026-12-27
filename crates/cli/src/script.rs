//! Scripting with Rhai: the program, its analysis and the decompiler as
//! functions of a small language. Scripts cannot touch files, except that
//! `save` writes the patched program to a file that does not exist yet.

use crate::Session;
use rhai::{Array, Blob, Dynamic, Engine, EvalAltResult, Map};
use rghidra::decompiler::Decompiler;
use rghidra::Addr;
use std::cell::RefCell;
use std::rc::Rc;

type Res<T> = Result<T, Box<EvalAltResult>>;
type Host = Rc<RefCell<Session>>;

pub struct Outcome {
    pub output: String,
    pub error: Option<String>,
    /// The script renamed, commented or patched something.
    pub changed: bool,
}

fn fail<T>(m: impl Into<String>) -> Res<T> {
    Err(m.into().into())
}

/// An address given as a number or as a name.
fn address(s: &Session, v: &Dynamic) -> Res<Addr> {
    if let Ok(n) = v.as_int() {
        return Ok(n as Addr);
    }
    let text = v.to_string();
    match s.resolve(&text) {
        Some(a) => Ok(a),
        None => fail(format!("unknown address or name: {}", text)),
    }
}

fn function(s: &Session, v: &Dynamic) -> Res<Addr> {
    let a = address(s, v)?;
    if s.an.functions.contains_key(&a) {
        return Ok(a);
    }
    match s.an.function_containing(a) {
        Some(f) => Ok(f.entry),
        None => fail(format!("no function at {:#x}", a)),
    }
}

fn map<const N: usize>(fields: [(&str, Dynamic); N]) -> Dynamic {
    Dynamic::from_map(fields.into_iter().map(|(k, v)| (k.into(), v)).collect::<Map>())
}

fn int(a: u64) -> Dynamic {
    Dynamic::from_int(a as i64)
}

fn text(s: impl Into<String>) -> Dynamic {
    Dynamic::from(s.into())
}

fn list<T: Into<Dynamic>>(items: impl IntoIterator<Item = T>) -> Dynamic {
    Dynamic::from_array(items.into_iter().map(Into::into).collect::<Array>())
}

fn instruction(s: &Session, a: Addr) -> Option<Dynamic> {
    let i = rghidra::arch::x86::decode(s.prog.memory.bytes_from(a), a, s.prog.arch.is_64())?;
    Some(map([("addr", int(a)), ("len", int(i.len as u64)), ("mnemonic", text(i.mnemonic())), ("text", text(i.format(&|t| s.name(t))))]))
}

/// Write bytes into the program and remember them in the project.
fn patch(s: &mut Session, a: Addr, bytes: &[u8]) -> Res<i64> {
    if !s.prog.memory.write(a, bytes) {
        return fail(format!("no initialized bytes at {:#x}", a));
    }
    s.project.set_patch(a, bytes);
    Ok(bytes.len() as i64)
}

fn register(engine: &mut Engine, host: &Host, changed: &Rc<RefCell<bool>>) {
    macro_rules! def {
        ($name:literal, |$s:ident $(, $arg:ident : $ty:ty)*| $(-> $ret:ty)? $body:block) => {
            def!(@ $name, $s, ($($arg : $ty),*), ($(-> $ret)?), $body)
        };
        ($name:literal, |$s:ident $(, $arg:ident : $ty:ty)*| $body:expr) => {
            def!(@ $name, $s, ($($arg : $ty),*), (), $body)
        };
        (@ $name:literal, $s:ident, ($($arg:ident : $ty:ty),*), ($($ret:tt)*), $body:expr) => {{
            let h = host.clone();
            engine.register_fn($name, move |$($arg: $ty),*| $($ret)* {
                let $s = h.borrow();
                $body
            });
        }};
    }
    macro_rules! edit {
        ($name:literal, |$s:ident $(, $arg:ident : $ty:ty)*| -> $ret:ty $body:block) => {{
            let (h, c) = (host.clone(), changed.clone());
            engine.register_fn($name, move |$($arg: $ty),*| -> $ret {
                let mut guard = h.borrow_mut();
                let $s: &mut Session = &mut guard;
                *c.borrow_mut() = true;
                $body
            });
        }};
    }

    engine.register_fn("hex", |n: i64| format!("{:x}", n as u64));
    def!("info", |s| map([
        ("name", text(s.prog.name.clone())),
        ("format", text(s.prog.format.name())),
        ("bits", int(if s.prog.arch.is_64() { 64 } else { 32 })),
        ("entry", int(s.prog.entry.unwrap_or(0))),
        ("image_base", int(s.prog.image_base)),
    ]));
    def!("functions", |s| list(s.an.functions.values().map(|f| {
        let size: u64 = f.blocks.values().flat_map(|b| b.insns.iter()).filter_map(|a| s.an.insns.get(a)).map(|i| i.len as u64).sum();
        map([("name", text(f.name.clone())), ("addr", int(f.entry)), ("size", int(size))])
    })));
    def!("classes", |s| list(s.prog.classes.iter().map(|c| {
        let tables = c.vtables.iter().map(|t| {
            map([("addr", int(t.addr)), ("offset", int(t.offset)), ("methods", list(t.methods.iter().map(|&m| m as i64)))])
        });
        map([("name", text(c.name.clone())), ("bases", list(c.bases.clone())), ("vtables", list(tables))])
    })));
    def!("strings", |s| list(s.an.strings.values().map(|x| map([("addr", int(x.addr)), ("value", text(x.value.clone()))]))));
    def!("imports", |s| list(s.prog.imports.iter().map(|i| {
        map([("name", text(i.name.clone())), ("library", text(i.library.clone())), ("addr", int(i.ext_addr))])
    })));
    def!("addr", |s, name: &str| match s.resolve(name) {
        Some(a) => Ok(a as i64),
        None => fail(format!("unknown name: {}", name)),
    });
    def!("name", |s, a: i64| s.name(a as u64).unwrap_or_default());
    def!("decompile", |s, f: Dynamic| -> Res<String> {
        let entry = function(&s, &f)?;
        Decompiler::new(&s.prog, &s.an).decompile(entry).or_else(|e| fail(e.0))
    });
    def!("disasm", |s, a: Dynamic| -> Res<Dynamic> {
        let a = address(&s, &a)?;
        instruction(&s, a).map_or_else(|| fail(format!("no instruction at {:#x}", a)), Ok)
    });
    def!("instructions", |s, f: Dynamic| -> Res<Dynamic> {
        let entry = function(&s, &f)?;
        let mut at: Vec<Addr> = s.an.functions[&entry].blocks.values().flat_map(|b| b.insns.iter().copied()).collect();
        at.sort_unstable();
        Ok(list(at.into_iter().filter_map(|a| instruction(&s, a))))
    });
    def!("xrefs_to", |s, a: Dynamic| -> Res<Dynamic> {
        let a = address(&s, &a)?;
        Ok(list(s.an.xrefs_to.get(&a).into_iter().flatten().map(|x| map([("from", int(x.from)), ("kind", text(format!("{:?}", x.kind)))]))))
    });
    def!("read", |s, a: i64, n: i64| -> Res<Blob> {
        match s.prog.memory.read_bytes(a as u64, n.clamp(0, 1 << 20) as usize) {
            Some(b) => Ok(b),
            None => fail(format!("cannot read {:#x}", a)),
        }
    });
    def!("search", |s, pattern: &str| -> Res<Dynamic> {
        let p = crate::native::parse_pattern(pattern).or_else(|e| fail(e))?;
        Ok(list(s.prog.memory.search(&p).into_iter().take(10_000).map(|a| a as i64)))
    });

    def!("analyze", |s| -> Res<Dynamic> {
        let found = s.findings(None).or_else(|e| fail(e))?;
        Ok(list(found.into_iter().map(|f| {
            map([("analyzer", text(f.analyzer)), ("severity", text(f.severity.name())), ("addr", int(f.addr.unwrap_or(0))), ("text", text(f.text))])
        })))
    });

    edit!("rename", |s, a: Dynamic, name: &str| -> Res<()> {
        let a = address(s, &a)?;
        if name.is_empty() || name.contains(char::is_whitespace) {
            return fail("a name is one word");
        }
        s.project.rename(a, name);
        let kind = s.prog.symbols.primary(a).map(|x| x.kind).unwrap_or(rghidra::program::SymbolKind::Label);
        s.prog.symbols.rename(a, name, kind);
        if let Some(f) = s.an.functions.get_mut(&a) {
            f.name = name.to_string();
        }
        Ok(())
    });
    edit!("comment", |s, a: Dynamic, c: &str| -> Res<()> {
        let a = address(s, &a)?;
        s.project.comment(a, c);
        Ok(())
    });
    edit!("patch", |s, a: Dynamic, bytes: Blob| -> Res<i64> {
        let a = address(s, &a)?;
        patch(s, a, &bytes)
    });
    edit!("hook", |s, a: Dynamic, code: &str| -> Res<i64> {
        let a = address(s, &a)?;
        Ok(s.hook(a, code).or_else(|e| fail(e))?.cave as i64)
    });
    edit!("redirect", |s, name: &str, code: &str| -> Res<i64> {
        Ok(s.redirect(name, code).or_else(|e| fail(e))?.cave as i64)
    });
    edit!("reimport", |s, name: &str, dll: &str| -> Res<()> {
        s.reimport(name, dll, None).or_else(|e| fail(e))?;
        Ok(())
    });
    edit!("asm", |s, a: Dynamic, code: &str| -> Res<i64> {
        let a = address(s, &a)?;
        let bytes = rghidra::patch::assemble(&s.prog, &s.an, a, code).or_else(|e| fail(e))?;
        patch(s, a, &bytes)
    });
    def!("save", |s, path: &str| -> Res<()> { s.export_patched(std::path::Path::new(path)).or_else(|e| fail(e)) });
}

/// Run `source`. `limit` bounds the number of operations (0: none).
pub fn run(session: &mut Session, source: &str, args: &[String], limit: u64) -> Outcome {
    let host: Host = Rc::new(RefCell::new(std::mem::replace(session, Session::empty())));
    let changed = Rc::new(RefCell::new(false));
    let output = Rc::new(RefCell::new(String::new()));
    let error = {
        let mut engine = Engine::new();
        // no `import` from the file system
        engine.set_module_resolver(rhai::module_resolvers::DummyModuleResolver::new());
        engine.set_max_operations(limit);
        let out = output.clone();
        engine.on_print(move |s| {
            let mut o = out.borrow_mut();
            // a runaway loop must not exhaust memory
            if o.len() < 1 << 22 {
                o.push_str(s);
                o.push('\n');
            }
        });
        let out = output.clone();
        engine.on_debug(move |s, _, pos| out.borrow_mut().push_str(&format!("[{:?}] {}\n", pos, s)));
        register(&mut engine, &host, &changed);
        let mut scope = rhai::Scope::new();
        scope.push_constant("ARGS", args.iter().map(|a| Dynamic::from(a.clone())).collect::<Array>());
        engine.run_with_scope(&mut scope, source).err().map(|e| e.to_string())
    };
    // the engine, and with it every other handle, is gone
    *session = Rc::try_unwrap(host).ok().expect("script handles outlived the engine").into_inner();
    let output = output.borrow().clone();
    let changed = *changed.borrow();
    Outcome { output, error, changed }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> Session {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/bin/test_cpp_msvc64.exe");
        Session::open(&path, Default::default(), None, false).unwrap()
    }

    #[test]
    fn scripts_query_and_change_the_program() {
        let mut s = session();
        let out = run(
            &mut s,
            r#"
            print(info().bits);
            let rect = classes().filter(|c| c.name == "geo::Rect")[0];
            print(rect.bases[0]);
            let area = rect.vtables[0].methods[0];
            rename(area, "rect_area");
            print(name(area));
            print(decompile("rect_area").contains("rect_area"));
            asm(area, "xor eax, eax; ret");
            print(disasm(area).mnemonic);
            print(ARGS[0]);
            "#,
            &["hello".into()],
            1_000_000,
        );
        assert_eq!(out.error, None);
        assert_eq!(out.output, "64\ngeo::Shape\nrect_area\ntrue\nXOR\nhello\n");
        assert!(out.changed);
        assert!(!s.project.patches.is_empty());
    }

    #[test]
    fn errors_and_runaway_scripts_are_reported() {
        let mut s = session();
        assert!(run(&mut s, "decompile(\"nothing\")", &[], 0).error.unwrap().contains("unknown address"));
        assert!(run(&mut s, "loop { }", &[], 10_000).error.is_some());
        assert!(run(&mut s, "import \"Cargo\" as c;", &[], 0).error.is_some());
        assert!(run(&mut s, "save(\"Cargo.toml\")", &[], 0).error.unwrap().contains("exists"));
        assert!(!s.an.functions.is_empty(), "the session comes back");
    }
}

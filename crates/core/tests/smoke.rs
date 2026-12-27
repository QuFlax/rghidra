//! End-to-end checks on the sample binaries in tests/bin.

use rghidra::analysis::Analysis;
use rghidra::decompiler::Decompiler;
use rghidra::loader::{load_file, LoadOptions};
use std::path::PathBuf;

fn bin(name: &str) -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/bin").join(name);
    p.exists().then_some(p)
}

fn decompile(file: &str, func: &str) -> Option<String> {
    let path = bin(file)?;
    let prog = load_file(&path, &LoadOptions::default()).expect("load");
    let an = Analysis::run(&prog);
    let f = an.functions.values().find(|f| f.name == func).expect("function exists");
    let d = Decompiler::new(&prog, &an);
    Some(d.decompile(f.entry).expect("decompile"))
}

#[test]
fn decoder_basics() {
    let i = rghidra::arch::x86::decode(&[0x48, 0x8b, 0x45, 0xf8], 0x1000, true).unwrap();
    assert_eq!(i.len, 4);
    assert_eq!(i.format(&|_| None), "MOV     RAX,qword ptr [RBP + -0x8]");
    let i = rghidra::arch::x86::decode(&[0xe8, 0x00, 0x00, 0x00, 0x00], 0x1000, true).unwrap();
    assert_eq!(i.mn, "CALL");
}

#[test]
fn elf64_functions() {
    let Some(path) = bin("test_elf64.elf") else { return };
    let prog = load_file(&path, &LoadOptions::default()).unwrap();
    let an = Analysis::run(&prog);
    for name in ["fib", "sum_array", "classify", "walk", "check", "hash", "main"] {
        assert!(an.functions.values().any(|f| f.name == name), "missing {}", name);
    }
    let exit = an.functions.values().find(|f| f.name == "exit").unwrap();
    assert!(exit.no_return);
}

#[test]
fn elf64_decompile() {
    let Some(c) = decompile("test_elf64.elf", "classify") else { return };
    assert!(c.starts_with("int classify(int param_1)"), "{}", c);
    assert!(c.contains("if (param_1 <= 5)"), "{}", c);
    let Some(c) = decompile("test_elf64.elf", "main") else { return };
    assert!(c.contains("printf(\"fib(10) = %d\\n\","), "{}", c);
    assert!(c.contains("% 3"), "magic division not recovered:\n{}", c);
    assert!(c.contains("exit(1);"), "{}", c);
}

#[test]
fn elf64_o0_decompile() {
    let Some(c) = decompile("test_elf64_O0.elf", "sum_array") else { return };
    assert!(c.contains("while (local_1c < local_14)"), "{}", c);
    let Some(c) = decompile("test_elf64_O0.elf", "classify") else { return };
    assert!(c.contains("switch"), "{}", c);
}

#[test]
fn pe32_decompile() {
    let Some(c) = decompile("test_pe32.exe", "_classify") else { return };
    assert!(c.contains("switch (param_1)"), "{}", c);
    let Some(c) = decompile("test_pe32.exe", "_main") else { return };
    assert!(c.contains("_hash(_g_names[param_1 % 3])"), "{}", c);
}

#[test]
fn all_functions_decompile() {
    for file in ["test_elf64.elf", "test_elf64_O0.elf", "test_pe64.exe", "test_pe32.exe", "test_pe32_O0.exe", "test_dwarf_pe32.exe", "test_pdb_pe64.exe"] {
        let Some(path) = bin(file) else { continue };
        let prog = load_file(&path, &LoadOptions::default()).unwrap();
        let an = Analysis::run(&prog);
        let d = Decompiler::new(&prog, &an);
        for f in an.functions.values() {
            d.decompile(f.entry).unwrap_or_else(|e| panic!("{} {}: {}", file, f.name, e));
        }
    }
}

#[test]
fn decompiled_lines_know_their_instructions() {
    let Some(path) = bin("test_elf64_O0.elf") else { return };
    let prog = load_file(&path, &LoadOptions::default()).unwrap();
    let an = Analysis::run(&prog);
    let d = Decompiler::new(&prog, &an);
    let mut checked = 0;
    for f in an.functions.values().filter(|f| !f.blocks.is_empty()) {
        let Ok(out) = d.decompile_full(f.entry) else { continue };
        assert_eq!(out.code.lines().count(), out.lines.len(), "{}", f.name);
        for (line, addrs) in out.code.lines().zip(&out.lines) {
            let t = line.trim();
            let statement = t.ends_with(';') && !t.starts_with("/*") && t.contains('=') && !t.contains(" int ") ;
            if statement && f.name == "main" {
                eprintln!("{:<50} {:x?}", t, addrs);
            }
            if t.starts_with("return ") || t.starts_with("if (") {
                assert!(!addrs.is_empty(), "{}: line '{}' has no addresses", f.name, t);
                checked += 1;
                assert!(addrs.iter().all(|a| f.blocks.values().any(|b| b.insns.contains(a))), "{}: '{}' points outside the function", f.name, t);
            }
        }
    }
    assert!(checked > 0);
}

fn decompiled(prog: &rghidra::Program, name: &str) -> String {
    let an = Analysis::run(prog);
    let d = Decompiler::new(prog, &an);
    let f = an.functions.values().find(|f| f.name == name).unwrap_or_else(|| panic!("no function {}", name));
    d.decompile(f.entry).unwrap()
}

#[test]
fn dwarf_types_and_prototypes_reach_the_decompiler() {
    let Some(path) = bin("test_dwarf_pe32.exe") else { panic!("missing test binary") };
    let prog = load_file(&path, &LoadOptions::default()).unwrap();
    assert!(prog.info.iter().any(|i| i.0 == "DWARF"), "DWARF was not imported");
    assert!(prog.types.to_c("node").contains("struct node"));
    let code = decompiled(&prog, "sum_list");
    assert!(code.contains("int sum_list(node *n)"), "{}", code);
    assert!(code.contains("->next") && code.contains("->value"), "{}", code);
    assert!(code.contains("COLOR_GREEN"), "{}", code);
    let code = decompiled(&prog, "make_node");
    assert!(code.contains("->name"), "{}", code);
    assert!(code.contains("_malloc(") || code.contains("malloc("), "{}", code);
}

#[test]
fn pdb_types_and_locals_reach_the_decompiler() {
    let Some(path) = bin("test_pdb_pe64.exe") else { panic!("missing test binary") };
    let prog = load_file(&path, &LoadOptions::default()).unwrap();
    assert!(prog.info.iter().any(|i| i.0 == "PDB"), "PDB was not imported");
    let code = decompiled(&prog, "main");
    assert!(code.contains("int a[8];") && code.contains("a[3]") && code.contains("fill(a,8)"), "{}", code);
    let code = decompiled(&prog, "make_node");
    assert!(code.contains("->next") && code.contains("strcpy(&") || code.contains("->name"), "{}", code);
}

#[test]
fn library_prototypes_type_untyped_code() {
    let Some(path) = bin("test_pe64.exe") else { return };
    let prog = load_file(&path, &LoadOptions::default()).unwrap();
    let p = prog.protos.get("CreateFileW").expect("CreateFileW prototype");
    assert_eq!(p.params.len(), 7);
    assert!(prog.protos.get("__imp_printf").map(|p| p.variadic).unwrap_or(false));
}

#[test]
fn project_types_round_trip() {
    use rghidra::project::Project;
    let Some(path) = bin("test_elf64.elf") else { return };
    let mut prog = load_file(&path, &LoadOptions::default()).unwrap();
    let file = std::env::temp_dir().join(format!("rg_{}.rgproj", std::process::id()));
    let mut p = Project::load(&file).unwrap();
    p.set_type("pt", "struct pt {\n    int x;\n    int y;\n};");
    p.set_type("mode", "enum mode { M_A, M_B = 5 };");
    p.set_data(0x100420, Some("struct pt"));
    p.set_proto(0x101590, Some("int sum_array(struct pt *items, int count);"));
    p.set_var(0x101590, "iVar1", "total", "long");
    p.save().unwrap();
    let q = Project::load(&file).unwrap();
    assert_eq!(q.types, p.types);
    assert_eq!(q.data, p.data);
    assert_eq!(q.protos, p.protos);
    assert_eq!(q.vars, p.vars);
    let warnings = q.apply(&mut prog);
    assert!(warnings.is_empty(), "{:?}", warnings);
    assert_eq!(prog.types.size_of(&rghidra::types::Type::Named("pt".into())), 8);
    assert!(prog.types.enum_of(&rghidra::types::Type::Named("mode".into())).unwrap().iter().any(|v| v.0 == "M_B" && v.1 == 5));
    let proto = prog.proto_at(0x101590).unwrap();
    assert_eq!(proto.params[0].0, "items");
    let an = Analysis::run(&prog);
    let code = Decompiler::new(&prog, &an).decompile(0x101590).unwrap();
    assert!(code.contains("sum_array(pt *items,int count)") || code.contains("sum_array(pt *items, int count)"), "{}", code);
    assert!(code.contains("total"), "{}", code);
    let _ = std::fs::remove_file(&file);
}

#[test]
fn type_declarations_survive_print_and_parse() {
    let Some(path) = bin("test_dwarf_pe32.exe") else { return };
    let prog = load_file(&path, &LoadOptions::default()).unwrap();
    let src = prog.types.to_c("node");
    let mut db = rghidra::types::TypeDb::new(4, 4);
    db.parse_decls("typedef enum { COLOR_RED, COLOR_GREEN, COLOR_BLUE } Color;").unwrap();
    let names = db.parse_decls(&src).unwrap();
    assert_eq!(names, vec!["node".to_string()]);
    assert_eq!(db.get("node"), prog.types.get("node"));
}

#[test]
fn cpp_classes_come_from_rtti() {
    for file in ["test_cpp_msvc64.exe", "test_cpp_gcc32.exe"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/bin").join(file);
        let prog = rghidra::loader::load_file(&path, &Default::default()).unwrap();
        let class = |n: &str| prog.classes.iter().find(|c| c.name == n).unwrap_or_else(|| panic!("{}: no class {}", file, n));
        assert_eq!(class("geo::Square").bases, ["geo::Rect"], "{}", file);
        assert_eq!(class("geo::Rect").bases, ["geo::Shape"], "{}", file);
        assert_eq!(class("Tagged").bases, ["geo::Square", "Named"], "{}", file);
        assert_eq!(class("Tagged").vtables.len(), 2, "{}", file);
        // area, name, grow
        let rect = &class("geo::Rect").vtables[0];
        assert_eq!(rect.methods.len(), 3, "{}", file);
        assert_eq!(prog.symbols.name_at(rect.addr), Some("geo::Rect::vftable"), "{}", file);
        assert_eq!(prog.symbols.name_at(rect.methods[0]), Some("geo::Rect::vf0"), "{}", file);
        let an = rghidra::analysis::Analysis::run(&prog);
        assert!(an.functions.contains_key(&rect.methods[2]), "{}", file);
    }
}

#[test]
fn the_assembler_reads_what_the_disassembler_prints() {
    use rghidra::arch::x86::{asm, decode};
    let (mut good, mut unsupported, mut wrong) = (0, std::collections::BTreeMap::new(), Vec::new());
    for file in ["test_pe64.exe", "test_pe32.exe", "test_pdb_pe64.exe", "test_elf64.elf", "test_cpp_gcc32.exe", "test_cpp_msvc64.exe"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/bin").join(file);
        let prog = rghidra::loader::load_file(&path, &Default::default()).unwrap();
        let an = rghidra::analysis::Analysis::run(&prog);
        let is64 = prog.arch.is_64();
        for (&a, insn) in &an.insns {
            let text = insn.format(&|_| None);
            match asm::assemble(&text, a, is64, &|_| None) {
                Err(e) => *unsupported.entry(insn.mnemonic()).or_insert_with(|| format!("{}  ({})", text, e)) = format!("{}  ({})", text, e),
                Ok(bytes) => match decode(&bytes, a, is64) {
                    Some(again) if again.len as usize == bytes.len() && again.format(&|_| None) == text => good += 1,
                    other => wrong.push(format!("{} -> {:02x?} -> {:?}", text, bytes, other.map(|i| i.format(&|_| None)))),
                },
            }
        }
    }
    eprintln!("{} instructions round-trip; unsupported: {:#?}", good, unsupported);
    assert!(wrong.is_empty(), "{} wrong, first: {:#?}", wrong.len(), &wrong[..wrong.len().min(25)]);
    assert!(good > 10_000, "{}", good);
}

#[test]
fn assembling_patches() {
    use rghidra::arch::x86::asm::assemble_all;
    let names = |n: &str| (n == "target").then_some(0x1010u64);
    assert_eq!(assemble_all("mov eax, 1; ret", 0x1000, true, &names).unwrap(), [0xb8, 1, 0, 0, 0, 0xc3]);
    assert_eq!(assemble_all("jmp target", 0x1000, true, &names).unwrap(), [0xeb, 0x0e]);
    assert_eq!(assemble_all("jne 0x1000", 0x1000, false, &names).unwrap(), [0x75, 0xfe]);
    assert_eq!(assemble_all("xor rax,rax\nnop", 0, true, &names).unwrap(), [0x48, 0x31, 0xc0, 0x90]);
    assert_eq!(assemble_all("db 90 90, cc", 0, true, &names).unwrap(), [0x90, 0x90, 0xcc]);
    assert!(assemble_all("mov [rax], 1", 0, true, &names).is_err(), "size unknown");
    assert!(assemble_all("mov rax, rbx", 0, false, &names).is_err(), "64-bit in 32-bit code");
    assert!(assemble_all("frobnicate eax", 0, true, &names).is_err());
}

#[test]
fn patches_change_the_program_and_the_saved_file() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/bin/test_pdb_pe64.exe");
    let original = std::fs::read(&path).unwrap();
    let load = || rghidra::loader::load_file(&path, &Default::default()).unwrap();
    let mut prog = load();
    let an = rghidra::analysis::Analysis::run(&prog);
    let main = an.functions.values().find(|f| f.name == "main").unwrap().entry;
    // `sub rsp, 0x58` is 4 bytes: a shorter instruction is padded
    let bytes = rghidra::patch::assemble(&prog, &an, main, "ret").unwrap();
    assert_eq!(bytes, [0xc3, 0x90, 0x90, 0x90]);
    let call = rghidra::patch::assemble(&prog, &an, main, "call fill").unwrap();
    assert_eq!(call[0], 0xe8);

    let mut project = rghidra::project::Project::default();
    project.set_patch(main, &bytes);
    assert!(project.apply(&mut prog).is_empty());
    assert_eq!(prog.memory.read_bytes(main, 4).unwrap(), bytes);
    let out = rghidra::patch::patched_file(&prog, &original, &project.patches).unwrap();
    assert_eq!(out.len(), original.len());
    let off = prog.file_offset(main).unwrap() as usize;
    assert_eq!(&out[off..off + 4], &bytes[..]);
    assert_eq!(out.iter().zip(&original).filter(|(a, b)| a != b).count(), 4);
    let saved = rghidra::loader::load_bytes("patched", &out, &Default::default()).unwrap();
    assert_eq!(saved.memory.read_bytes(main, 4).unwrap(), bytes);

    // the project file keeps them
    let file = std::env::temp_dir().join(format!("rg_patch_{}.rgproj", std::process::id()));
    project.path = Some(file.clone());
    project.save().unwrap();
    let mut again = rghidra::project::Project::load(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    assert_eq!(again.patches, project.patches);
    assert!(again.revert_patch(main + 2));
    assert!(again.patches.is_empty());
}

#[test]
fn every_name_the_listing_prints_can_be_assembled() {
    for file in ["test_pe64.exe", "test_pdb_pe64.exe", "test_elf64.elf", "test_cpp_msvc64.exe", "test_cpp_gcc32.exe"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/bin").join(file);
        let prog = rghidra::loader::load_file(&path, &Default::default()).unwrap();
        let an = rghidra::analysis::Analysis::run(&prog);
        let mut failed = Vec::new();
        for (&a, insn) in &an.insns {
            let plain = insn.format(&|_| None);
            let named = insn.format(&|t| an.name_for(&prog, t));
            // only what the assembler takes without names, printed with them
            if plain == named || rghidra::arch::x86::asm::assemble(&plain, a, prog.arch.is_64(), &|_| None).is_err() {
                continue;
            }
            if let Err(e) = rghidra::patch::assemble(&prog, &an, a, &named) {
                failed.push(format!("{}: {}", named, e));
            }
        }
        assert!(failed.is_empty(), "{}: {} failed, first: {:#?}", file, failed.len(), &failed[..failed.len().min(10)]);
    }
}

#[test]
fn analyzers_report_what_is_there() {
    use rghidra::analyzers::{run, Input, Severity};
    let findings = |file: &str| {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/bin").join(file);
        let raw = std::fs::read(&path).unwrap();
        let prog = rghidra::loader::load_file(&path, &Default::default()).unwrap();
        let an = rghidra::analysis::Analysis::run(&prog);
        let found = run(&Input { prog: &prog, an: &an, raw: &raw }, None);
        for f in &found {
            eprintln!("{} {:<9} {:<7} {:?} {}", file, f.analyzer, f.severity.name(), f.addr, f.text);
        }
        found
    };
    let pe = findings("test_pdb_pe64.exe");
    let has = |f: &[rghidra::analyzers::Finding], a: &str, t: &str| f.iter().any(|x| x.analyzer == a && x.text.contains(t));
    assert!(has(&pe, "security", "ASLR: on") && has(&pe, "security", "DEP (NX): on") && has(&pe, "security", "Stack cookies: found"));
    assert!(has(&pe, "entropy", ".text: entropy"));
    assert!(!pe.iter().any(|x| x.analyzer == "entropy" && x.severity == Severity::Warning), "a plain program is not packed");
    let elf = findings("test_elf64.elf");
    assert!(has(&elf, "security", "PIE") && has(&elf, "security", "NX stack") && has(&elf, "security", "RELRO"));
    findings("test_cpp_gcc32.exe");
}

#[test]
fn entropy_of_uniform_and_constant_data() {
    let all: Vec<u8> = (0..=255).collect();
    assert!((rghidra::analyzers::shannon(&all) - 8.0).abs() < 1e-9);
    assert_eq!(rghidra::analyzers::shannon(&[7; 100]), 0.0);
}

/// Hook the call of printf to change an argument, save, and run the result.
#[cfg(windows)]
#[test]
fn hooked_programs_run() {
    use rghidra::{analysis::Analysis, loader, patch, project::Project};
    for file in ["test_pdb_pe64.exe", "test_pe64.exe", "test_pe32.exe", "test_dwarf_pe32.exe"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/bin").join(file);
        let original = std::fs::read(&path).unwrap();
        // test.c built with types copies its own path into 32 bytes, so both
        // copies are started under a short name
        let dir = std::env::temp_dir().join(format!("rghidra_hook_{}_{}", std::process::id(), file));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(&path, dir.join("a.exe")).unwrap();
        let run = |name: &str| {
            let out = std::process::Command::new("cmd").args(["/C", name]).current_dir(&dir).output().unwrap();
            (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned())
        };
        let prog = loader::load_file(&path, &Default::default()).unwrap();
        let an = Analysis::run(&prog);
        // every instruction that can be hooked with a no-op, in a few functions
        let mut project = Project::default();
        let mut hooked = 0;
        for f in an.functions.values().filter(|f| f.thunk.is_none()) {
            let mut next = f.entry;
            let addrs: Vec<_> = f.blocks.values().flat_map(|b| b.insns.iter().copied()).collect();
            for a in addrs {
                if a < next {
                    continue;
                }
                let Ok(h) = patch::hook(&prog, &an, &project.patches, a, "pushf; nop; popf") else { continue };
                for (at, bytes) in &h.writes {
                    project.set_patch(*at, bytes);
                }
                next = a + h.replaced as u64;
                hooked += 1;
            }
        }
        assert!(hooked >= 5, "{}: only {} hooks", file, hooked);
        let mut patched = loader::load_file(&path, &Default::default()).unwrap();
        assert!(project.apply(&mut patched).is_empty());
        let data = patch::patched_file(&patched, &original, &project.patches).unwrap();
        let out = dir.join("b.exe");
        std::fs::write(&out, &data).unwrap();
        let (before, after) = (run(".\\a.exe"), run(".\\b.exe"));
        // the file also loads again, with the new section
        let again = loader::load_file(&out, &Default::default()).unwrap();
        std::fs::remove_dir_all(&dir).ok();
        assert!(!before.1.is_empty(), "{}: the original printed nothing ({:?})", file, before.0);
        assert_eq!(before, after, "{}: {} hooks", file, hooked);
        assert!(again.memory.blocks().iter().any(|b| b.name == ".rghook"), "{}", file);
        println!("{}: {} hooks", file, hooked);
    }
}

/// Take imports from another DLL, or replace them with own code, and run.
#[cfg(windows)]
#[test]
fn replaced_imports_run() {
    use rghidra::{analysis::Analysis, loader, patch, project::Project};
    let file = "test_pdb_pe64.exe";
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/bin").join(file);
    let original = std::fs::read(&path).unwrap();
    let dir = std::env::temp_dir().join(format!("rghidra_imp_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut project = Project::default();
    let load = |project: &Project| {
        let mut p = loader::load_file(&path, &Default::default()).unwrap();
        assert!(project.apply(&mut p).is_empty());
        p
    };
    let run = |project: &Project| {
        std::fs::write(dir.join("a.exe"), patch::patched_file(&load(project), &original, &project.patches).unwrap()).unwrap();
        let out = std::process::Command::new("cmd").args(["/C", ".\\a.exe"]).current_dir(&dir).output().unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let take = |project: &mut Project, h: patch::Hook, label: &str| {
        for (at, bytes) in h.writes.iter().chain(&h.keep) {
            project.set_patch(*at, bytes);
        }
        project.add_group(label, &h.writes);
    };
    // the same functions from other system DLLs; the last one by another name
    for (name, dll, new) in [("strcpy", "ntdll.dll", None), ("malloc", "msvcrt.dll", None), ("memset", "ntdll.dll", Some("memset"))] {
        let prog = load(&project);
        let an = Analysis::run(&prog);
        let h = patch::reimport(&prog, &an, &project.patches, name, dll, new).unwrap();
        take(&mut project, h, name);
        assert_eq!(run(&project), (Some(0), "1 9 1".to_string()), "{} from {}", name, dll);
    }
    let again = loader::load_file(&dir.join("a.exe"), &Default::default()).unwrap();
    let from = |n: &str| again.imports.iter().find(|i| i.name == n).map(|i| i.library.clone()).unwrap();
    assert_eq!((from("strcpy"), from("malloc")), ("ntdll.dll".into(), "msvcrt.dll".into()));
    assert_eq!(again.imports.len(), load(&Project::default()).imports.len());

    // own code instead of the function that writes the text: nothing is printed
    let prog = load(&project);
    let an = Analysis::run(&prog);
    let h = patch::redirect_import(&prog, &an, &project.patches, "__stdio_common_vfprintf", "xor eax, eax").unwrap();
    take(&mut project, h, "silent");
    assert_eq!(run(&project), (Some(0), String::new()));
    assert!(project.revert_group("silent"));
    // and code that goes on to the real function
    let prog = load(&project);
    let an = Analysis::run(&prog);
    let h = patch::redirect_import(&prog, &an, &project.patches, "malloc", "add rcx, 0x40; original").unwrap();
    take(&mut project, h, "bigger");
    assert_eq!(run(&project), (Some(0), "1 9 1".to_string()));
    std::fs::remove_dir_all(&dir).ok();
}

/// Edit a decompiled function, compile it back, and run the program.
#[cfg(windows)]
#[test]
fn values_are_named_after_the_calls_that_made_them() {
    use rghidra::{analysis::Analysis, loader, patch};
    let dir = std::env::temp_dir().join(format!("rghidra_names_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let source = r#"
#include <windows.h>
void *keep_lib, *keep_fn;
__declspec(noinline) void load(void) {
    HMODULE h = LoadLibraryW(L"shell32.dll");
    keep_lib = h;
    if (h) keep_fn = (void *)GetProcAddress(h, "SHGetSpecialFolderPathW");
}
int main(void) { load(); return keep_fn == 0; }
"#;
    std::fs::write(dir.join("n.c"), source).unwrap();
    let built = std::process::Command::new("clang").args(["-O1", "-o", "n.exe", "n.c"]).current_dir(&dir).status();
    if !built.is_ok_and(|s| s.success()) {
        return; // no clang or no Windows SDK
    }
    // without the PDB, so that the globals have no names of their own
    let _ = std::fs::remove_file(dir.join("n.pdb"));
    let prog = loader::load_file(&dir.join("n.exe"), &Default::default()).unwrap();
    let an = Analysis::run(&prog);
    let all: String = an.functions.keys().filter_map(|a| Decompiler::new(&prog, &an).decompile(*a).ok()).collect();
    for want in ["g_h_shell32", "g_pfn_SHGetSpecialFolderPathW = GetProcAddress("] {
        assert!(all.contains(want), "{} is missing from\n{}", want, all);
    }
    let a = *an.auto_names.iter().find(|(_, n)| *n == "g_h_shell32").unwrap().0;
    assert_eq!(patch::resolve_name(&prog, &an, "g_h_shell32"), Some(a));
    // and the C with these names still compiles
    let user = an.functions.keys().copied().find(|f| Decompiler::new(&prog, &an).decompile(*f).is_ok_and(|c| c.contains("g_h_shell32 ="))).unwrap();
    let c = rghidra::recompile::source(&prog, &an, user).unwrap();
    rghidra::recompile::compile(&prog, &an, user, &c).and_then(|o| o.link(&prog, &an, user)).unwrap_or_else(|e| panic!("{}\n{}", e, c));
}

#[test]
fn recompiled_functions_run() {
    use rghidra::{analysis::Analysis, loader, patch, project::Project, recompile};
    let file = "test_pdb_pe64.exe";
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/bin").join(file);
    let original = std::fs::read(&path).unwrap();
    let prog = loader::load_file(&path, &Default::default()).unwrap();
    let an = Analysis::run(&prog);
    let dir = std::env::temp_dir().join(format!("rghidra_re_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let run = |h: &patch::Hook| {
        let mut project = Project::default();
        for (at, bytes) in h.writes.iter().chain(&h.keep) {
            project.set_patch(*at, bytes);
        }
        let mut p = loader::load_file(&path, &Default::default()).unwrap();
        assert!(project.apply(&mut p).is_empty());
        std::fs::write(dir.join("a.exe"), patch::patched_file(&p, &original, &project.patches).unwrap()).unwrap();
        let out = std::process::Command::new("cmd").args(["/C", ".\\a.exe"]).current_dir(&dir).output().unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let entry = |name: &str| an.functions.values().find(|f| f.name == name).unwrap().entry;
    let ok = |text: &str| (Some(0), text.to_string());

    // unchanged output of the decompiler compiles and behaves the same
    for name in ["sum_list", "fill", "make_node", "main"] {
        let source = recompile::source(&prog, &an, entry(name)).unwrap();
        let c = recompile::compile(&prog, &an, entry(name), &source).unwrap_or_else(|e| panic!("{}: {}\n{}", name, e, source));
        let h = recompile::place_apart(&prog, &an, &Default::default(), &c).unwrap();
        assert_eq!(run(&h), ok("1 9 1"), "{}\n{}", name, source);
    }
    // a change shows, in place and apart
    let source = recompile::source(&prog, &an, entry("fill")).unwrap().replace("+ 3", "+ 5");
    let c = recompile::compile(&prog, &an, entry("fill"), &source).unwrap();
    let h = recompile::place_apart(&prog, &an, &Default::default(), &c).unwrap();
    assert_eq!(run(&h), ok("1 15 1"), "{}", source);
    if c.len() as u64 <= recompile::room(&prog, &an, entry("fill")) {
        assert_eq!(run(&recompile::replace_in_place(&prog, &an, &c).unwrap()), ok("1 15 1"));
    }
    // a small function written by hand fits where the old one was, with a string of its own
    let main = "__declspec(dllimport) int puts(const char *s);\nint printf(char *f, ...);\nint main(void)\n{\n  printf(\"new %d\\n\", 42);\n  return 0;\n}\n";
    let main = main.replace("__declspec(dllimport) int puts(const char *s);\n", "");
    let c = recompile::compile(&prog, &an, entry("main"), &main).unwrap();
    assert_eq!(run(&recompile::replace_in_place(&prog, &an, &c).unwrap()), ok("new 42"));
    // mistakes are reported
    assert!(recompile::compile(&prog, &an, entry("fill"), "void fill(int *a, int n) { nosuch(); }").err().unwrap().contains("nosuch"));
    assert!(recompile::compile(&prog, &an, entry("fill"), "void fill( {").err().unwrap().contains("error"));
    std::fs::remove_dir_all(&dir).ok();
}

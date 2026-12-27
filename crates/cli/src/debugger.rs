//! Launching an external debugger (x64dbg, WinDbg, GDB) on the loaded program.
//!
//! The command line comes from a template with placeholders, so any debugger
//! can be used through the "Custom" kind.

use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    X64dbg,
    WinDbg,
    Gdb,
    GdbRemote,
    Custom,
}

pub const PLACEHOLDERS: &str = "{file} {dir} {module} {modfile} {addr} {rva} {base} {args} {remote}";

impl Kind {
    pub const ALL: [Kind; 5] = [Kind::X64dbg, Kind::WinDbg, Kind::Gdb, Kind::GdbRemote, Kind::Custom];

    pub fn default_kind() -> Kind {
        if cfg!(windows) {
            Kind::X64dbg
        } else {
            Kind::Gdb
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Kind::X64dbg => "x64dbg",
            Kind::WinDbg => "windbg",
            Kind::Gdb => "gdb",
            Kind::GdbRemote => "gdb-remote",
            Kind::Custom => "custom",
        }
    }

    pub fn from_key(s: &str) -> Kind {
        Kind::ALL.into_iter().find(|k| k.key() == s).unwrap_or_else(Kind::default_kind)
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::X64dbg => "x64dbg / x32dbg",
            Kind::WinDbg => "WinDbg",
            Kind::Gdb => "GDB (local)",
            Kind::GdbRemote => "GDB (remote gdbserver)",
            Kind::Custom => "Custom",
        }
    }

    /// (executable, start arguments, arguments with a breakpoint at {addr})
    pub fn preset(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Kind::X64dbg => ("x64dbg.exe", "\"{file}\" {args}", "\"{file}\" {args}"),
            Kind::WinDbg => ("windbg.exe", "\"{file}\" {args}", "-c \"bp {module}+0x{rva}; g\" \"{file}\" {args}"),
            Kind::Gdb => ("gdb", "-q --args \"{file}\" {args}", "-q -ex \"break *0x{addr}\" -ex run --args \"{file}\" {args}"),
            Kind::GdbRemote => (
                "gdb",
                "-q -ex \"target remote {remote}\" \"{file}\"",
                "-q -ex \"target remote {remote}\" -ex \"break *0x{addr}\" -ex continue \"{file}\"",
            ),
            Kind::Custom => ("", "\"{file}\" {args}", "\"{file}\" {args}"),
        }
    }

    /// Breakpoint command to paste into the debugger's own command line.
    pub fn bp_command(self) -> &'static str {
        match self {
            Kind::X64dbg => "bp {module}:${rva}",
            Kind::WinDbg => "bp {module}+0x{rva}",
            Kind::Gdb | Kind::GdbRemote => "break *0x{addr}",
            Kind::Custom => "0x{addr}",
        }
    }
}

/// Values for the template placeholders.
pub struct Vars {
    pub file: PathBuf,
    pub addr: u64,
    pub base: u64,
    pub args: String,
    pub remote: String,
}

pub fn expand(t: &str, v: &Vars) -> String {
    let file = std::path::absolute(&v.file).unwrap_or_else(|_| v.file.clone());
    let modfile = file.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
    let module = file.file_stem().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
    let dir = file.parent().map(|d| d.display().to_string()).unwrap_or_default();
    t.replace("{file}", &file.display().to_string())
        .replace("{dir}", &dir)
        .replace("{modfile}", &modfile)
        .replace("{module}", &module)
        .replace("{addr}", &format!("{:x}", v.addr))
        .replace("{rva}", &format!("{:x}", v.addr.wrapping_sub(v.base)))
        .replace("{base}", &format!("{:x}", v.base))
        .replace("{args}", &v.args)
        .replace("{remote}", &v.remote)
        .trim()
        .to_string()
}

/// Resolve an executable name or path (searches PATH for bare names).
pub fn find_exe(name: &str) -> Option<PathBuf> {
    let name = name.trim().trim_matches('"');
    if name.is_empty() {
        return None;
    }
    let p = Path::new(name);
    if p.components().count() > 1 || p.is_absolute() {
        return p.is_file().then(|| p.to_path_buf());
    }
    let names: Vec<String> = if cfg!(windows) && p.extension().is_none() { vec![format!("{}.exe", name), name.to_string()] } else { vec![name.to_string()] };
    for dir in std::env::split_paths(&std::env::var_os("PATH")?) {
        for n in &names {
            let c = dir.join(n);
            if c.is_file() {
                return Some(c);
            }
        }
    }
    None
}

/// Look for the debugger in PATH and its usual install locations.
pub fn detect(kind: Kind) -> Option<PathBuf> {
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    let (names, paths): (Vec<&str>, Vec<String>) = match kind {
        Kind::X64dbg => (
            vec!["x64dbg", "x96dbg"],
            vec![
                r"C:\Program Files\x64dbg\release\x64\x64dbg.exe".into(),
                r"C:\x64dbg\release\x64\x64dbg.exe".into(),
                r"C:\Tools\x64dbg\release\x64\x64dbg.exe".into(),
                format!(r"{}\chocolatey\bin\x64dbg.exe", env("ProgramData")),
                format!(r"{}\scoop\apps\x64dbg\current\release\x64\x64dbg.exe", env("USERPROFILE")),
            ],
        ),
        Kind::WinDbg => (
            vec!["windbg", "windbgx"],
            vec![
                r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\windbg.exe".into(),
                r"C:\Program Files\Windows Kits\10\Debuggers\x64\windbg.exe".into(),
                format!(r"{}\Microsoft\WindowsApps\WinDbgX.exe", env("LOCALAPPDATA")),
            ],
        ),
        Kind::Gdb | Kind::GdbRemote => (
            vec!["gdb", "gdb-multiarch"],
            vec![r"C:\msys64\mingw64\bin\gdb.exe".into(), r"C:\msys64\ucrt64\bin\gdb.exe".into(), "/usr/bin/gdb".into()],
        ),
        Kind::Custom => (vec![], vec![]),
    };
    names.iter().find_map(|n| find_exe(n)).or_else(|| paths.iter().map(PathBuf::from).find(|p| p.is_file()))
}

/// x64dbg ships separate 32- and 64-bit executables; pick the right one.
fn fix_bitness(exe: PathBuf, kind: Kind, is_64: bool) -> PathBuf {
    if kind != Kind::X64dbg || is_64 {
        return exe;
    }
    let is_x64 = exe.file_name().map(|n| n.to_string_lossy().eq_ignore_ascii_case("x64dbg.exe")).unwrap_or(false);
    if !is_x64 {
        return exe;
    }
    let dir = exe.parent().unwrap_or(Path::new(""));
    [dir.join("x32dbg.exe"), dir.join("..").join("x32").join("x32dbg.exe")].into_iter().find(|p| p.is_file()).unwrap_or(exe)
}

/// Start the debugger. Returns the executable used and the process id.
pub fn launch(path: &str, args: &str, cwd: &Path, kind: Kind, is_64: bool) -> std::io::Result<(PathBuf, u32)> {
    let exe = find_exe(path).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, format!("debugger not found: {}", path)))?;
    let exe = fix_bitness(exe, kind, is_64);
    let mut cmd = std::process::Command::new(&exe);
    cmd.current_dir(cwd);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x10;
        cmd.raw_arg(args).creation_flags(CREATE_NEW_CONSOLE);
    }
    #[cfg(not(windows))]
    cmd.args(split_args(args));
    let child = cmd.spawn()?;
    Ok((exe, child.id()))
}

#[cfg(not(windows))]
fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut any = false;
    for c in s.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_placeholders() {
        let v = Vars { file: PathBuf::from("/tmp/a.exe"), addr: 0x140001234, base: 0x140000000, args: "x y".into(), remote: "h:1".into() };
        assert_eq!(expand("bp {module}+0x{rva} {modfile} {args} {remote}", &v), "bp a+0x1234 a.exe x y h:1");
        assert_eq!(expand(Kind::Gdb.bp_command(), &v), "break *0x140001234");
    }
}

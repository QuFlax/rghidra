//! Debugging over the GDB remote serial protocol (gdbserver, QEMU's gdb stub),
//! x86 and x86-64. It speaks the same commands and events as `live`, so the
//! window does not care where the program runs.

use crate::live::{Cmd, Event, Handle, Snapshot};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Config {
    /// `host:port`
    pub target: String,
    pub is_64: bool,
    /// Static entry point; compared with the target's auxiliary vector to find
    /// where a position independent program was loaded.
    pub entry: Option<u64>,
    pub breakpoints: Vec<u64>,
}

pub fn connect(cfg: Config) -> Handle {
    let (tx, crx) = channel();
    let (etx, rx) = channel();
    std::thread::spawn(move || {
        if let Err(e) = run(cfg, crx, &etx) {
            let _ = etx.send(Event::Failed(format!("gdb remote: {}", e)));
        }
    });
    Handle::new(tx, rx)
}

const REGS64: [&str; 17] = ["RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15", "RIP"];
const REGS32: [&str; 10] = ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI", "EIP", "EFLAGS"];

/// Registers out of the reply to `g` (target byte order).
fn parse_registers(data: &[u8], is_64: bool) -> Vec<(&'static str, u64)> {
    let le = |b: &[u8]| b.iter().rev().fold(0u64, |v, &x| v << 8 | x as u64);
    let size = if is_64 { 8 } else { 4 };
    let names: &[&str] = if is_64 { &REGS64 } else { &REGS32 };
    let mut out: Vec<(&'static str, u64)> = names.iter().copied().zip(data.chunks_exact(size)).map(|(n, b)| (n, le(b))).collect();
    if is_64 {
        if let Some(b) = data.get(17 * 8..17 * 8 + 4) {
            out.push(("EFLAGS", le(b)));
        }
    }
    out
}

fn hex_bytes(s: &[u8]) -> Vec<u8> {
    s.chunks_exact(2)
        .map_while(|p| std::str::from_utf8(p).ok().and_then(|p| u8::from_str_radix(p, 16).ok()))
        .collect()
}

/// Undo run-length encoding and `}` escapes of a packet body.
fn unpack(body: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(body.len());
    let mut it = body.iter().copied();
    while let Some(c) = it.next() {
        match c {
            b'*' => {
                let n = it.next().unwrap_or(29).saturating_sub(29);
                if let Some(&last) = out.last() {
                    out.extend(std::iter::repeat_n(last, n as usize));
                }
            }
            b'}' => out.extend(it.next().map(|x| x ^ 0x20)),
            _ => out.push(c),
        }
    }
    out
}

struct Conn {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl Conn {
    fn send(&mut self, data: &str) -> io::Result<()> {
        let sum = data.bytes().fold(0u8, |a, b| a.wrapping_add(b));
        self.stream.write_all(format!("${}#{:02x}", data, sum).as_bytes())
    }

    /// The next packet, or `None` when the read timeout passed without one.
    fn poll(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(start) = self.buf.iter().position(|&c| c == b'$') {
                if let Some(end) = self.buf[start..].iter().position(|&c| c == b'#').map(|i| start + i) {
                    if self.buf.len() >= end + 3 {
                        let body = unpack(&self.buf[start + 1..end]);
                        self.buf.drain(..end + 3);
                        self.stream.write_all(b"+")?;
                        return Ok(Some(body));
                    }
                }
            }
            let mut chunk = [0u8; 4096];
            match self.stream.read(&mut chunk) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the server closed the connection")),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => return Ok(None),
                Err(e) => return Err(e),
            }
        }
    }

    /// Send a command and wait for its reply.
    fn ask(&mut self, data: &str) -> io::Result<Vec<u8>> {
        self.send(data)?;
        for _ in 0..200 {
            if let Some(p) = self.poll()? {
                return Ok(p);
            }
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, format!("no reply to '{}'", data)))
    }
}

/// How a stop reply packet reads.
enum Reply {
    /// Stopped with a signal.
    Signal(u8),
    Exited(u32),
    Output(String),
    Other,
}

fn parse_reply(p: &[u8]) -> Reply {
    let num = |r: &[u8]| r.get(..2).and_then(|h| hex_bytes(h).first().copied()).unwrap_or(0);
    match p.split_first() {
        Some((b'S' | b'T', r)) => Reply::Signal(num(r)),
        Some((b'W' | b'X', r)) => Reply::Exited(num(r) as u32),
        Some((b'O', r)) if p != b"OK" => Reply::Output(String::from_utf8_lossy(&hex_bytes(r)).into_owned()),
        _ => Reply::Other,
    }
}

struct Target {
    conn: Conn,
    is_64: bool,
    delta: u64,
    /// Run-time addresses of the user's breakpoints.
    bps: BTreeSet<u64>,
    /// Temporary breakpoint and the lowest stack pointer at which it counts.
    temp: Option<(u64, u64)>,
    /// The server knows `Z0`. Where it does not (gdbserver on Windows), the
    /// `int3` is written here, as GDB itself does.
    z0: bool,
    /// Original bytes under our own `int3`s.
    patched: BTreeMap<u64, u8>,
    out: Sender<Event>,
}

impl Target {
    fn insert(&mut self, a: u64) -> io::Result<bool> {
        if self.z0 {
            let r = self.conn.ask(&format!("Z0,{:x},1", a))?;
            if r == b"OK" {
                return Ok(true);
            }
            // an empty reply means "not supported"
            self.z0 = !r.is_empty();
        }
        if !self.z0 {
            if let Some(&original) = self.read(a, 1)?.first() {
                if self.conn.ask(&format!("M{:x},1:cc", a))? == b"OK" {
                    self.patched.insert(a, original);
                    return Ok(true);
                }
            }
        }
        let _ = self.out.send(Event::Output(format!("the server refused a breakpoint at {:x}", a)));
        Ok(false)
    }

    fn remove(&mut self, a: u64) -> io::Result<()> {
        match self.patched.remove(&a) {
            Some(original) => self.conn.ask(&format!("M{:x},1:{:02x}", a, original)),
            None => self.conn.ask(&format!("z0,{:x},1", a)),
        }
        .map(|_| ())
    }

    fn read(&mut self, a: u64, len: usize) -> io::Result<Vec<u8>> {
        let r = self.conn.ask(&format!("m{:x},{:x}", a, len))?;
        let mut data = if r.first() == Some(&b'E') { Vec::new() } else { hex_bytes(&r) };
        // show the program's own bytes, not ours
        for (&at, &original) in &self.patched {
            if at >= a && at < a + data.len() as u64 {
                data[(at - a) as usize] = original;
            }
        }
        Ok(data)
    }

    /// After our `int3` ran, the program counter is one past it: move it back.
    fn rewind(&mut self) -> io::Result<()> {
        let (pc, _) = self.pc_sp()?;
        let at = pc.wrapping_sub(1);
        if !self.patched.contains_key(&at) {
            return Ok(());
        }
        let mut blob = hex_bytes(&self.conn.ask("g")?);
        let (offset, size) = if self.is_64 { (16 * 8, 8) } else { (8 * 4, 4) };
        if let Some(reg) = blob.get_mut(offset..offset + size) {
            reg.copy_from_slice(&at.to_le_bytes()[..size]);
            let hex: String = blob.iter().map(|b| format!("{:02x}", b)).collect();
            if self.conn.ask(&format!("G{}", hex))? != b"OK" {
                return Err(io::Error::other("the server cannot write registers"));
            }
        }
        Ok(())
    }

    fn registers(&mut self) -> io::Result<Vec<(&'static str, u64)>> {
        let r = self.conn.ask("g")?;
        Ok(parse_registers(&hex_bytes(&r), self.is_64))
    }

    fn pc_sp(&mut self) -> io::Result<(u64, u64)> {
        let regs = self.registers()?;
        let get = |n: &str| regs.iter().find(|r| r.0 == n).map(|r| r.1).unwrap_or(0);
        Ok(if self.is_64 { (get("RIP"), get("RSP")) } else { (get("EIP"), get("ESP")) })
    }

    fn stopped(&mut self, reason: &str) -> io::Result<()> {
        if let Some((a, _)) = self.temp.take() {
            if !self.bps.contains(&a) {
                self.remove(a)?;
            }
        }
        let regs = self.registers()?;
        let mut s = Snapshot { reason: reason.into(), regs, ptr: if self.is_64 { 8 } else { 4 }, ..Default::default() };
        s.pc = s.reg(if self.is_64 { "RIP" } else { "EIP" });
        let sp = s.reg(if self.is_64 { "RSP" } else { "ESP" });
        // the stack may end before all 64 words
        let mut len = 64 * s.ptr;
        while s.stack.is_empty() && len >= s.ptr {
            s.stack = self.read(sp, len)?;
            len /= 2;
        }
        let _ = self.out.send(Event::Stopped(s));
        Ok(())
    }

    /// Execute one instruction, lifting a breakpoint that sits on it.
    /// `false` when the program exited.
    fn step(&mut self) -> io::Result<bool> {
        let (pc, _) = self.pc_sp()?;
        let lifted = self.bps.contains(&pc);
        if lifted {
            self.remove(pc)?;
        }
        self.conn.send("s")?;
        let alive = loop {
            let Some(p) = self.conn.poll()? else { continue };
            match parse_reply(&p) {
                Reply::Signal(_) => break true,
                Reply::Exited(code) => {
                    let _ = self.out.send(Event::Exited(code));
                    break false;
                }
                Reply::Output(t) => {
                    let _ = self.out.send(Event::Output(t));
                }
                Reply::Other => {}
            }
        };
        if alive && lifted {
            self.insert(pc)?;
        }
        Ok(alive)
    }

    /// Continue; a breakpoint under the current instruction is stepped past first.
    fn resume(&mut self) -> io::Result<bool> {
        let (pc, _) = self.pc_sp()?;
        if self.bps.contains(&pc) && !self.step()? {
            return Ok(false);
        }
        self.conn.send("c")?;
        Ok(true)
    }

    /// Where the program was loaded, from the `AT_ENTRY` auxiliary value.
    fn load_delta(&mut self, entry: u64) -> io::Result<Option<u64>> {
        let r = self.conn.ask("qXfer:auxv:read::0,1000")?;
        let Some((b'm' | b'l', data)) = r.split_first() else { return Ok(None) };
        let size = if self.is_64 { 8 } else { 4 };
        let le = |b: &[u8]| b.iter().rev().fold(0u64, |v, &x| v << 8 | x as u64);
        Ok(data.chunks_exact(size * 2).find(|c| le(&c[..size]) == 9).map(|c| le(&c[size..]).wrapping_sub(entry)))
    }
}

/// Connect to the first address of the name that answers: `localhost` is
/// often `::1` first, while gdbserver listens on IPv4 only.
fn open(target: &str) -> io::Result<TcpStream> {
    let mut addrs: Vec<_> = target.to_socket_addrs()?.collect();
    addrs.sort_by_key(|a| a.is_ipv6());
    let mut last = io::Error::new(io::ErrorKind::NotFound, "unknown host");
    for a in addrs {
        match TcpStream::connect_timeout(&a, Duration::from_secs(3)) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn run(cfg: Config, cmds: Receiver<Cmd>, out: &Sender<Event>) -> io::Result<()> {
    let stream = open(cfg.target.trim())?;
    stream.set_read_timeout(Some(Duration::from_millis(50)))?;
    stream.set_nodelay(true)?;
    let mut t = Target { conn: Conn { stream, buf: Vec::new() }, is_64: cfg.is_64, delta: 0, bps: BTreeSet::new(), temp: None, z0: true, patched: BTreeMap::new(), out: out.clone() };
    t.conn.ask("qSupported:swbreak+")?;
    let first = t.conn.ask("?")?;
    if let Reply::Exited(code) = parse_reply(&first) {
        let _ = out.send(Event::Exited(code));
        return Ok(());
    }
    if let Some(e) = cfg.entry {
        t.delta = t.load_delta(e)?.unwrap_or(0);
    }
    let _ = out.send(Event::Started { pid: 0, delta: t.delta });
    for &a in &cfg.breakpoints {
        let a = a.wrapping_add(t.delta);
        if t.insert(a)? {
            t.bps.insert(a);
        }
    }
    t.stopped("connected")?;

    let mut running = false;
    let mut pausing = false;
    // breakpoint changes asked for while the program ran (the server only listens when stopped)
    let mut later: Vec<Cmd> = Vec::new();
    loop {
        let cmd = if running {
            match cmds.try_recv() {
                Ok(c) => Some(c),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(Cmd::Stop),
            }
        } else {
            match cmds.recv() {
                Ok(c) => Some(c),
                // the window is gone: leave the program as it was
                Err(_) => {
                    for a in std::mem::take(&mut t.bps) {
                        t.remove(a)?;
                    }
                    t.conn.send("D")?;
                    return Ok(());
                }
            }
        };
        match cmd {
            Some(Cmd::Pause) if running => {
                pausing = true;
                t.conn.stream.write_all(&[3])?;
            }
            Some(Cmd::Stop) => {
                t.conn.send("k")?;
                let _ = out.send(Event::Exited(0));
                return Ok(());
            }
            Some(c @ (Cmd::SetBp(_) | Cmd::ClearBp(_))) if running => {
                let _ = out.send(Event::Output("the breakpoint change takes effect at the next stop".into()));
                later.push(c);
            }
            Some(Cmd::SetBp(a)) => {
                let a = a.wrapping_add(t.delta);
                if t.insert(a)? {
                    t.bps.insert(a);
                }
            }
            Some(Cmd::ClearBp(a)) => {
                let a = a.wrapping_add(t.delta);
                if t.bps.remove(&a) {
                    t.remove(a)?;
                }
            }
            Some(Cmd::Read(a, n)) if !running => {
                let data = t.read(a, n)?;
                let _ = out.send(Event::Memory(a, n, data));
            }
            Some(Cmd::Continue) if !running => {
                if !t.resume()? {
                    return Ok(());
                }
                running = true;
                let _ = out.send(Event::Running);
            }
            Some(Cmd::StepInto) if !running => {
                if !t.step()? {
                    return Ok(());
                }
                t.stopped("step")?;
            }
            Some(c @ (Cmd::StepOver | Cmd::RunTo(_))) if !running => {
                let (pc, sp) = t.pc_sp()?;
                let target = match c {
                    Cmd::RunTo(a) => Some((a.wrapping_add(t.delta), 0)),
                    _ => {
                        let bytes = t.read(pc, 16)?;
                        rghidra::arch::x86::decode(&bytes, pc, t.is_64)
                            .filter(|i| i.mn == "CALL" || i.mn.starts_with("REP"))
                            .map(|i| (pc + i.len as u64, sp))
                    }
                };
                match target {
                    Some((a, min_sp)) => {
                        if !t.bps.contains(&a) && !t.insert(a)? {
                            t.stopped("step")?;
                            continue;
                        }
                        t.temp = Some((a, min_sp));
                        if !t.resume()? {
                            return Ok(());
                        }
                        running = true;
                        let _ = out.send(Event::Running);
                    }
                    None => {
                        if !t.step()? {
                            return Ok(());
                        }
                        t.stopped("step")?;
                    }
                }
            }
            _ => {}
        }
        if !running {
            continue;
        }
        let Some(p) = t.conn.poll()? else { continue };
        match parse_reply(&p) {
            Reply::Output(text) => {
                let _ = out.send(Event::Output(text.trim_end().to_string()));
            }
            Reply::Exited(code) => {
                let _ = out.send(Event::Exited(code));
                return Ok(());
            }
            Reply::Signal(signal) => {
                running = false;
                if signal == 5 {
                    t.rewind()?;
                }
                let (pc, sp) = t.pc_sp()?;
                let user = t.bps.contains(&pc);
                if let Some((a, min_sp)) = t.temp {
                    if pc == a && !user && sp < min_sp {
                        // a deeper recursive frame: go on
                        if !t.resume()? {
                            return Ok(());
                        }
                        running = true;
                        continue;
                    }
                }
                for c in later.drain(..) {
                    match c {
                        Cmd::SetBp(a) => {
                            let a = a.wrapping_add(t.delta);
                            if t.insert(a)? {
                                t.bps.insert(a);
                            }
                        }
                        Cmd::ClearBp(a) => {
                            let a = a.wrapping_add(t.delta);
                            if t.bps.remove(&a) {
                                t.remove(a)?;
                            }
                        }
                        _ => {}
                    }
                }
                let asked = std::mem::take(&mut pausing);
                let reason = match (user, t.temp) {
                    (true, _) => "breakpoint".to_string(),
                    _ if asked => "paused".to_string(),
                    (false, Some((a, _))) if a == pc => "step".to_string(),
                    _ => match signal {
                        2 => "paused".to_string(),
                        5 => "trap".to_string(),
                        n => format!("unhandled signal {}", n),
                    },
                };
                t.stopped(&reason)?;
            }
            Reply::Other => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rghidra::analysis::Analysis;
    use rghidra::loader::{load_file, LoadOptions};

    #[test]
    fn packets_are_decoded() {
        assert_eq!(unpack(b"0* "), b"0000");
        assert_eq!(unpack(b"a}]b"), b"a}b");
        assert_eq!(hex_bytes(b"00ff10"), [0, 255, 16]);
        let mut g = vec![0u8; 17 * 8 + 4];
        g[0] = 1;
        g[16 * 8 + 1] = 2;
        g[17 * 8] = 0x46;
        let r = parse_registers(&g, true);
        assert_eq!((r[0], r[16], r[17]), (("RAX", 1), ("RIP", 0x200), ("EFLAGS", 0x46)));
    }

    fn next_stop(h: &Handle) -> Result<Snapshot, u32> {
        loop {
            match h.rx.recv_timeout(Duration::from_secs(20)).expect("debugger event") {
                Event::Stopped(s) => return Ok(s),
                Event::Exited(code) => return Err(code),
                Event::Failed(e) => panic!("{}", e),
                _ => {}
            }
        }
    }

    #[test]
    fn pause_with_gdbserver() {
        let server = std::path::Path::new(r"C:\MinGW\bin\gdbserver.exe");
        if !server.is_file() {
            eprintln!("no gdbserver: skipped");
            return;
        }
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let target = format!("127.0.0.1:{}", port);
        // the 32-bit cmd.exe waits for input forever
        let mut child = std::process::Command::new(server)
            .args([target.as_str(), r"C:\Windows\SysWOW64\cmd.exe"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(700));
        let h = connect(Config { target, is_64: false, entry: None, breakpoints: vec![] });
        next_stop(&h).unwrap();
        h.send(Cmd::Continue);
        // a 32-bit process stops once more on the loader's own breakpoint
        while let Ok(e) = h.rx.recv_timeout(Duration::from_millis(700)) {
            if matches!(e, Event::Stopped(_)) {
                h.send(Cmd::Continue);
            }
        }
        h.send(Cmd::Pause);
        let s = next_stop(&h);
        h.send(Cmd::Stop);
        let _ = next_stop(&h);
        std::thread::sleep(Duration::from_millis(200));
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(s.unwrap().reason, "paused");
    }

    /// Against a real gdbserver; skipped where none is installed.
    #[test]
    fn breakpoints_and_steps_with_gdbserver() {
        let server = std::path::Path::new(r"C:\MinGW\bin\gdbserver.exe");
        if !server.is_file() {
            eprintln!("no gdbserver: skipped");
            return;
        }
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/bin/test_pe32_O0.exe");
        let prog = load_file(&path, &LoadOptions::default()).unwrap();
        let an = Analysis::run(&prog);
        let main = an.functions.values().find(|f| f.name == "_main").unwrap();
        // the first call in main of another function of the program, not the runtime's ___main
        let (call, callee) = main
            .blocks
            .values()
            .flat_map(|b| b.insns.iter())
            .filter_map(|a| match (an.insns[a].mn == "CALL", an.insns[a].ops.first()) {
                (true, Some(rghidra::arch::x86::Operand::Rel(t))) => an.functions.get(t).filter(|f| !f.name.contains("___main")).map(|_| (*a, *t)),
                _ => None,
            })
            .next()
            .expect("a call in main");

        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let target = format!("localhost:{}", port);
        let mut child = std::process::Command::new(server)
            .arg(&target)
            .arg(std::path::absolute(&path).unwrap())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(700));
        let h = connect(Config { target, is_64: false, entry: prog.entry, breakpoints: vec![main.entry] });
        assert_eq!(next_stop(&h).unwrap().reason, "connected");
        h.send(Cmd::Continue);
        let s = next_stop(&h).unwrap();
        assert_eq!((s.reason.as_str(), s.pc), ("breakpoint", main.entry));
        h.send(Cmd::StepInto);
        let s = next_stop(&h).unwrap();
        assert!(s.pc > main.entry && s.pc <= main.entry + 8, "{:x}", s.pc);

        h.send(Cmd::RunTo(call));
        assert_eq!(next_stop(&h).unwrap().pc, call);
        h.send(Cmd::SetBp(callee));
        h.send(Cmd::StepInto);
        let s = next_stop(&h).unwrap();
        assert_eq!(s.pc, callee, "step into the call");
        h.send(Cmd::ClearBp(callee));
        h.send(Cmd::Continue);
        assert!(next_stop(&h).is_err(), "runs to the end");
        let _ = child.kill();
        let _ = child.wait();
    }
}

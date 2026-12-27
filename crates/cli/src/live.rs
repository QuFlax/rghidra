//! Built-in debugger for 64-bit Windows programs, on the Win32 debug API.
//!
//! The thread that creates the process must also wait for its events, so all
//! process access lives on one worker thread which is driven by commands and
//! reports back with events. Addresses in commands are *static* (as loaded by
//! rghidra); addresses in events are *run-time*, `static + delta`.

use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};

#[derive(Clone, Debug)]
pub struct Config {
    pub path: PathBuf,
    pub args: String,
    /// Image base the file was analyzed at.
    pub preferred_base: u64,
    /// Stop here first (static address), if set.
    pub entry: Option<u64>,
    pub breakpoints: Vec<u64>,
}

#[derive(Clone, Debug)]
pub enum Cmd {
    Continue,
    StepInto,
    StepOver,
    RunTo(u64),
    Pause,
    Stop,
    SetBp(u64),
    ClearBp(u64),
    /// Read memory at a run-time address.
    Read(u64, usize),
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub reason: String,
    pub pc: u64,
    pub regs: Vec<(&'static str, u64)>,
    /// Bytes starting at the stack pointer.
    pub stack: Vec<u8>,
    /// Pointer size of the target.
    pub ptr: usize,
    /// Call stack, innermost first; empty when the backend cannot unwind.
    pub frames: Vec<Frame>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Frame {
    /// The instruction about to run (outer frames: the return address).
    pub pc: u64,
    /// Stack pointer the function had on entry, where known.
    pub entry_sp: Option<u64>,
}

impl Snapshot {
    pub fn reg(&self, name: &str) -> u64 {
        self.regs.iter().find(|r| r.0 == name).map(|r| r.1).unwrap_or(0)
    }
}

#[derive(Clone, Debug)]
pub enum Event {
    Started { pid: u32, delta: u64 },
    Running,
    Stopped(Snapshot),
    /// Answer to `Cmd::Read`: address, length asked for, bytes read.
    Memory(u64, usize, Vec<u8>),
    /// A DLL was loaded.
    Module { base: u64, path: PathBuf },
    Output(String),
    Exited(u32),
    Failed(String),
}

pub struct Handle {
    tx: Sender<Cmd>,
    pub rx: Receiver<Event>,
}

impl Handle {
    pub(crate) fn new(tx: Sender<Cmd>, rx: Receiver<Event>) -> Handle {
        Handle { tx, rx }
    }

    pub fn send(&self, c: Cmd) {
        // the worker is gone after the process exited: nothing to do then
        let _ = self.tx.send(c);
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub fn start(cfg: Config) -> Handle {
    let (tx, crx) = channel();
    let (etx, rx) = channel();
    std::thread::spawn(move || imp::run(cfg, crx, etx));
    Handle { tx, rx }
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub fn start(_cfg: Config) -> Handle {
    let (tx, _) = channel();
    let (etx, rx) = channel();
    let _ = etx.send(Event::Failed("the built-in debugger needs 64-bit Windows".into()));
    Handle { tx, rx }
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod imp {
    use super::*;
    use std::collections::HashMap;
    use std::os::windows::ffi::OsStrExt;
    use std::sync::mpsc::TryRecvError;
    use std::sync::Mutex;
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    use windows_sys::Win32::System::Diagnostics::Debug::*;
    use windows_sys::Win32::System::Threading::*;

    const TRAP_FLAG: u32 = 0x100;
    const INT3: u8 = 0xCC;

    #[repr(C, align(16))]
    struct Context(CONTEXT);

    struct Bp {
        original: u8,
        user: bool,
        /// Temporary breakpoint of step-over / run-to: the lowest stack
        /// pointer at which it counts (skips deeper recursive frames).
        temp: Option<u64>,
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        Run,
        Step,
    }

    struct Dbg {
        process: HANDLE,
        threads: HashMap<u32, HANDLE>,
        main_thread: u32,
        /// Thread whose registers are shown and stepped.
        current: u32,
        bps: HashMap<u64, Bp>,
        /// A breakpoint lifted for one instruction, to be written again.
        reinsert: Option<(u32, u64)>,
        mode: Mode,
        delta: u64,
        /// dbghelp is initialized for this process.
        symbols: bool,
        out: Sender<Event>,
    }

    fn last_error(what: &str) -> String {
        format!("{}: {}", what, std::io::Error::last_os_error())
    }

    impl Dbg {
        fn send(&self, e: Event) {
            let _ = self.out.send(e);
        }

        fn read(&self, addr: u64, len: usize) -> Vec<u8> {
            let mut buf = vec![0u8; len];
            let mut got = 0usize;
            // shorten until the range is readable (it may cross into unmapped memory)
            let mut n = len;
            while n > 0 {
                let ok = unsafe { ReadProcessMemory(self.process, addr as *const _, buf.as_mut_ptr().cast(), n, &mut got) };
                if ok != 0 {
                    break;
                }
                got = 0;
                n /= 2;
            }
            buf.truncate(got);
            // hide our own int3 bytes
            for (&a, b) in &self.bps {
                if a >= addr && a < addr + buf.len() as u64 {
                    buf[(a - addr) as usize] = b.original;
                }
            }
            buf
        }

        fn poke(&self, addr: u64, byte: u8) -> bool {
            let mut n = 0;
            let ok = unsafe { WriteProcessMemory(self.process, addr as *const _, (&byte as *const u8).cast(), 1, &mut n) };
            unsafe { FlushInstructionCache(self.process, addr as *const _, 1) };
            ok != 0 && n == 1
        }

        fn insert(&mut self, addr: u64, user: bool, temp: Option<u64>) {
            if let Some(b) = self.bps.get_mut(&addr) {
                b.user |= user;
                b.temp = temp.or(b.temp);
                return;
            }
            let Some(&original) = self.read(addr, 1).first() else {
                self.send(Event::Output(format!("cannot set a breakpoint at {:x}: not readable", addr)));
                return;
            };
            if !self.poke(addr, INT3) {
                self.send(Event::Output(last_error(&format!("cannot set a breakpoint at {:x}", addr))));
                return;
            }
            self.bps.insert(addr, Bp { original, user, temp });
        }

        fn remove(&mut self, addr: u64) {
            if let Some(b) = self.bps.remove(&addr) {
                self.poke(addr, b.original);
            }
        }

        /// Drop temporary breakpoints: the process stopped for some other reason.
        fn clear_temps(&mut self) {
            let temps: Vec<u64> = self.bps.iter().filter(|(_, b)| b.temp.is_some()).map(|(a, _)| *a).collect();
            for a in temps {
                if self.bps[&a].user {
                    self.bps.get_mut(&a).unwrap().temp = None;
                } else {
                    self.remove(a);
                }
            }
        }

        fn context(&self, tid: u32) -> Option<Box<Context>> {
            let h = *self.threads.get(&tid)?;
            let mut c: Box<Context> = Box::new(unsafe { std::mem::zeroed() });
            c.0.ContextFlags = CONTEXT_FULL_AMD64;
            (unsafe { GetThreadContext(h, &mut c.0) } != 0).then_some(c)
        }

        fn set_context(&self, tid: u32, c: &Context) {
            if let Some(&h) = self.threads.get(&tid) {
                if unsafe { SetThreadContext(h, &c.0) } == 0 {
                    self.send(Event::Output(last_error("SetThreadContext")));
                }
            }
        }

        fn stopped(&mut self, reason: impl Into<String>) {
            self.clear_temps();
            let mut s = Snapshot { reason: reason.into(), ptr: 8, ..Default::default() };
            if let Some(c) = self.context(self.current) {
                let c = &c.0;
                s.pc = c.Rip;
                s.regs = vec![
                    ("RAX", c.Rax), ("RBX", c.Rbx), ("RCX", c.Rcx), ("RDX", c.Rdx),
                    ("RSI", c.Rsi), ("RDI", c.Rdi), ("RBP", c.Rbp), ("RSP", c.Rsp),
                    ("R8", c.R8), ("R9", c.R9), ("R10", c.R10), ("R11", c.R11),
                    ("R12", c.R12), ("R13", c.R13), ("R14", c.R14), ("R15", c.R15),
                    ("RIP", c.Rip), ("EFLAGS", c.EFlags as u64),
                ];
                s.stack = self.read(c.Rsp, 512);
            }
            s.frames = self.walk();
            self.send(Event::Stopped(s));
        }

        /// Unwind the current thread's stack with the unwind tables (dbghelp).
        fn walk(&mut self) -> Vec<Frame> {
            let (Some(context), Some(&thread)) = (self.context(self.current), self.threads.get(&self.current)) else { return Vec::new() };
            let mut context = context;
            // dbghelp is single threaded
            static DBGHELP: Mutex<()> = Mutex::new(());
            let _lock = DBGHELP.lock().unwrap_or_else(|e| e.into_inner());
            // the unwinder reads code bytes: give it the program's own, not our int3s
            for (&a, b) in &self.bps {
                self.poke(a, b.original);
            }
            let mut pcs: Vec<(u64, u64)> = Vec::new();
            unsafe {
                if !self.symbols {
                    self.symbols = SymInitializeW(self.process, std::ptr::null(), 1) != 0;
                } else {
                    SymRefreshModuleList(self.process);
                }
                let flat = |offset| ADDRESS64 { Offset: offset, Segment: 0, Mode: AddrModeFlat };
                let mut frame: STACKFRAME64 = std::mem::zeroed();
                frame.AddrPC = flat(context.0.Rip);
                frame.AddrStack = flat(context.0.Rsp);
                frame.AddrFrame = flat(context.0.Rbp);
                while pcs.len() < 64 {
                    let ok = StackWalk64(
                        0x8664, // IMAGE_FILE_MACHINE_AMD64
                        self.process,
                        thread,
                        &mut frame,
                        (&mut context.0 as *mut CONTEXT).cast(),
                        None,
                        Some(SymFunctionTableAccess64),
                        Some(SymGetModuleBase64),
                        None,
                    );
                    if ok == 0 || frame.AddrPC.Offset == 0 {
                        break;
                    }
                    pcs.push((frame.AddrPC.Offset, frame.AddrStack.Offset));
                }
            }
            for &a in self.bps.keys() {
                self.poke(a, INT3);
            }
            // a function's entry stack pointer is where its return address is:
            // just below its caller's stack pointer
            (0..pcs.len()).map(|i| Frame { pc: pcs[i].0, entry_sp: pcs.get(i + 1).map(|c| c.1.wrapping_sub(8)) }).collect()
        }

        /// Prepare the current thread for running in `mode`.
        fn resume(&mut self, mode: Mode) {
            self.mode = mode;
            let tid = self.current;
            let Some(mut c) = self.context(tid) else { return };
            let pc = c.0.Rip;
            let lifted = self.bps.get(&pc).map(|b| b.original);
            if let Some(original) = lifted {
                self.poke(pc, original);
                self.reinsert = Some((tid, pc));
            }
            if lifted.is_some() || mode == Mode::Step {
                c.0.EFlags |= TRAP_FLAG;
                self.set_context(tid, &c);
            }
        }

        /// Step over calls and repeated string instructions with a temporary breakpoint.
        fn step_over(&mut self) {
            let Some(c) = self.context(self.current) else { return };
            let (pc, sp) = (c.0.Rip, c.0.Rsp);
            let bytes = self.read(pc, 16);
            match rghidra::arch::x86::decode(&bytes, pc, true) {
                Some(i) if i.mn == "CALL" || i.mn.starts_with("REP") => {
                    self.insert(pc + i.len as u64, false, Some(sp));
                    self.resume(Mode::Run);
                }
                _ => self.resume(Mode::Step),
            }
        }

        /// Handle an exception; returns the continue status, or `None` when
        /// the process stays stopped and the user is asked what to do.
        fn exception(&mut self, tid: u32, info: &EXCEPTION_DEBUG_INFO, st: &mut Startup) -> Option<NTSTATUS> {
            let code = info.ExceptionRecord.ExceptionCode;
            let at = info.ExceptionRecord.ExceptionAddress as u64;
            self.current = tid;
            if code == EXCEPTION_SINGLE_STEP {
                if let Some((t, a)) = self.reinsert {
                    if t == tid {
                        self.poke(a, INT3);
                        self.reinsert = None;
                    }
                }
                if self.mode == Mode::Step {
                    self.mode = Mode::Run;
                    self.stopped("step");
                    return None;
                }
                return Some(DBG_CONTINUE);
            }
            if code == EXCEPTION_BREAKPOINT {
                if let Some((user, temp)) = self.bps.get(&at).map(|b| (b.user, b.temp)) {
                    let mut c = self.context(tid)?;
                    c.0.Rip = at;
                    self.set_context(tid, &c);
                    let reached = temp.map(|sp| c.0.Rsp >= sp).unwrap_or(false);
                    if user || reached {
                        let reason = if user { "breakpoint" } else if st.entry_temp == Some(at) { "entry point" } else { "step" };
                        self.stopped(reason);
                        return None;
                    }
                    // a deeper frame hit the temporary breakpoint: pass it
                    self.resume(Mode::Run);
                    return Some(DBG_CONTINUE);
                }
                if !st.initial_seen {
                    // the loader's own breakpoint: the image is mapped now
                    st.initial_seen = true;
                    if let Some(e) = st.entry_temp {
                        self.insert(e, false, Some(0));
                    }
                    return Some(DBG_CONTINUE);
                }
                if st.pausing {
                    st.pausing = false;
                    self.current = self.main_thread;
                    self.stopped("paused");
                    return None;
                }
                self.stopped("int3 in the program");
                return None;
            }
            if info.dwFirstChance != 0 {
                self.send(Event::Output(format!("first-chance exception {:#010x} at {:x} (passed to the program)", code as u32, at)));
                return Some(DBG_EXCEPTION_NOT_HANDLED);
            }
            st.fatal = true;
            self.stopped(format!("unhandled exception {:#010x}", code as u32));
            None
        }
    }

    struct Startup {
        initial_seen: bool,
        entry_temp: Option<u64>,
        pausing: bool,
        fatal: bool,
    }

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain([0]).collect()
    }

    pub fn run(cfg: Config, cmds: Receiver<Cmd>, out: Sender<Event>) {
        let path = std::path::absolute(&cfg.path).unwrap_or_else(|_| cfg.path.clone());
        let application = wide(path.as_os_str());
        let mut command: Vec<u16> = format!("\"{}\" {}", path.display(), cfg.args).encode_utf16().chain([0]).collect();
        let dir = path.parent().map(|d| wide(d.as_os_str()));
        let startup = STARTUPINFOW { cb: std::mem::size_of::<STARTUPINFOW>() as u32, ..unsafe { std::mem::zeroed() } };
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            CreateProcessW(
                application.as_ptr(),
                command.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                DEBUG_ONLY_THIS_PROCESS | CREATE_NEW_CONSOLE,
                std::ptr::null(),
                dir.as_ref().map(|d| d.as_ptr()).unwrap_or(std::ptr::null()),
                &startup,
                &mut pi,
            )
        };
        if ok == 0 {
            let _ = out.send(Event::Failed(last_error("cannot start the program")));
            return;
        }
        unsafe {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        let mut d = Dbg {
            process: std::ptr::null_mut(),
            threads: HashMap::new(),
            main_thread: pi.dwThreadId,
            current: pi.dwThreadId,
            bps: HashMap::new(),
            reinsert: None,
            mode: Mode::Run,
            delta: 0,
            symbols: false,
            out,
        };
        let mut st = Startup { initial_seen: false, entry_temp: None, pausing: false, fatal: false };
        let mut killed = false;
        loop {
            let mut ev: DEBUG_EVENT = unsafe { std::mem::zeroed() };
            if unsafe { WaitForDebugEvent(&mut ev, 30) } == 0 {
                // running: only pause, stop and breakpoint changes make sense
                loop {
                    match cmds.try_recv() {
                        Ok(Cmd::Pause) => {
                            st.pausing = true;
                            unsafe { DebugBreakProcess(d.process) };
                        }
                        Ok(Cmd::Stop) | Err(TryRecvError::Disconnected) if !killed => {
                            killed = true;
                            unsafe { TerminateProcess(d.process, 1) };
                        }
                        Ok(Cmd::SetBp(a)) => d.insert(a.wrapping_add(d.delta), true, None),
                        Ok(Cmd::ClearBp(a)) => d.remove(a.wrapping_add(d.delta)),
                        Ok(Cmd::Read(a, n)) => d.send(Event::Memory(a, n, d.read(a, n))),
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
                continue;
            }
            let (pid, tid) = (ev.dwProcessId, ev.dwThreadId);
            let mut status = Some(DBG_CONTINUE);
            match ev.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => {
                    let info = unsafe { ev.u.CreateProcessInfo };
                    d.process = info.hProcess;
                    d.threads.insert(tid, info.hThread);
                    d.delta = (info.lpBaseOfImage as u64).wrapping_sub(cfg.preferred_base);
                    if !info.hFile.is_null() {
                        unsafe { CloseHandle(info.hFile) };
                    }
                    d.send(Event::Started { pid, delta: d.delta });
                    for &a in &cfg.breakpoints {
                        d.insert(a.wrapping_add(d.delta), true, None);
                    }
                    st.entry_temp = cfg.entry.map(|e| e.wrapping_add(d.delta));
                    d.send(Event::Running);
                }
                CREATE_THREAD_DEBUG_EVENT => {
                    d.threads.insert(tid, unsafe { ev.u.CreateThread }.hThread);
                }
                EXIT_THREAD_DEBUG_EVENT => {
                    d.threads.remove(&tid);
                }
                LOAD_DLL_DEBUG_EVENT => {
                    let info = unsafe { ev.u.LoadDll };
                    if !info.hFile.is_null() {
                        let mut name = [0u16; 1024];
                        let n = unsafe { GetFinalPathNameByHandleW(info.hFile, name.as_mut_ptr(), name.len() as u32, 0) } as usize;
                        if n > 0 && n < name.len() {
                            let path = String::from_utf16_lossy(&name[..n]);
                            let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
                            d.send(Event::Module { base: info.lpBaseOfDll as u64, path: path.into() });
                        }
                        unsafe { CloseHandle(info.hFile) };
                    }
                }
                OUTPUT_DEBUG_STRING_EVENT => {
                    let s = unsafe { ev.u.DebugString };
                    let len = s.nDebugStringLength as usize;
                    let text = if s.fUnicode != 0 {
                        let b = d.read(s.lpDebugStringData as u64, len * 2);
                        String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
                    } else {
                        String::from_utf8_lossy(&d.read(s.lpDebugStringData as u64, len)).into_owned()
                    };
                    d.send(Event::Output(text.trim_end_matches(['\0', '\r', '\n']).to_string()));
                }
                EXCEPTION_DEBUG_EVENT => {
                    let info = unsafe { ev.u.Exception };
                    status = if killed { Some(DBG_EXCEPTION_NOT_HANDLED) } else { d.exception(tid, &info, &mut st) };
                }
                EXIT_PROCESS_DEBUG_EVENT => {
                    let code = unsafe { ev.u.ExitProcess }.dwExitCode;
                    if d.symbols {
                        unsafe { SymCleanup(d.process) };
                    }
                    unsafe { ContinueDebugEvent(pid, tid, DBG_CONTINUE) };
                    d.send(Event::Exited(code));
                    return;
                }
                _ => {}
            }
            // stopped: wait for the user
            while status.is_none() {
                let Ok(cmd) = cmds.recv() else {
                    killed = true;
                    unsafe { TerminateProcess(d.process, 1) };
                    status = Some(DBG_CONTINUE);
                    break;
                };
                match cmd {
                    Cmd::Continue => d.resume(Mode::Run),
                    Cmd::StepInto => d.resume(Mode::Step),
                    Cmd::StepOver => d.step_over(),
                    Cmd::RunTo(a) => {
                        d.insert(a.wrapping_add(d.delta), false, Some(0));
                        d.resume(Mode::Run);
                    }
                    Cmd::Stop => {
                        killed = true;
                        unsafe { TerminateProcess(d.process, 1) };
                    }
                    Cmd::SetBp(a) => {
                        d.insert(a.wrapping_add(d.delta), true, None);
                        continue;
                    }
                    Cmd::ClearBp(a) => {
                        d.remove(a.wrapping_add(d.delta));
                        continue;
                    }
                    Cmd::Read(a, n) => {
                        d.send(Event::Memory(a, n, d.read(a, n)));
                        continue;
                    }
                    Cmd::Pause => continue,
                }
                status = Some(if st.fatal { DBG_EXCEPTION_NOT_HANDLED } else { DBG_CONTINUE });
                d.send(Event::Running);
            }
            if let Some(s) = status {
                unsafe { ContinueDebugEvent(pid, tid, s) };
            }
        }
    }
}

#[cfg(all(test, windows, target_arch = "x86_64"))]
mod tests {
    use super::*;
    use rghidra::analysis::Analysis;
    use rghidra::loader::{load_file, LoadOptions};
    use std::time::Duration;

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
    fn breakpoints_and_steps_on_a_real_process() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/bin/test_pdb_pe64.exe");
        let prog = load_file(&path, &LoadOptions::default()).unwrap();
        let an = Analysis::run(&prog);
        let func = |n: &str| an.functions.values().find(|f| f.name == n).unwrap().entry;
        let (main, fill, sum) = (func("main"), func("fill"), func("sum_list"));
        let h = start(Config { path, args: String::new(), preferred_base: prog.image_base, entry: prog.entry, breakpoints: vec![main] });
        let delta = loop {
            if let Event::Started { delta, .. } = h.rx.recv_timeout(Duration::from_secs(20)).unwrap() {
                break delta;
            }
        };
        let at = |a: u64| a.wrapping_add(delta);

        let s = next_stop(&h).unwrap();
        assert_eq!((s.reason.as_str(), s.pc), ("entry point", at(prog.entry.unwrap())));
        h.send(Cmd::Continue);
        let s = next_stop(&h).unwrap();
        assert_eq!((s.reason.as_str(), s.pc), ("breakpoint", at(main)));
        assert_eq!(s.reg("RIP"), s.pc);
        // less than the 512 asked for when the stack ends sooner
        assert!(s.stack.len() >= 64, "{}", s.stack.len());

        // main starts with `sub rsp, imm`
        let sp = s.reg("RSP");
        h.send(Cmd::StepInto);
        let s = next_stop(&h).unwrap();
        assert!(s.pc > at(main) && s.pc < at(main) + 8, "{:x}", s.pc);
        assert!(s.reg("RSP") < sp);

        // original bytes are reported, not the int3
        h.send(Cmd::Read(at(main), 1));
        loop {
            if let Event::Memory(_, _, data) = h.rx.recv_timeout(Duration::from_secs(20)).unwrap() {
                assert_eq!(data[0], prog.memory.read_u8(main).unwrap());
                break;
            }
        }

        // run into fill(a, 8), then step over every instruction of main's next call
        // inside main's frame the entry stack pointer is the one seen on entry
        assert_eq!(s.frames[0].entry_sp, Some(sp), "{:x?}", s.frames);
        h.send(Cmd::SetBp(fill));
        h.send(Cmd::Continue);
        let s = next_stop(&h).unwrap();
        assert_eq!((s.reason.as_str(), s.pc), ("breakpoint", at(fill)));
        assert_eq!(s.frames[0], Frame { pc: at(fill), entry_sp: Some(s.reg("RSP")) });
        let caller = s.frames[1];
        assert!(an.functions[&main].blocks.values().any(|b| b.insns.contains(&(caller.pc - delta - 5))), "called from main: {:x?}", s.frames);
        assert_eq!(caller.entry_sp, Some(sp));
        assert_eq!(s.reg("RDX"), 8, "second argument of fill");

        let call = *an.functions[&main].blocks.values().flat_map(|b| b.insns.iter()).find(|a| {
            let i = &an.insns[a];
            i.mn == "CALL" && i.ops.first().and_then(|o| match o {
                rghidra::arch::x86::Operand::Rel(t) => Some(*t == sum),
                _ => None,
            }).unwrap_or(false)
        }).expect("call of sum_list");
        h.send(Cmd::RunTo(call));
        let s = next_stop(&h).unwrap();
        assert_eq!(s.pc, at(call));

        // main's array, located through the decompiler: fill has run by now
        let out = rghidra::decompiler::Decompiler::new(&prog, &an).decompile_full(main).unwrap();
        let a = out.places.iter().find(|p| p.name == "a").unwrap_or_else(|| panic!("{:?}", out.places));
        let rghidra::decompiler::Loc::Stack(off) = a.loc else { panic!("{:?}", a) };
        let addr = s.frames[0].entry_sp.unwrap().wrapping_add(off as u64);
        h.send(Cmd::Read(addr, 32));
        let data = loop {
            if let Event::Memory(_, _, data) = h.rx.recv_timeout(Duration::from_secs(20)).unwrap() {
                break data;
            }
        };
        let text = rghidra::values::format_bytes(&prog.types, &a.ty, &data, 0, &mut |_, _| None);
        assert_eq!(text, "{0, 3, 6, 9, 12, 15, 18, 21}");
        h.send(Cmd::StepOver);
        let s = next_stop(&h).unwrap();
        assert_eq!(s.pc, at(call) + an.insns[&call].len as u64, "{}", s.reason);
        assert_eq!(s.reg("RAX") as u32, 1, "sum_list returns argc");

        h.send(Cmd::Continue);
        assert_eq!(next_stop(&h).unwrap_err(), 0, "exit code");
    }

    #[test]
    fn pause_interrupts_a_running_process() {
        // cmd.exe in its own console waits for input forever
        let path = PathBuf::from(std::env::var("ComSpec").unwrap());
        let h = start(Config { path, args: String::new(), preferred_base: 0, entry: None, breakpoints: vec![] });
        std::thread::sleep(Duration::from_millis(500));
        h.send(Cmd::Pause);
        let s = next_stop(&h).unwrap();
        assert_eq!(s.reason, "paused");
        h.send(Cmd::StepInto);
        h.send(Cmd::Stop);
        loop {
            // the step may or may not finish before the thread blocks again
            match next_stop(&h) {
                Ok(_) => h.send(Cmd::Stop),
                Err(_) => break,
            }
        }
    }

    #[test]
    fn stop_kills_the_process() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/bin/test_pdb_pe64.exe");
        let prog = load_file(&path, &LoadOptions::default()).unwrap();
        let h = start(Config { path, args: String::new(), preferred_base: prog.image_base, entry: prog.entry, breakpoints: vec![] });
        next_stop(&h).unwrap();
        h.send(Cmd::Stop);
        assert!(next_stop(&h).is_err());
    }
}

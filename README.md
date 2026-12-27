# rghidra

A small Ghidra-like reverse-engineering tool written in Rust from scratch. The
disassembler and decompiler are its own; libraries are used for debug formats
(DWARF, PDB), the window and the Windows debug API.

It loads x86 / x86-64 binaries (ELF, PE, raw), disassembles them, discovers
functions and cross-references, lifts machine code into a P-code-style IR, and
decompiles functions to pseudo-C. It has a command line, an interactive shell
and a graphical code browser.

```
$ rghidra tests/bin/test_elf64.elf decompile classify
int classify(int param_1)
{
  int iVar1;

  iVar1 = -1;
  if (param_1 <= 5) {
    iVar1 = DAT_00100420[param_1];
  }
  return iVar1;
}
```

## Build

A ready Windows x64 build is on the
[releases page](https://github.com/QuFlax/rghidra/releases). From source:

```
cargo build --release
```

The binary is `target/release/rghidra` (`rghidra.exe` on Windows).

## GUI

```
rghidra program.exe gui
rghidra gui              # no file: a file chooser opens
```

This opens a native desktop window (egui / eframe).

Every panel (each list, Listing, Function Graph, P-code, Bytes, Decompile, the
results, Debugger, Script) works as in Dear ImGui:

* drag its tab to move it, stack it with others, or split an area;
* drag the tab **out of the window** to give the panel a window of its own
  (also: right-click the tab, **Open in Separate Window**);
* to put it back, drag the **≡ name** handle at the top of that window over the
  main window, press **Dock back**, or just close it;
* **Window > Panels** shows and hides panels, **Window > Reset Layout** restores
  the default.

The arrangement, separate windows included, is remembered between runs
(`layout.ron` next to the settings file).

Its layout:

* **Menu bar:**
  * **File:** Open (Ctrl+O), Open Recent, Reload and Re-analyze, Export
    (decompiled function or all functions as C, the listing as text, the
    function graph as Graphviz DOT, selected bytes as binary, the function or
    string list as CSV), Settings, Exit (Ctrl+Q).
  * **Search:** memory bytes or text (S), instruction text (Ctrl+F),
    functions, strings, symbols, imports, go to address (G), next and previous
    result (F3 / Shift+F3), references (X).
  * **Select:** whole function (Ctrl+A), basic block, clear (Esc), copy as text
    (Ctrl+C), copy bytes as hex (Ctrl+Shift+C), copy address, copy decompiled
    C, next and previous function (Ctrl+Down / Ctrl+Up), back and forward.
    Shift+click in the listing extends the selection.
  * **Window:** show or hide panels, switch views, zoom, full screen (F11),
    reset layout.
  * **Debug:** the built-in debugger and a GDB server connection (see
    [Debugger](#debugger)); also start the program in an external debugger
    (F9), with a breakpoint at the selected address (Ctrl+F9), or copy a
    breakpoint command for the debugger's console. Supported: x64dbg / x32dbg (picked by
    bitness), WinDbg, GDB, GDB against a remote gdbserver, or any program via
    a custom command template.
  * **Help:** keyboard shortcuts (F1), command-line usage, about.
* **Left:** functions, strings, imports, exports, symbols, memory blocks and
  *Types* (structs, unions, enums and typedefs; New type..., click to edit),
  with a filter box.
* **Center:** tabs for the *Listing* (labels, XREFs, comments, clickable
  operands), the *Function Graph* (control-flow graph with true/false/back
  edges; drag to pan, wheel to zoom), *P-code* and *Bytes* (hex view).
* **Right:** the *Decompiler*, with syntax highlighting. Click a function or
  global to go there; click a variable to highlight all its uses.
* **Linked cursor:** clicking a C line selects and highlights the instructions
  it was built from in the listing and the graph; selecting an instruction
  highlights its C line and scrolls to it.
* **Arrow keys:** in the panel clicked last. Listing: Up/Down and PageUp/PageDown
  move by instruction (Shift selects a range). Bytes: arrows move by byte and by
  row. Decompile: Up/Down move by line, Left/Right step through the names on it.
* **Names from library calls:** a variable that holds the result of a known
  call is named after it (`h_shell32`, `pfn_SHGetSpecialFolderPathW`, `hFile`,
  `pMem`), and a global that keeps it gets a `g_` name in every view.
* **Context menus** (right-click): in the listing (comment, cross references,
  copy, breakpoint), on labels, function names and operands (go to, rename, edit
  signature, set data type), in the decompiler (rename or retype a variable,
  edit a signature, set a data type, edit a type, select a line's instructions,
  set a breakpoint, copy), in the graph and in the left lists.
* **Bottom:** references to the selected address, search results, program info
  and the debugger.

**Settings** (File > Settings): theme (dark, light or follow the system),
fonts and scale, listing columns, graph block size, and the debugger: its
executable (Browse or Detect), argument templates and remote target. Templates
use the placeholders `{file} {dir} {module} {modfile} {addr} {rva} {base}
{args} {remote}`; `{addr}` is the selected address (the entry point if nothing
is selected). Note that addresses in rghidra use the file's preferred image
base, so with ASLR or PIE the WinDbg/x64dbg templates use `{module}+{rva}`.

Other keys: `L` rename and `;` comment. Renames, comments, types, signatures
and variable changes are saved to the project file immediately. Settings (font size, interface scale, listing
columns, graph block size, recent files) are stored in
`%APPDATA%\rghidra\settings.txt` (`~/.config/rghidra/settings.txt` elsewhere).

## Debugger

**Running a program executes it on this computer.** Debug only files you trust,
or run rghidra inside a virtual machine when you analyze unknown ones.

| Key | Action |
|---|---|
| F5 / Shift+F5 | run or continue / stop (kills the program) |
| F6 | pause |
| F7 / F8 | step into / step over |
| F4 | run to the selected instruction |
| F2 | toggle a breakpoint |

The **built-in debugger** runs 64-bit PE programs on 64-bit Windows. While
stopped, the current instruction is highlighted in the listing and in the
decompiler, and the *Debugger* tab shows variables, the call stack, registers
(changed ones in red), the stack with symbols, breakpoints and a log. Addresses
in system DLLs are named after their exports (`ntdll!RtlUserThreadStart+0x21`).

**Variables** of the function in the decompiler are read by their types:
numbers, enums, strings, arrays, and structs behind pointers. They are also
shown after the current C line and when the mouse is over a name. Clicking a
frame of the call stack shows that function's variables. What cannot be known
is left out or marked:

* values kept only in registers (`iVar1` and the like) are not shown;
* a register parameter the function never stores is known only if execution
  stopped on the function's first instruction (set a breakpoint there);
* optimized code may reuse a stack slot, so a local can show a stale value.

ASLR is handled: everything is shown
at the addresses of the file. Without breakpoints a run stops at the entry
point. Program arguments are set in Settings > Debugger. Breakpoints are saved
in the project file.

**GDB remote** (Debug > Connect to GDB Server) talks to `gdbserver`, QEMU and
other gdb stubs, x86 and x86-64, at the *Remote target* from the settings:

```
gdbserver localhost:1234 program.exe
```

A position-independent program is located through the server's auxiliary vector
(Linux `gdbserver`); where a server offers none, the file's own addresses are
assumed. Breakpoints changed while the program runs apply at the next stop.
Over GDB there is no call stack and no DLL names, and variables are read only
for the innermost function when it uses a frame pointer.
This was tested against the 32-bit Windows `gdbserver` of MinGW; Linux
`gdbserver` and QEMU have not been tried.

Not supported yet: 32-bit programs and attaching to a process in the built-in
debugger, watchpoints, editing registers or memory, choosing a thread.

## C++

Mangled names (MSVC and Itanium) are shown in readable form, without parameter
lists: `geo::Rect::area`. From RTTI, rghidra recovers the classes, their bases
and their virtual tables, also in stripped binaries, as long as RTTI was
compiled in (`/GR`, no `-fno-rtti`). Tables are labelled `Class::vftable`, and
virtual methods with no other name become `Class::vf0`, `vf1`, ... (RTTI does
not keep method names). See the `classes` command and the **Classes** tab.

## Patching

In the window: right-click an instruction, then **Assemble…** (Ctrl+Shift+G),
**Patch bytes…**, **Replace with NOPs** or **Revert patch**. Patched
instructions have a red address. **File > Save Patched Binary** writes a copy of
the file with the changes; an existing file is never overwritten.

```
rghidra prog.exe asm 140001020 "mov eax, 1; ret"
rghidra prog.exe patch 140001030 "90 90"
rghidra prog.exe patches
rghidra prog.exe export prog_patched.exe
```

* The assembler reads the syntax the listing prints, including names
  (`call fill`, `lea rcx,[s_hello_140003000]`). It covers the general-purpose
  integer instructions, not x87 or SSE/AVX; `db 0f 28 c1` puts in any bytes.
* If the new code ends inside an old instruction, the rest of it is filled with
  NOPs. A longer code runs into the following instructions.
* Patches are kept in the project file. A PE checksum is updated if there was
  one; a digital signature of the file becomes invalid.
* The debugger runs the file on disk: to debug a patched program, save it and
  open the saved copy.

## Jumping into your own code

`hook` (right-click an instruction, **Jump to own code…**; in scripts
`hook(addr, code)`) makes the program run your instructions at a chosen place
and then carry on:

```
rghidra program.exe hook 1400010bf "mov edx, 7"
rghidra program.exe export program_patched.exe
```

The instruction at the address is replaced by a 5-byte `jmp` to your code.
After your code come the instructions the jump overwrote, adjusted to their new
place, and a `jmp` back:

```
1400010bf  JMP  140008000          140008000  MOV  EDX,0x7     ; yours
                                   140008005  CALL printf      ; moved here
1400010c4  XOR  EAX,EAX    <-----  14000800a  JMP  1400010c4   ; back
```

* A line `original` puts the overwritten instructions where you want them; a
  line `replace` leaves them out.
* Your code must keep the registers and flags it changes. Before a `call` on
  x64, keep RSP aligned to 16 and reserve 32 bytes of shadow space.
* A PE file gets a new 4 KB section, `.rghook`. In other files the code goes
  into padding between functions, which holds only short pieces.
* In a 32-bit EXE with relocations, ASLR is switched off so that absolute
  addresses stay right. Signatures stop being valid, and exceptions cannot
  unwind through the added code.
* **Revert patch** (`unpatch`) on the jump or on your code removes both.

## Replacing imports

Make a program use your code instead of a function it imports (right-click in
the **Imports** list; in scripts `redirect` and `reimport`).

**With your own DLL** (PE files), written in C, C++, Rust or anything else that
can export a function with the same arguments:

```
clang -shared -o hook.dll examples/hook_dll.c
rghidra program.exe reimport strcpy hook.dll my_strcpy
rghidra program.exe export program_patched.exe
```

Windows now takes that one function from `hook.dll`; keep the DLL next to the
program. The other imports stay as they were. Leave the last argument out if
the function has the same name in your DLL.

**With a few instructions**:

```
rghidra program.exe redirect IsDebuggerPresent "xor eax, eax"
rghidra program.exe redirect malloc "add rcx, 0x40; original"
```

The code replaces the whole function, so it gets the function's arguments; a
`ret` is added at the end. A line `original` goes on in the real function and
`call original` calls it (mind the stack alignment). Every `call` and `jmp`
through the import's pointer and every `mov reg, [pointer]` found by the
analysis is changed; other uses are reported. Code the analysis did not find,
and pointers obtained with `GetProcAddress`, still reach the real function.

`rghidra program.exe unpatch NAME` restores an import. The import table rebuilt
by `reimport` is shared, so restoring one such import restores all of them.

## Editing the C and compiling it back

In the **Decompile** panel press **Edit C…**. The editor holds the
function with the declarations it needs (types, called functions, global
variables). Change it, then:

* **Save to file…** compiles, puts the code into the program (over the old
  function if it fits, else in `.rghook`) and saves it as a new file.
* **Save C…** saves the text of the editor.
* **Show bytes** only compiles; then choose what happens to the bytes:

| Choice | Effect |
|---|---|
| Replace in place | written over the old function, if it is not longer |
| New section + jump | placed in `.rghook`; the old function jumps there |
| Copy hex / Save bytes… | nothing is patched |

The same on the command line:

```
rghidra program.exe csource fill > fill.c
rghidra program.exe compile fill fill.c            # only compile and report
rghidra program.exe compile fill fill.c jump       # or: replace, bytes out.bin
```

* Needs **clang** (LLVM): on `PATH`, in `C:\Program Files\LLVM`, or named by
  `RG_CLANG`. PE files only, x86 and x86-64.
* Decompiled code is not always valid C. Compiler errors are shown with their
  line numbers; fix the lines or declarations they point at.
* The code can call the program's functions and imports and use its globals.
  String constants come along; new global or static variables do not.
* The stack cookie check is left out, and exceptions cannot unwind through the
  new code.
* The result behaves like your C, not like the old machine code: if the
  decompiler got something wrong, so will the program. Test it.

## Analyzers

**Analysis** menu or the **Analyzers** panel; on the command line `analyze`,
`coverage`, `trace`.

Static (`rghidra FILE analyze [NAME]`):

| Name | Looks for |
|---|---|
| `security` | ASLR, DEP/NX, Control Flow Guard, stack cookies, signature; PIE, NX stack, RELRO, canaries for ELF |
| `entropy` | compressed or encrypted sections, packer section names, writable code, overlay |
| `crypto` | tables and constants of AES, SHA, MD5, CRC-32, ChaCha, TEA, Base64 |
| `imports` | what the imports allow: other processes, network, registry, keyboard, ... |
| `danger` | calls of `strcpy`, `gets`, `sprintf`, `system` and the like |
| `strings` | URLs, IP addresses, registry keys, file paths, credential words |
| `antidebug` | `IsDebuggerPresent`, `RDTSC`, `CPUID`, reads of the PEB |
| `metrics` | size, the most complex functions, recursion, unreferenced functions |

A finding is a place to look at, not proof of a bug or of malice: the C runtime
alone triggers several.

Dynamic, for 64-bit Windows programs. **They run the program on your computer
without any sandbox**, so never use them on a file you do not trust:

* `rghidra FILE coverage [ARGS]`: which basic blocks and functions executed;
  in the window the executed instructions get a green address.
* `rghidra FILE trace [ARGS]`: calls of imported and linked library functions
  with their first four arguments and strings. Calls through pointers are not
  seen, floating-point arguments are not read, and one place is logged at most
  200 times.

A run is stopped after 60 seconds (120 in the window, or with **Stop**). In the
window the program's arguments are those of the debugger settings.

## Scripting

Scripts are written in [Rhai](https://rhai.rs). Run one with
`rghidra FILE script x.rhai [ARGS...]` or **File > Run Script...** (the output is
in the **Script** tab). `examples/overview.rhai` is a short example.

| Function | Result |
|---|---|
| `info()` | map: `name`, `format`, `bits`, `entry`, `image_base` |
| `functions()` | `#{name, addr, size}` |
| `classes()` | `#{name, bases, vtables: [#{addr, offset, methods}]}` |
| `strings()`, `imports()` | `#{addr, value}`, `#{name, library, addr}` |
| `addr(name)`, `name(a)`, `hex(n)` | conversions |
| `decompile(f)` | pseudo-C |
| `disasm(a)`, `instructions(f)` | `#{addr, len, mnemonic, text}` |
| `xrefs_to(a)` | `#{from, kind}` |
| `read(a, n)`, `search("48 8b ??")` | bytes; addresses |
| `rename(a, name)`, `comment(a, text)` | saved in the project |
| `asm(a, code)`, `patch(a, bytes)`, `save(path)` | patching |
| `hook(a, code)` | [jump into your own code](#jumping-into-your-own-code); returns its address |
| `redirect(name, code)`, `reimport(name, dll)` | [replace imports](#replacing-imports) |
| `analyze()` | `#{analyzer, severity, addr, text}` of the static analyzers |
| `ARGS` | arguments from the command line |

`a` and `f` are an address or a name. A script cannot read or write files; the
only exception is `save`, which creates a new file. A changed listing (after
`asm` or `patch`) is re-analyzed when the script ends. In the window a script is
stopped after 50 million operations.

## Usage

```
rghidra [OPTIONS] <FILE> [COMMAND [ARGS...]]
```

With no command, rghidra starts an interactive shell (`rghidra> `).

| Command | Description |
|---|---|
| `info` | Program summary: format, arch, entry, counts |
| `sections` | Memory blocks and permissions |
| `symbols [FILTER]` | Symbol table |
| `imports` / `exports` | Imported / exported functions |
| `functions [FILTER]` | Discovered functions (thunk / noreturn / switch flags) |
| `strings [MINLEN]` | ASCII and UTF-16 strings with reference counts |
| `disasm <ADDR> [N]` | Linear disassembly |
| `listing <FUNC>` | Annotated function listing with labels, XREFs and comments |
| `decompile <FUNC\|all>` | Pseudo-C |
| `pcode <FUNC>` | IR for each instruction |
| `cfg <FUNC>` | Control-flow graph as Graphviz `dot` |
| `xrefs <ADDR>` | References to and from an address |
| `calls <FUNC>` | Callees and callers |
| `hexdump <ADDR> [LEN]` | Raw bytes |
| `search <PATTERN>` | Bytes with wildcards (`48 8b ?? 05`) or `"text"` |
| `rename <ADDR> <NAME>` | Rename a function or label |
| `comment <ADDR> <TEXT>` | Attach a comment to an instruction |
| `types [FILTER]` | Data types from debug information and the project, as C |
| `classes [FILTER]` | C++ classes, bases and virtual methods |
| `asm <ADDR> <CODE>` / `patch <ADDR> <HEX>` | Change instructions / bytes |
| `unpatch <ADDR>` / `patches` | Undo a patch / list them |
| `export <OUT>` | Write a patched copy of the file |
| `script <FILE.rhai> [ARGS]` | Run a script (see [Scripting](#scripting)) |
| `analyze [NAME]` / `coverage` / `trace` | [Analyzers](#analyzers) |
| `csource <FUNC>` / `compile <FUNC> <FILE.c>` | [Edit and compile](#editing-the-c-and-compiling-it-back) |
| `gui` | Graphical code browser (see above) |

An `ADDR` can be a hex address (`0x401000` or `401000`), a symbol or function
name, a Ghidra-style default name (`FUN_00401000`, `LAB_...`, `DAT_...`), or
`entry`.

Options:

* `--raw x86|x64`: load the file as a raw binary.
* `--base ADDR`: base address for a raw binary.
* `--project PATH`: use a different project file.
* `--no-project`: don't read or write a project file.

Renames and comments go into a plain-text sidecar file, `<FILE>.rgproj`. It is
loaded automatically the next time you open the file:

```
# rghidra project
rename 00101560 my_fib
comment 00101565 recursive call
type 00000000 struct pt { int x; int y; };
data 00104010 struct pt
proto 00101590 int sum_array(struct pt *items, int count);
var 00101590 iVar1 total long
bp 00101681
patch 00101690 9090
```

`type` declares C types (struct, union, enum, typedef; `field @ 0x10;` pins an
offset and `} @ 0x40;` the size), `data` types a global, `proto` sets a
function signature (`stdcall` in front marks callee cleanup on x86), and `var`
renames or retypes a decompiler variable: function, automatic name, new name
(`-` keeps it), type (`-` keeps it).

Examples:

```
rghidra prog.exe functions
rghidra prog.exe listing main
rghidra prog.exe cfg main > main.dot && dot -Tsvg main.dot -o main.svg
rghidra --raw x64 --base 0x1000 shellcode.bin disasm 0x1000 50
```

## Architecture

```
crates/core   (library "rghidra")
  loader/       ELF (32/64, relocations, PLT/GOT), PE (PE32/PE32+, imports,
                exports, .pdata, COFF symbols), raw
  memory.rs     memory blocks with permissions, reads, pattern search
  program.rs    Program: memory + symbols + imports (synthetic EXTERNAL block)
  arch/x86/     decoder (legacy/REX/VEX prefixes, x87, SSE/AVX names),
                Intel-syntax formatter, lifter to P-code
  pcode.rs      Ghidra-style varnodes (const/register/unique/ram) and opcodes
  analysis/     recursive-descent function discovery, basic blocks, thunks,
                non-returning function propagation, switch-table recovery,
                cross-references, string discovery
  decompiler/   expr.rs       expression IR plus simplification rules (flags
                              to comparisons, magic-number division, ...)
                mod.rs        liveness, calling conventions (SysV, Win64,
                              cdecl/stdcall), parameter/return recovery,
                              stack variables, per-block symbolic execution
                structure.rs  dominators, post-dominators, loops; emits
                              if/else, while, do-while, switch, goto
                render.rs     C printer
  values.rs     typed display of values in a stopped process
  cpp.rs        demangling, RTTI, virtual tables
  analyzers.rs  static analyzers
  recompile.rs  edited C back into the program
  patch.rs      patches and writing the patched file
                (arch/x86/asm.rs is the assembler)
  project.rs    persisted user annotations
crates/cli      (binary "rghidra")
  main.rs       command line and interactive shell
  native.rs     desktop GUI (egui / eframe, rfd file dialogs)
  native/       dockable panels, the debugger, patching and scripts in the window
  script.rs     Rhai scripting
  trace.rs      coverage and library call tracing
  live.rs       built-in Windows debugger (Win32 debug API)
  gdb.rs        GDB remote protocol client
  debugger.rs   external debugger presets, templates and launching
```

The decompiler follows Ghidra's ideas in a simpler form:

1. Each instruction is lifted to P-code.
2. Register liveness decides which values must survive block boundaries.
3. Blocks are executed symbolically, which folds P-code into expression trees
   and rewrites x86 flag logic (`SF != OF` after `CMP`) as `a < b`.
4. The stack pointer is tracked as `entry_sp + k`, which gives named
   `local_XX` / `param_N` stack variables.
5. The calling convention recovers call arguments and return values. Printf-like
   calls get their argument count from the format string.
6. The control-flow graph is structured into C statements.

## Types and debug information

When a file is loaded, rghidra imports what the compiler left in it:

* **DWARF** (ELF and MinGW PE): function names, prototypes, parameters and
  locals (frame-base relative), global variables, structs, unions, enums and
  typedefs.
* **PDB** (MSVC and clang-cl): found through the path recorded in the PE file,
  or `<name>.pdb` next to the executable: functions, prototypes, locals,
  globals and types.
* **Prototype database** (`crates/core/src/protos.rs`): about 225 C library
  and Win32 functions, used for imports and for statically linked copies, so
  call sites get argument counts and types, `stdcall` cleanup and variadics.

The decompiler uses all of it: parameter and variable names, `p->field`,
`p[i]`, `&p->field`, array and struct locals (`int a[8]`, `a[3]`), enum constant
names, typed call arguments and return values. Without debug information it
still infers `T *` for variables that are only dereferenced with one access
size. Use the context menus to give a function a signature, retype or rename a
variable, type a global, or edit a struct.

## Limitations

* x86 and x86-64 only.
* Type inference is local: it follows prototypes, debug information, loads and
  stores through pointers, and simple assignments. There is no whole-program
  propagation, C++ classes are not data types yet (no `this->field`, virtual
  calls are not resolved, member functions from a PDB are not typed) and
  no bit-fields. Parameters passed in floating-point registers are skipped when
  counting arguments.
* Locals from debug information are found for frame-base addressing (`rbp`,
  CFA, `rsp` after the prologue). Functions that realign the stack (`main` in
  some MinGW builds) keep their automatic `local_N` names.
* Library functions linked statically into a binary are not identified by
  signature (Ghidra has Function ID for this); they are recognised by name.
* The decompiler is not in SSA form. It does the useful part of SSA as data-flow
  passes: reaching definitions split a reused variable into independent
  variables, available-copy propagation removes `x = y` chains and constants,
  and liveness removes dead assignments. Stack variables and globals are left
  alone because their addresses may escape. Irreducible control flow still
  falls back to `goto`.

## Tests

Test sources are in `tests/bin`. The programs built from them are not in the
repository; many tests need them (`test.c` is built with
clang and gcc as ELF64, PE64 and PE32 at `-O0` and `-O1`). `test_types.c` has
structs, an enum and arrays; `test_dwarf_pe32.exe` (MinGW, DWARF) and
`test_pdb_pe64.exe` with `cl.pdb` (MSVC, PDB) are built from it and check the
debug-information import end to end. The debugger tests start the test programs
for real; those for GDB remote run only where `C:\MinGW\bin\gdbserver.exe` is
installed. The decoder was
cross-checked against `llvm-objdump` on Windows system DLLs. The decompiler was
run over every function of `kernel32.dll`, `ntdll.dll` and `ucrtbase.dll`.

## License

[Apache License 2.0](LICENSE).

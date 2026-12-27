# rghidra roadmap

Ideas for improving rghidra, grouped by area and sorted inside each group from
most to least useful. Effort: S = a day or less, M = a few days, L = a week or
more.

## 1. Debugger

Done: a Windows debugger for x64 programs (run, pause, step into/over, run to,
breakpoints from the listing and decompiler, ASLR, registers, stack, call
stack, DLL export names, typed variable values in the decompiler) and a GDB
remote client for x86 and x86-64.

| Idea | Effort |
|---|---|
| Memory view in the debugger, following a register or a stack slot; editing registers and memory | M |
| Values of register variables (`iVar1`): track which register holds each variable at each instruction | M |
| Expand structs and arrays as a tree, watch expressions, a module list | M |
| Call stack over GDB remote | S |
| Conditional breakpoints, hit counts, logging breakpoints; hardware watchpoints | M |
| Attach to a running process; 32-bit (WOW64) programs; choosing a thread | M |
| Tracing: record executed blocks and colour them in the graph (coverage) | M |
| Try the GDB client with Linux `gdbserver` and QEMU; base address field for targets without an auxiliary vector | S |
| Current instruction highlighted in the function graph | S |
| Synchronisation with an external x64dbg session (like ret-sync) | M |

## 2. Analysis

| Idea | Effort |
|---|---|
| ~~Data-type manager~~ (done: Types tab, struct editor, data types, signatures) | - |
| ~~PDB / DWARF import~~ (done) | - |
| PDB: member functions, `S_DEFRANGE` locals of clang, inlinees; DWARF: location lists | M |
| Library function identification (FLIRT-style signatures, or hashing the way Ghidra's Function ID does) | M |
| ~~Windows API prototypes~~ (done: ~225 libc and Win32 functions); more of them, and loading `.h` files | S |
| ~~C++: RTTI, vtables, demangling~~ (done) | - |
| C++: class layouts as data types (`this->field`), resolving virtual calls | M |
| Better function discovery: `.eh_frame` for ELF, prologue scanning, tail-call detection | M |
| More architectures: ARM / AArch64 first, then MIPS and RISC-V (the P-code layer makes the decompiler reusable) | L |
| Mach-O loader | M |

## 3. Decompiler

| Idea | Effort |
|---|---|
| ~~Copy propagation and variable splitting~~ (done as data-flow passes); a real SSA form with phi nodes would also allow value numbering | M |
| ~~Local type propagation, `p->field`~~ (done); whole-program propagation through call signatures | M |
| `for` loop recovery, `else if` chains, `switch` on strings | M |
| ~~Editable signatures and variable types from the GUI~~ (done) | - |
| Stack-string and constant-array recognition | S |

## 4. GUI

| Idea | Effort |
|---|---|
| ~~Context menus~~ (done) | - |
| ~~Linked cursor between the decompiler and the listing~~ (done) | - |
| Call graph view (callers and callees of a function, a few levels deep) | M |
| Bookmarks and a navigation history panel | S |
| Several files open at once in tabs | M |
| ~~Patching: assembler, byte editing, saving the patched file~~ (done) | - |
| Assembler: x87 and SSE/AVX; adding code that does not fit (a new section) | M |
| Background analysis in a thread with a progress bar, so very large binaries never freeze the window | M |
| Entropy and section overview strip (like a minimap) on the side of the listing | S |
| Russian translation of the interface | S |

## 5. Projects and collaboration

| Idea | Effort |
|---|---|
| Project file with bookmarks and settings (names, comments, types and breakpoints are saved already) | S |
| Undo / redo for renames, comments and type changes | M |
| Diff of two versions of a binary (matching functions by hashes and call graph) | L |

## 6. Scripting and automation

| Idea | Effort |
|---|---|
| ~~Embedded scripting (Rhai)~~ (done) | - |
| Scripts in the window on a background thread, with a Stop button; a script editor | S |
| Plugin API in Rust (dynamic libraries) | M |
| Headless batch mode: run a script over many files and write JSON reports | S |
| JSON output for the CLI commands, so other tools can consume them | S |

## 7. Quality

| Idea | Effort |
|---|---|
| Comparison tests against Ghidra's output on a corpus of binaries | M |
| Fuzzing of the loaders and the x86 decoder (`cargo fuzz`) | S |
| Benchmarks for analysis and decompilation of large DLLs | S |
| Continuous integration on Windows and Linux | S |

## Suggested order

1. ~~Context menus and the linked decompiler/listing cursor~~ - done.
2. ~~PDB / DWARF import and Windows API prototypes~~ - done.
3. ~~Built-in Windows debugger, then the GDB remote protocol~~ - done.
4. ~~Copy propagation and type propagation in the decompiler~~ - done (data-flow
   passes, not a full SSA form).
5. ~~Data-type manager and structs~~ - done.
6. ~~Scripting (Rhai)~~ - done. Next: JSON output and headless batch mode.

After that:

7. ~~Debugger: values in the decompiler, call stack and module symbols~~ - done.
   Next for the debugger: memory view, editing, attach.
8. ~~C++ (RTTI, demangling)~~ - done. Library function identification
   (FLIRT-style) is left.
9. ~~Patching with an assembler~~ - done. A call graph view is left.
10. ARM / AArch64.

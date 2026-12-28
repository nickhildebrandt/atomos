# The runtime's files

What `tests/runtime.rs` reads: two files the recipe `llvm-runtimes` ships,
two programs linked against the root they make, and the breaker of its
import and `.comment` checks, each kept as a header skeleton. They were
made on a build VM (atomos-build5, 2026-12-28) by the
toolchain's runtime passes as the plan prints them, by the official
Clang 23.1.8, against a stand-in of the line's root: glibc 2.44 at the
recipe's commit and Linux 7.3.10's headers, built with Debian's GCC (the
study debianbuild's build A), as passes 6 and 7 make them. libc++'s
hardening mode was `extensive`, the toolchain's (measurement 0480).

| File | What it is |
| --- | --- |
| `libunwind.so.1.0` | llvm-libgcc's libunwind: the file `libgcc_s.so.1` reaches |
| `libc++.so.1.0` | libc++ with libc++abi linked in |
| `cxxthrow` | a C++ program that throws through 20 frames 1000 times: compiled against the root with the line's profile, linked by the root's link line, `-stdlib=libc++ --unwindlib=libgcc` |
| `rusty` | a Rust program that catches 1000 panics: the official rustc 1.101.0 with its standard library as shipped, linked by the official Clang with the root's link line |
| `cxxthrow-libstdcxx` | the breaker: `cxxthrow`'s source built by the VM's Debian GCC 14 (`g++ -O2`) against Debian's libstdc++ -- what no file of the line is |

**A header skeleton** keeps the ELF header, the program headers, and the
bytes of the sections the loader reads for a file's names, symbols,
versions and protections -- `.interp`, `.note.*`, `.gnu.hash`, `.dynsym`,
`.dynstr`, `.gnu.version`, `.gnu.version_d`, `.gnu.version_r` and
`.dynamic` -- at their offsets; every other byte is zero, and the file is
cut after its last segment, past which the loader reads nothing (the debug
sections lay there). Past that end it keeps the file's `.comment` section
whole -- what the compilers and linkers that made it say of themselves --
with a table of section names and four section headers (none,
`.comment`, the dynamic segment as `.dynamic`, the names), so that
`atomos_elf::comments` reads it as from the file and a reader that trusts
section headers finds the dynamic section; the file's other section
headers are gone. `readelf -D -s` of each library's skeleton, and of
`cxxthrow-libstdcxx`'s, lists the same symbols -- each its value, type,
binding, name and version, defined or not; a defined symbol's section
number names sections the skeleton does not keep -- as `readelf
--dyn-syms` of the file (271 for libunwind, 2521 for libc++, 24 for the
breaker). For `cxxthrow` and `rusty`, which export nothing, `readelf -D`
finds no symbol table by their hash table, which counts exported symbols
only; the one ELF reader reads their imports through `DT_SYMTAB` and the
versions, as the loader does.

Measurement 0480 says how they ran -- the probes, the breakers, and the
loader's trace -- and its `method.md` holds the lab's script, the
skeletons' maker (`skeleton.py`) and the programs' sources as they ran.

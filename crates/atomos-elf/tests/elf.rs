// SPDX-License-Identifier: Apache-2.0

//! The ELF reader, held to what `readelf` says of real programs and
//! libraries -- the build VM's Debian binaries; the base's own, the proof
//! recipes' outputs, wait for roadmap M24.70 (2026-12-24) -- and its
//! closure to what the dynamic loader itself loads (`ld.so --list`).

use std::collections::BTreeMap;

/// The interpreter and the needed libraries, as `readelf` prints them.
fn readelf(path: &str) -> (Option<String>, Vec<String>) {
    let out = atomos_testkit::run::command("readelf")
        .args(["--program-headers", "--dynamic", "--wide", path])
        .output()
        .expect("readelf is installed; the mechanism stage checks for it");
    let said = String::from_utf8_lossy(&out.stdout);
    let interpreter = said.lines().find_map(|line| {
        line.trim()
            .strip_prefix("[Requesting program interpreter: ")
            .and_then(|rest| rest.strip_suffix(']'))
            .map(str::to_owned)
    });
    let needed = said
        .lines()
        .filter(|line| line.contains("(NEEDED)"))
        .filter_map(|line| {
            line.split_once("Shared library: [")
                .and_then(|(_, rest)| rest.strip_suffix(']'))
                .map(str::to_owned)
        })
        .collect();
    (interpreter, needed)
}

/// Verifies: REQ-IMAGE-1. Technique: differential. Oracle: reference.
/// What the reader says a binary asks of the loader -- its interpreter, its
/// libraries, its own name and where it looks -- is what `readelf` reads of it
/// (decision 0039, M15.62). Held to: binutils' readelf.
#[test]
#[ignore = "an oracle: needs readelf, and the mechanism stage runs it"]
fn readelf_and_the_reader_agree_on_what_programs_and_libraries_ask_of_the_loader() {
    let mut searching = 0;
    for path in binaries() {
        let path = path.as_str();
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let read = atomos_elf::read(&bytes).unwrap_or_else(|why| panic!("{path}: {why}"));
        let (interpreter, needed) = readelf(path);
        assert_eq!(read.interpreter, interpreter, "{path}");
        assert_eq!(read.needed, needed, "{path}");
        let dynamic = readelf_dynamic(path);
        let said = |tag: &str| dynamic.get(tag).cloned();
        let directories = |tag: &str| {
            said(tag).map(|value| value.split(':').map(str::to_owned).collect::<Vec<_>>())
        };
        assert_eq!(read.soname, said("SONAME"), "{path}");
        assert_eq!(read.runpath, directories("RUNPATH"), "{path}");
        // The loader reads no DT_RPATH beside a DT_RUNPATH.
        let rpath = directories("RPATH").filter(|_| read.runpath.is_none());
        assert_eq!(read.rpath, rpath, "{path}");
        searching += usize::from(read.runpath.is_some());
    }
    // systemd's programs, which every base carries, search a DT_RUNPATH.
    assert!(searching > 0, "no binary read had a DT_RUNPATH");
}

/// The programs and libraries the oracles read: the base's programs and
/// libraries on the machine the test runs on, one with a `DT_RUNPATH`
/// (systemd's), one with dlopen notes (systemd's shared library), and a
/// program Rust built, this test itself. One the machine lacks is passed
/// by.
fn binaries() -> Vec<String> {
    let mut out: Vec<String> = [
        "/usr/bin/ls",
        "/usr/bin/ssh",
        "/usr/bin/busctl",
        "/usr/lib/x86_64-linux-gnu/libc.so.6",
        "/usr/lib/x86_64-linux-gnu/libssl.so.3",
        "/usr/lib/x86_64-linux-gnu/libz.so.1",
        "/usr/lib/x86_64-linux-gnu/libdbus-1.so.3",
        "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    ]
    .map(str::to_owned)
    .to_vec();
    out.extend(
        std::fs::read_dir("/usr/lib/x86_64-linux-gnu/systemd")
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path().to_string_lossy().into_owned())
            .filter(|path| path.contains("libsystemd-shared")),
    );
    out.push(
        std::env::current_exe()
            .expect("the test knows where it is")
            .to_string_lossy()
            .into_owned(),
    );
    out
}

/// The dynamic section's `SONAME`, `RUNPATH` and `RPATH`, as `readelf`
/// prints them, by their tags.
fn readelf_dynamic(path: &str) -> BTreeMap<String, String> {
    let out = atomos_testkit::run::command("readelf")
        .args(["--dynamic", "--wide", path])
        .output()
        .expect("readelf is installed; the mechanism stage checks for it");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let (tag, rest) = line.split_once('(')?.1.split_once(')')?;
            let value = rest.split_once(": [")?.1.strip_suffix(']')?;
            Some((tag.to_owned(), value.to_owned()))
        })
        .collect()
}

/// Each dynamic symbol as `readelf --dyn-syms` prints it: whether it is
/// defined, its name, its version and whether that is hidden, its type,
/// binding, visibility and size -- of the defined ones those another object
/// may bind to.
type Said = (
    bool,
    String,
    Option<(String, bool)>,
    String,
    String,
    String,
    u64,
);

fn readelf_symbols(path: &str) -> Vec<Said> {
    let out = atomos_testkit::run::command("readelf")
        .args(["--dyn-syms", "--wide", path])
        .output()
        .expect("readelf is installed; the mechanism stage checks for it");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let [number, _, size, kind, binding, visibility, index, name, ..] = words.as_slice()
            else {
                return None;
            };
            if !number.ends_with(':') || number == &"0:" || number == &"Num:" {
                return None;
            }
            let defined = *index != "UND";
            if defined
                && (!matches!(*binding, "GLOBAL" | "WEAK" | "UNIQUE")
                    || !matches!(*visibility, "DEFAULT" | "PROTECTED"))
            {
                return None;
            }
            let (name, version) = match name.split_once("@@") {
                Some((name, version)) => (name, Some((version.to_owned(), false))),
                None => match name.split_once('@') {
                    Some((name, version)) => (name, Some((version.to_owned(), defined))),
                    None => (*name, None),
                },
            };
            // A definition at its object's own name is unversioned, as
            // the base version is.
            Some((
                defined,
                name.to_owned(),
                version,
                (*kind).to_owned(),
                (*binding).to_owned(),
                (*visibility).to_owned(),
                match size.strip_prefix("0x") {
                    Some(hexadecimal) => u64::from_str_radix(hexadecimal, 16).ok()?,
                    None => size.parse().ok()?,
                },
            ))
        })
        .collect()
}

/// Verifies: REQ-IMAGE-3. Technique: differential. Oracle: reference.
/// The reader's interface of a real program or library -- every symbol it
/// defines and takes, each at its version -- is what `readelf` reads of it
/// through its section headers (02-recipekeys, 05-hostfloor, M24.18's ABI
/// gate). Held to: binutils' readelf.
#[test]
#[ignore = "an oracle: needs readelf, and the mechanism stage runs it"]
fn readelf_and_the_reader_agree_on_every_symbol_and_its_version() {
    use atomos_elf::{Binding, Kind, Visibility};
    let kind = |kind: Kind| match kind {
        Kind::Untyped => "NOTYPE".to_owned(),
        Kind::Object => "OBJECT".to_owned(),
        Kind::Function => "FUNC".to_owned(),
        Kind::Section => "SECTION".to_owned(),
        Kind::File => "FILE".to_owned(),
        Kind::Common => "COMMON".to_owned(),
        Kind::ThreadLocal => "TLS".to_owned(),
        Kind::Indirect => "IFUNC".to_owned(),
        Kind::Other(number) => format!("<{number}>"),
    };
    let binding = |binding: Binding| match binding {
        Binding::Local => "LOCAL".to_owned(),
        Binding::Global => "GLOBAL".to_owned(),
        Binding::Weak => "WEAK".to_owned(),
        Binding::Unique => "UNIQUE".to_owned(),
        Binding::Other(number) => format!("<{number}>"),
    };
    let visibility = |visibility: Visibility| match visibility {
        Visibility::Default => "DEFAULT",
        Visibility::Internal => "INTERNAL",
        Visibility::Hidden => "HIDDEN",
        Visibility::Protected => "PROTECTED",
    };
    let mut versioned = 0;
    for path in binaries() {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let read = atomos_elf::symbols(&bytes).unwrap_or_else(|why| panic!("{path}: {why}"));
        let base: Vec<&str> = read
            .definitions
            .iter()
            .filter(|definition| definition.base)
            .map(|definition| definition.name.as_str())
            .collect();
        let own: Vec<&str> = read
            .definitions
            .iter()
            .map(|definition| definition.name.as_str())
            .collect();
        let ours: Vec<Said> = read
            .undefined
            .iter()
            .map(|symbol| (false, symbol))
            .chain(read.defined.iter().map(|symbol| (true, symbol)))
            .map(|(defined, symbol)| {
                (
                    defined,
                    symbol.name.clone(),
                    // readelf writes the symbol that marks a version --
                    // glibc's `GLIBC_2.34` at `GLIBC_2.34` -- by its name
                    // alone.
                    symbol
                        .version
                        .as_ref()
                        .filter(|version| version.name != symbol.name)
                        .map(|version| (version.name.clone(), version.hidden)),
                    kind(symbol.kind),
                    binding(symbol.binding),
                    visibility(symbol.visibility).to_owned(),
                    symbol.size,
                )
            })
            .collect();
        let mut theirs: Vec<Said> = readelf_symbols(&path)
            .into_iter()
            .map(|mut said| {
                if said
                    .2
                    .as_ref()
                    .is_some_and(|(name, _)| base.contains(&name.as_str()))
                {
                    said.2 = None;
                }
                // readelf writes one `@` of every version an object
                // requires, a copied one too: hidden is only a version of
                // its own.
                if let Some((name, hidden)) = &mut said.2 {
                    *hidden &= own.contains(&name.as_str());
                }
                said
            })
            .collect();
        let mut ours = ours;
        ours.sort();
        theirs.sort();
        let alone = |one: &[Said], other: &[Said]| -> Vec<Said> {
            one.iter()
                .filter(|said| !other.contains(said))
                .cloned()
                .collect()
        };
        assert!(
            ours == theirs,
            "{path}: the reader's alone {:?}; readelf's alone {:?}",
            alone(&ours, &theirs),
            alone(&theirs, &ours)
        );
        versioned += usize::from(!read.definitions.is_empty());
    }
    // The C library and the loader define versions on every host.
    assert!(versioned >= 2, "{versioned} binaries defined versions");
}

/// Verifies: REQ-IMAGE-2. Technique: differential. Oracle: reference.
/// The dlopen notes the reader reads are those `readelf` prints, entry for
/// entry (UAPI.12). Held to: binutils' readelf, its JSON read by the one JSON
/// reader.
#[test]
#[ignore = "an oracle: needs readelf, and the mechanism stage runs it"]
fn readelf_and_the_reader_agree_on_the_dlopen_notes() {
    let mut noted = 0;
    for path in binaries() {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let read = atomos_elf::dlopen(&bytes).unwrap_or_else(|why| panic!("{path}: {why}"));
        let out = atomos_testkit::run::command("readelf")
            .args(["--notes", "--wide", &path])
            .output()
            .expect("readelf is installed; the mechanism stage checks for it");
        let theirs: Vec<atomos_elf::dlopen::Dlopen> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| line.split_once("Dlopen Metadata: ").map(|(_, json)| json))
            .flat_map(|json| {
                atomos_elf::dlopen::read(json.as_bytes())
                    .unwrap_or_else(|why| panic!("{path}: {why}"))
            })
            .collect();
        noted += read.len();
        assert_eq!(read, theirs, "{path}");
    }
    // systemd's shared library, which every base carries, has some.
    assert!(noted > 0, "no binary read had a dlopen note");
}

/// Verifies: REQ-IMAGE-381. Technique: differential. Oracle: reference.
/// The build ID the reader reads of a binary is the one `readelf` prints
/// of its notes, by which LLVM's profiling runtime names a program in its
/// profiles. Held to: binutils' readelf.
#[test]
#[ignore = "an oracle: needs readelf, and the mechanism stage runs it"]
fn readelf_and_the_reader_agree_on_the_build_ids() {
    let mut identified = 0;
    for path in binaries() {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let read = atomos_elf::build_id(&bytes).unwrap_or_else(|why| panic!("{path}: {why}"));
        let out = atomos_testkit::run::command("readelf")
            .args(["--notes", "--wide", &path])
            .output()
            .expect("readelf is installed; the mechanism stage checks for it");
        // Wide, each note is a line, the ID after its description.
        let theirs = String::from_utf8_lossy(&out.stdout)
            .lines()
            .find_map(|line| {
                line.split_once("Build ID: ")
                    .map(|(_, id)| id.trim().to_owned())
            });
        identified += usize::from(read.is_some());
        assert_eq!(read.map(atomos_hexadecimal::encode), theirs, "{path}");
    }
    // Debian links every binary with a build ID, and so does rustc this
    // test.
    assert!(identified > 0, "no binary read had a build ID");
}

/// What the loader itself loads to start `path`: each library by the name
/// it was needed by and the file it is, links followed.
fn loader_list(path: &str) -> BTreeMap<String, std::path::PathBuf> {
    let out = atomos_testkit::run::command("/lib64/ld-linux-x86-64.so.2")
        .args(["--list", path])
        .output()
        .expect("the loader is there; the mechanism stage checks for it");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let (name, rest) = line.trim().split_once(" => ")?;
            let file = rest.split_once(" (")?.0;
            Some((
                name.to_owned(),
                std::fs::canonicalize(file).expect("a file the loader loaded"),
            ))
        })
        .collect()
}

/// Verifies: REQ-IMAGE-4. Technique: differential. Oracle: reference.
/// The closure the build computes of a program -- every library the loader
/// loads, found where it finds it -- is what the loader itself loads
/// (`deliver::needed` merged into the one reader, M15.62). Held to: glibc's
/// `ld.so --list`, with the cache's directories this machine's /etc/ld.so.conf
/// names.
#[test]
#[ignore = "an oracle: needs /lib64/ld-linux-x86-64.so.2, and the mechanism stage runs it"]
fn the_loader_and_the_closure_agree_on_what_a_program_loads() {
    // The directories the host's cache lists, as ldconfig reads them from
    // its configuration, before the trusted ones.
    let mut directories = configured("/etc/ld.so.conf");
    directories.extend(atomos_elf::Loader::trusted().directories);
    let loader = atomos_elf::Loader { directories };
    let mut compared = 0;
    for path in binaries() {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        compared += 1;
        let closure = atomos_elf::closure(
            &path,
            std::fs::canonicalize(&path).expect("a file"),
            &bytes,
            &loader,
            |candidate| {
                let real = std::fs::canonicalize(candidate).ok()?;
                if !real.is_file() {
                    return None;
                }
                // Read once and kept for the test's run, as a tree's bytes
                // are kept for a build's.
                let bytes: &'static [u8] = std::fs::read(&real).ok()?.leak();
                Some((real, bytes))
            },
        )
        .unwrap_or_else(|why| panic!("{path}: {why}"));
        let ours: BTreeMap<String, std::path::PathBuf> = closure
            .objects
            .iter()
            .flat_map(|object| object.needs.iter())
            .map(|(name, at)| (name.clone(), closure.objects[*at].found.clone()))
            .collect();
        let mut ours = ours;
        let mut theirs = loader_list(&path);
        // The loader meets a need of itself by its soname with itself,
        // which it lists by its path alone, never as a library found.
        ours.remove("ld-linux-x86-64.so.2");
        theirs.remove("ld-linux-x86-64.so.2");
        assert_eq!(ours, theirs, "{path}");
    }
    // At least a program, the C library and the loader of every host.
    assert!(compared >= 3, "{compared} binaries compared");
}

/// The directories an `ld.so.conf` at `path` names, in its order, with
/// every file its `include` lines name -- each a pattern of names in one
/// directory, as Debian's `/etc/ld.so.conf.d/*.conf` -- in its place.
fn configured(path: &str) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(pattern) = line.strip_prefix("include").map(str::trim) else {
            out.push(line.trim_end_matches('/').to_owned());
            continue;
        };
        let (directory, name) = pattern.rsplit_once('/').expect("an absolute pattern");
        // ldconfig's glob(3): fnmatch(3) with FNM_PERIOD, a hidden file
        // named only by a `.` of the pattern.
        let mut files: Vec<String> = std::fs::read_dir(directory)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|file| atomos_fnmatch::matches(name, file, atomos_fnmatch::Flags::PERIOD))
            .collect();
        files.sort();
        for file in files {
            out.extend(configured(&format!("{directory}/{file}")));
        }
    }
    out
}

/// Each section's name, type, offset and size, and whether its flags say
/// it is compressed (`C`), as `readelf` prints its section headers, in
/// their order; the first, empty one left out.
fn readelf_sections(path: &str) -> Vec<(String, String, usize, usize, bool)> {
    let out = atomos_testkit::run::command("readelf")
        .args(["--section-headers", "--wide", path])
        .output()
        .expect("readelf is installed; the mechanism stage checks for it");
    let hexadecimal = |text: &str| usize::from_str_radix(text, 16).expect("a hexadecimal number");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix('['))
        .filter_map(|line| line.split_once(']'))
        .filter(|(index, _)| index.trim().parse::<usize>().is_ok_and(|index| index > 0))
        .map(|(_, rest)| {
            let fields: Vec<&str> = rest.split_whitespace().collect();
            // Name, type, address, offset, size, entry size, flags, link,
            // information and alignment: the flags, where a section has
            // none, are not there at all.
            let flags = if fields.len() == 10 { fields[6] } else { "" };
            (
                fields[0].to_owned(),
                fields[1].to_owned(),
                hexadecimal(fields[3]),
                hexadecimal(fields[4]),
                flags.contains('C'),
            )
        })
        .collect()
}

/// Verifies: REQ-IMAGE-325. Technique: differential. Oracle: reference.
/// Every section a binary's section headers name is found by its name as
/// `readelf` says it lies: the first of that name that holds bytes in the
/// file, none for a name only `NOBITS` sections have, and refused where
/// its flags say it is compressed -- as the build VM's linker compresses
/// a test program's debugging information. Held to: binutils' readelf.
#[test]
#[ignore = "an oracle: needs readelf, and the mechanism stage runs it"]
fn readelf_and_the_reader_agree_on_every_section() {
    let mut sections = 0;
    for path in binaries() {
        let path = path.as_str();
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let theirs = readelf_sections(path);
        for (name, ..) in &theirs {
            let found = theirs
                .iter()
                .find(|(each, kind, ..)| each == name && kind != "NOBITS");
            let said = match found {
                Some((.., true)) => Err(atomos_elf::Error::SectionCompressed),
                Some((_, _, offset, size, false)) => Ok(Some(&bytes[*offset..*offset + *size])),
                None => Ok(None),
            };
            assert_eq!(
                atomos_elf::section(&bytes, name.as_bytes()),
                said,
                "{path}: {name}"
            );
            sections += 1;
        }
    }
    assert!(sections > 0, "no section read");
}

#[test]
fn this_test_s_own_program_is_measured_exactly_where_it_was_built_for_measuring() {
    // A real program Rust linked, its section headers whole: the coverage
    // stage builds it with `-C instrument-coverage` and `--cfg coverage`,
    // every other stage with neither.
    let path = std::env::current_exe().expect("the test knows where it is");
    let bytes = std::fs::read(&path).expect("the test's program is readable");
    assert_eq!(
        atomos_elf::measured(&bytes),
        Ok(cfg!(coverage)),
        "{}",
        path.display()
    );
}

/// How a binary was linked to be hard to exploit, as `readelf` prints it:
/// its file type, program headers, dynamic section and notes.
fn readelf_hardening(path: &str) -> atomos_elf::Hardening {
    let out = atomos_testkit::run::command("readelf")
        .args([
            "--file-header",
            "--program-headers",
            "--dynamic",
            "--notes",
            "--wide",
            path,
        ])
        .output()
        .expect("readelf is installed; the mechanism stage checks for it");
    let said = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = said.lines().map(str::trim).collect();
    let segment = |kind: &str| lines.iter().find(|line| line.starts_with(kind));
    let flags = |tag: &str| {
        lines.iter().filter(|line| line.contains(tag)).any(|line| {
            line.split_whitespace()
                .any(|word| word == "NOW" || word == "BIND_NOW")
        })
    };
    let features = lines
        .iter()
        .find_map(|line| line.split_once("x86 feature: ").map(|(_, rest)| rest))
        .unwrap_or_default();
    let feature = |name: &str| features.split(", ").any(|word| word == name);
    atomos_elf::Hardening {
        position_independent: lines
            .iter()
            .any(|line| line.starts_with("Type:") && line.contains("DYN")),
        relro: segment("GNU_RELRO").is_some(),
        bind_now: flags("(FLAGS)") || flags("(FLAGS_1)"),
        stack_not_executable: segment("GNU_STACK").is_some_and(|line| {
            // Its flags are the column before the alignment: RW, or RWE.
            line.split_whitespace().rev().nth(1) == Some("RW")
        }),
        indirect_branch_tracking: feature("IBT"),
        shadow_stack: feature("SHSTK"),
    }
}

/// Requirement: the reader says of a real program or library what the
/// loader reads -- what `readelf` says -- for every protection the base
/// line's build profile asks for (decision 0300, M24.2). Technique: oracle
/// comparison over Debian's programs, its libraries and a program Rust
/// built. Oracle: binutils' readelf.
#[test]
#[ignore = "an oracle: needs readelf, and the mechanism stage runs it"]
fn readelf_and_the_reader_agree_on_how_programs_and_libraries_are_hardened() {
    for path in [
        "/usr/bin/ls",
        "/usr/bin/ssh",
        "/usr/lib/x86_64-linux-gnu/libc.so.6",
        "/usr/lib/x86_64-linux-gnu/libssl.so.3",
        "/usr/lib/x86_64-linux-gnu/libdbus-1.so.3",
        "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        &std::env::current_exe()
            .expect("the test knows where it is")
            .to_string_lossy(),
    ] {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let read = atomos_elf::hardening(&bytes).unwrap_or_else(|why| panic!("{path}: {why}"));
        assert_eq!(read, readelf_hardening(path), "{path}");
    }
}

/// Verifies: REQ-IMAGE-324. Technique: differential. Oracle: reference --
/// binutils' readelf, which reads a library's dynamic symbol table by its
/// section headers (`.dynsym`) and by its dynamic section (`SYMTAB`) apart.
/// Every library of the build VM's Debian is placed alike by both views,
/// so the reader reads its interface, never refusing it as one a linker
/// would read otherwise (the review of 02-recipekeys, finding 5).
#[test]
#[ignore = "an oracle: needs readelf, and the mechanism stage runs it"]
fn readelf_and_the_reader_agree_that_a_library_s_two_views_place_its_symbols_alike() {
    let mut libraries = 0;
    for path in binaries() {
        let bytes = std::fs::read(&path).expect("the binary");
        if !atomos_elf::library(&bytes).expect("read") {
            continue;
        }
        libraries += 1;
        let out = atomos_testkit::run::command("readelf")
            .args(["--section-headers", "--dynamic", "--wide", &path])
            .output()
            .expect("readelf is installed; the mechanism stage checks for it");
        let said = String::from_utf8_lossy(&out.stdout);
        let section = said.lines().find_map(|line| {
            let mut words = line.split(']').nth(1)?.split_whitespace();
            (words.next()? == ".dynsym").then_some(())?;
            u64::from_str_radix(words.nth(1)?, 16).ok()
        });
        let tag = said.lines().find_map(|line| {
            let value = line.split_once("(SYMTAB)")?.1.trim();
            u64::from_str_radix(value.strip_prefix("0x")?, 16).ok()
        });
        assert!(
            section.is_some() && section == tag,
            "{path}: {section:?} {tag:?}"
        );
        assert!(
            atomos_elf::interface(&bytes).is_ok_and(|read| read.is_some()),
            "{path}"
        );
    }
    assert!(libraries >= 4, "the libraries of binaries()");
}

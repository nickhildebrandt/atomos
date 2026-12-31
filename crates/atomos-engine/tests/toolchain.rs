// SPDX-License-Identifier: Apache-2.0

//! The base's GNU part as the engine holds it (brief gnupart): what the
//! toolchain makes names nothing of the environment it was built in
//! (`atomos_engine::contamination`, item 3) -- every ELF fact read by the
//! one reader of ELF, over objects of the test's making, with their
//! breakers, among them a recipe's output that names Debian's
//! `/usr/lib/x86_64-linux-gnu` -- and what its releases ask of that
//! environment is held to its packages (`atomos_engine::requirement`, item
//! 4).

use atomos_engine::contamination::{
    Contamination, ENVIRONMENT, INTERPRETER, LOADER, Own, contaminations,
};
use atomos_engine::requirement::unmet;
use atomos_testkit_programs::elf::Builder;
use proptest::prelude::*;

/// Each package's name and version, borrowed as `unmet` takes them.
fn as_pairs(versions: &[(String, String)]) -> Vec<(&str, &str)> {
    versions
        .iter()
        .map(|(package, version)| (package.as_str(), version.as_str()))
        .collect()
}

/// Requirement: every least version the toolchain's releases ask is held
/// to the environment's packages, and one below it, or a package not laid,
/// is said with where the release asks it (brief gnupart, item 4).
/// Technique: boundary values of each requirement. Oracle: the
/// requirements as the toolchain's file writes them.
#[test]
fn the_environment_meets_what_the_releases_ask_or_is_told_so() {
    let toolchain = atomos_base_line::toolchain().expect("the line's toolchain");
    let requires = &toolchain.environment.requires;
    assert_ne!(requires.as_slice(), []);
    // Every package at exactly the most any release asks of it, with an
    // epoch and a revision, meets every requirement.
    let mut at_least: Vec<(String, String)> = Vec::new();
    for each in requires {
        let asked = each.at_least.to_string();
        match at_least
            .iter_mut()
            .find(|(package, _)| package == each.package.as_str())
        {
            Some((_, most)) => {
                if atomos_debian::version::compare(&asked, most).is_gt() {
                    *most = asked;
                }
            }
            None => at_least.push((each.package.to_string(), asked)),
        }
    }
    for (_, version) in &mut at_least {
        *version = format!("1:{version}-1");
    }
    assert_eq!(unmet(&toolchain, &as_pairs(&at_least)), []);
    // One below, the epoch notwithstanding: that requirement unmet, and no
    // other package's.
    for requirement in requires {
        let index = at_least
            .iter()
            .position(|(package, _)| package == requirement.package.as_str())
            .expect("its package laid");
        let mut below = at_least.clone();
        below[index].1 = format!("9:{}~rc1-9", requirement.at_least);
        let said = unmet(&toolchain, &as_pairs(&below));
        let ours = said
            .iter()
            .find(|each| each.requirement == *requirement)
            .expect("the requirement unmet");
        assert!(
            said.iter()
                .all(|each| each.requirement.package == requirement.package),
            "{said:?}"
        );
        let message = ours.to_string();
        assert!(
            message.contains(&format!(
                "asks for {} {} at least",
                requirement.tool, requirement.at_least
            )) && message.ends_with(&format!("is 9:{}~rc1-9", requirement.at_least)),
            "{message}"
        );
        // And a package not laid at all.
        let mut missing = at_least.clone();
        missing.remove(index);
        let said = unmet(&toolchain, &as_pairs(&missing));
        assert!(
            said.iter()
                .any(|each| each.laid.is_none() && each.to_string().ends_with("is not laid")),
            "{said:?}"
        );
    }
}

/// `DT_NEEDED`, `DT_RPATH` and `DT_RUNPATH`.
const NEEDED: u64 = 1;
const RPATH: u64 = 15;
const RUNPATH: u64 = 29;

/// What the line's own toolchain makes may name.
fn own() -> Own {
    let toolchain = atomos_base_line::toolchain().expect("the line's toolchain");
    Own::of(
        &toolchain,
        &atomos_base_line::toolchain_recipes().expect("its recipes"),
    )
}

/// Requirement: what the toolchain's own files may name is the line's
/// GCC, the official LLVM's Clang and LLD, which build the runtime, and
/// the libraries its destination ships -- the C library's, its loader
/// among them, and LLVM's runtime, never GCC's (brief gnupart, item 3;
/// brief llvmruntimes, items 2 and 3). Technique: the line's own data.
/// Oracle: the recipes' outputs as written, and the `.comment` strings
/// read off the runtime's files (its measurement record).
#[test]
fn the_line_s_own_are_its_compilers_and_the_libraries_it_ships() {
    let own = own();
    assert_eq!(
        own.comments,
        [
            "GCC: (GNU) 16.2.0",
            "clang version 23.1.8 (https://github.com/llvm/llvm-project \
             8bd1f7f0e77138b8a5a310dd1d74e74510aa32a3)",
            "Linker: LLD 23.1.8 (https://github.com/llvm/llvm-project \
             8bd1f7f0e77138b8a5a310dd1d74e74510aa32a3)",
        ]
    );
    for library in [
        "ld-linux-x86-64.so.2",
        "libc.so.6",
        "libm.so.6",
        "libgcc_s.so.1",
        "libunwind.so.1",
        "libc++.so.1",
    ] {
        assert!(
            own.libraries.iter().any(|each| each == library),
            "{library} is shipped: {:?}",
            own.libraries
        );
    }
    for gone in ["libstdc++.so.6", "libatomic.so.1", "libc++abi.so.1"] {
        assert!(!own.libraries.iter().any(|each| each == gone), "{gone}");
    }
    // Development files are no library a shipped file may need.
    assert!(!own.libraries.iter().any(|each| each == "libc.so"));
    assert!(own.libraries.is_sorted());
}

/// Requirement: a file built against the line's root alone names nothing
/// of the environment. Technique: example. Oracle: the line's own names.
#[test]
fn a_library_of_the_line_s_own_is_clean() {
    let mut library = Builder::new();
    library
        .named(NEEDED, "libc.so.6")
        .named(NEEDED, "ld-linux-x86-64.so.2")
        .comment("GCC: (GNU) 16.2.0");
    assert_eq!(contaminations(&library.bytes(), &own()), []);
    let mut program = Builder::new();
    program.interpreter(INTERPRETER).named(NEEDED, "libc.so.6");
    assert_eq!(contaminations(&program.bytes(), &own()), []);
    // glibc's own programs and libc.so.6 ask for the loader where glibc
    // installs it (`Makeconfig:581`, the review of gnupart's fix round).
    let mut glibc_s = Builder::new();
    glibc_s.interpreter(LOADER).named(NEEDED, "libc.so.6");
    assert_eq!(contaminations(&glibc_s.bytes(), &own()), []);
    // A gconv module searches beside itself alone (measurement 0355).
    let mut module = Builder::new();
    module
        .named(NEEDED, "libc.so.6")
        .named(RUNPATH, "$ORIGIN:$ORIGIN/../lib");
    assert_eq!(contaminations(&module.bytes(), &own()), []);
    // An object file loads nothing: it is held to its bytes and to what
    // made it, the line's GCC.
    let mut object = Builder::new();
    object
        .file_type(1)
        .named(RUNPATH, "/usr/local/lib")
        .comment("GCC: (GNU) 16.2.0");
    assert_eq!(contaminations(&object.bytes(), &own()), []);
    // A static library of the line's own objects, its symbol table a
    // member of no ELF.
    let archive = ar(&[("/", b"symbols".as_slice()), ("start.o/", &object.bytes())]);
    assert_eq!(contaminations(&archive, &own()), []);
    // A core holds nothing a compiler wrote.
    let mut core = Builder::new();
    core.file_type(4).comment("GCC: (Debian 14.2.0-19) 14.2.0");
    assert_eq!(contaminations(&core.bytes(), &own()), []);
    let mut named = Builder::new();
    named.file_type(1).named(RUNPATH, "/tools/lib");
    assert_eq!(
        contaminations(&named.bytes(), &own()),
        [Contamination::Path("/tools/")]
    );
    // A file that is no ELF file is held to its bytes alone.
    assert_eq!(contaminations(b"gconv modules\n", &own()), []);
    assert_eq!(contaminations(b"", &own()), []);
}

/// Requirement: a recipe whose output names `/usr/lib/x86_64-linux-gnu`
/// fails (brief gnupart, item 3: the breaker). Technique: breaker. Oracle:
/// the directory as Debian names it.
#[test]
fn an_output_that_names_debian_s_multiarch_directory_fails() {
    let mut searching = Builder::new();
    searching
        .named(RUNPATH, "/usr/lib/x86_64-linux-gnu")
        .named(NEEDED, "libc.so.6");
    assert_eq!(
        contaminations(&searching.bytes(), &own()),
        [
            Contamination::Path("/x86_64-linux-gnu"),
            Contamination::SearchPath("/usr/lib/x86_64-linux-gnu".to_owned()),
        ]
    );
    // Named anywhere in it, as a configuration file or a string would.
    let said = b"prefix=/usr\nlibdir=/usr/lib/x86_64-linux-gnu\n";
    assert_eq!(
        contaminations(said, &own()),
        [Contamination::Path("/x86_64-linux-gnu")]
    );
    let message = contaminations(said, &own())[0].to_string();
    assert_eq!(
        message,
        "it names /x86_64-linux-gnu, of the build environment"
    );
}

/// An `ar` archive of `members`, as GNU `ar` writes a static library.
fn ar(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = atomos_archive_read::ar::MAGIC.to_vec();
    for (name, contents) in members {
        let header = format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            0,
            0,
            0,
            100_644,
            contents.len()
        );
        archive.extend_from_slice(header.as_bytes());
        archive.extend_from_slice(contents);
        if contents.len() % 2 == 1 {
            archive.push(b'\n');
        }
    }
    archive
}

/// Requirement: a start file or a static library's member that the
/// environment's compiler made is said -- each program later linked with
/// it would carry it -- and an archive that cannot be read is not taken as
/// clean (the review of block gnupart, finding 4: pass 4's first glibc,
/// whose helpers Debian's GCC built). Technique: breakers. Oracle: the
/// `.comment` Debian's GCC writes.
#[test]
fn an_object_or_an_archive_member_the_environment_made_fails() {
    let mut start = Builder::new();
    start.file_type(1).comment("GCC: (Debian 14.2.0-19) 14.2.0");
    let start = start.bytes();
    let debian = Contamination::Comment("GCC: (Debian 14.2.0-19) 14.2.0".to_owned());
    assert_eq!(
        contaminations(&start, &own()),
        std::slice::from_ref(&debian)
    );
    let archive = ar(&[("//", b"long names\n".as_slice()), ("crt1.o/", &start)]);
    let found = contaminations(&archive, &own());
    assert_eq!(
        found,
        [Contamination::Member {
            name: "crt1.o".to_owned(),
            why: Box::new(debian),
        }]
    );
    assert_eq!(
        found[0].to_string(),
        "its member crt1.o: it says it was made by \"GCC: (Debian 14.2.0-19) 14.2.0\", which is \
         no compiler of the line"
    );
    // Cut inside its member: nothing of it is said clean.
    let cut = &archive[..archive.len() - 8];
    assert_eq!(
        contaminations(cut, &own()),
        [Contamination::Archive(
            atomos_archive_read::ar::Error::PastTheEnd {
                at: 8 + 60 + 12,
                size: u64::try_from(start.len()).expect("a size")
            }
        )]
    );
    // A thin archive names files outside it, which are not what ships.
    assert_eq!(
        contaminations(b"!<thin>\n", &own()),
        [Contamination::Archive(atomos_archive_read::ar::Error::Thin)]
    );
}

/// Requirement: each way a file takes the environment is said, the
/// environment's compiler, loader, libraries and search paths among them.
/// Technique: breaker. Oracle: what Debian's own GCC and Clang write.
#[test]
fn each_way_of_the_environment_is_said() {
    let mut debian = Builder::new();
    debian
        .interpreter("/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")
        .named(NEEDED, "libc.so.6")
        .named(NEEDED, "libfoo.so.1")
        .named(RPATH, "/tools/lib:/opt/llvm/lib")
        .comment("GCC: (Debian 14.2.0-19) 14.2.0")
        .comment("GCC: (GNU) 16.2.0");
    let found = contaminations(&debian.bytes(), &own());
    assert_eq!(
        found,
        [
            Contamination::Path("/x86_64-linux-gnu"),
            Contamination::Path("/tools/"),
            Contamination::Path("/opt/llvm/"),
            Contamination::Interpreter("/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".to_owned()),
            Contamination::Needed("libfoo.so.1".to_owned()),
            Contamination::SearchPath("/tools/lib".to_owned()),
            Contamination::SearchPath("/opt/llvm/lib".to_owned()),
            Contamination::Comment("GCC: (Debian 14.2.0-19) 14.2.0".to_owned()),
        ]
    );
    for each in &found {
        assert!(each.to_string().starts_with("it "), "{each}");
    }
}

/// Requirement: an ELF file nothing can be said of is not taken as clean.
/// Technique: breaker. Oracle: the one reader of ELF's own refusals.
#[test]
fn an_elf_file_that_cannot_be_read_is_said() {
    let mut library = Builder::new();
    library.comment("GCC: (GNU) 16.2.0");
    let whole = library.bytes();
    // Another machine's: the reader's first refusal.
    let mut foreign = whole.clone();
    foreign[0x12] = 183;
    assert_eq!(
        contaminations(&foreign, &own()),
        [Contamination::Unreadable(atomos_elf::Error::NotX86_64)]
    );
    // A comment section past the file's end.
    let mut past = whole;
    let header = past.len() - 2 * 64;
    past[header + 24..header + 32].copy_from_slice(&u64::MAX.to_le_bytes());
    let found = contaminations(&past, &own());
    assert_eq!(
        found,
        [Contamination::Unreadable(atomos_elf::Error::CommentOutside)]
    );
    assert_eq!(
        found[0].to_string(),
        "it is an ELF file that cannot be read"
    );
}

/// One file of the property's making: what it names, each either the
/// line's own or the environment's.
#[derive(Debug, Clone)]
struct Mixed {
    interpreter: Option<bool>,
    needed: Vec<bool>,
    runpath: Option<bool>,
    comments: Vec<bool>,
    said: Option<usize>,
}

fn mixed() -> impl Strategy<Value = Mixed> {
    (
        proptest::option::of(any::<bool>()),
        proptest::collection::vec(any::<bool>(), 0..4),
        proptest::option::of(any::<bool>()),
        proptest::collection::vec(any::<bool>(), 0..3),
        proptest::option::of(0..ENVIRONMENT.len()),
    )
        .prop_map(|(interpreter, needed, runpath, comments, said)| Mixed {
            interpreter,
            needed,
            runpath,
            comments,
            said,
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Requirement: a file names the environment exactly where one thing
    /// it names is the environment's, and each such thing is said (brief
    /// gnupart, item 3: "a property test over every artefact"). Technique:
    /// property. Oracle: the choices the file was made of.
    #[test]
    fn a_file_is_contaminated_exactly_by_what_it_takes_of_the_environment(made in mixed()) {
        let own = own();
        let mut file = Builder::new();
        let mut expected = Vec::new();
        if let Some(at) = made.said {
            let mut bytes = b"built in ".to_vec();
            bytes.extend_from_slice(ENVIRONMENT[at].as_bytes());
            file.blob(&bytes);
            expected.push(Contamination::Path(ENVIRONMENT[at]));
        }
        if let Some(line_s) = made.interpreter {
            let interpreter = if line_s { INTERPRETER } else { "/usr/libexec/ld.so" };
            file.interpreter(interpreter);
            if !line_s {
                expected.push(Contamination::Interpreter(interpreter.to_owned()));
            }
        }
        for (index, line_s) in made.needed.iter().enumerate() {
            let needed = if *line_s {
                own.libraries[index % own.libraries.len()].clone()
            } else {
                format!("libenvironment{index}.so.1")
            };
            file.named(NEEDED, &needed);
            if !line_s {
                expected.push(Contamination::Needed(needed));
            }
        }
        if let Some(empty) = made.runpath {
            // An empty search path names no directory, as the loader reads
            // it; any other is the environment's.
            let path = if empty { "" } else { "/usr/local/lib" };
            file.named(RUNPATH, path);
            if !empty {
                expected.push(Contamination::SearchPath(path.to_owned()));
            }
        }
        for (index, line_s) in made.comments.iter().enumerate() {
            let comment = if *line_s {
                own.comments[0].clone()
            } else {
                format!("clang version 19.1.{index} (Debian)")
            };
            file.comment(&comment);
            if !line_s {
                expected.push(Contamination::Comment(comment));
            }
        }
        prop_assert_eq!(contaminations(&file.bytes(), &own), expected);
    }
}

/// Requirement: the files whose symbol table the debug step keeps --
/// REQ-BUILD-210's one exception -- are the C library's loader and the C
/// library as glibc's recipe ships them (the coordinator, 2026-12-31), so
/// that a path of glibc's moved is a red here, not a stripped loader.
/// Technique: the line's own data. Oracle: glibc's runtime outputs as
/// written.
#[test]
fn the_symbols_kept_are_glibc_s_loader_and_c_library() {
    let recipes = atomos_base_line::toolchain_recipes().expect("its recipes");
    let glibc = recipes
        .iter()
        .find(|recipe| recipe.name.as_str() == "glibc")
        .expect("glibc");
    for kept in atomos_recipe_runner::debug::SYMBOLS_KEPT {
        assert!(
            glibc.outputs.runtime.iter().any(|output| {
                output.path.as_str().strip_prefix('/') == Some(kept)
                    && matches!(output.kind, atomos_recipe::outputs::Kind::File { .. })
            }),
            "{kept}"
        );
    }
}

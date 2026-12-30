// SPDX-License-Identifier: Apache-2.0

//! The line's root as the engine holds it (brief gnupart; brief
//! toolchaindebian): what the toolchain makes names nothing of the
//! environment it was built in but the environment's GCC at its locked
//! version (`atomos_engine::contamination`; toolchaindebian, item 4) --
//! every ELF fact read by the one reader of ELF, over objects of the
//! test's making, with their breakers, among them a library linked against
//! Debian's `/usr/lib/x86_64-linux-gnu` and a file another GCC made -- and
//! what its releases ask of that environment is held to its packages
//! (`atomos_engine::requirement`, item 1).

use atomos_engine::contamination::{
    Contamination, ENVIRONMENT, INTERPRETER, LOADER, Own, SEARCHING, contaminations,
};
use atomos_engine::requirement::unmet;
use atomos_testkit::elf::Builder;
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

/// The environment's packages a requirement names, at the versions a
/// build VM's Debian 13 had when glibc's configure was recorded for the
/// fixture (`dpkg-query`, atomos-build11, 2026-12-29; measurement 0508).
const MEASURED: [(&str, &str); 8] = [
    ("gcc-14", "14.2.0-19"),
    ("binutils", "2.44-3"),
    ("make", "4.4.1-2"),
    ("gawk", "1:5.2.1-2+b1"),
    ("bison", "2:3.8.2+dfsg-1+b2"),
    ("perl", "5.40.1-6+deb13u1"),
    ("python3", "3.13.5-1"),
    ("sed", "4.9-2+deb13u1"),
];

/// Requirement: Debian 13's packages as measured meet every least version
/// the toolchain's releases ask, and every requirement names one of them --
/// so that a requirement written wrong (`at_least: "21.1"` for GCC) or
/// naming a package the environment does not have is red here, not first
/// in the facility (review of toolchaindebian, finding 7). Technique:
/// reference values. Oracle: the measured versions.
#[test]
fn debian_13_s_packages_meet_every_requirement_of_the_toolchain() {
    let toolchain = atomos_base_line::toolchain().expect("the line's toolchain");
    assert_eq!(unmet(&toolchain, &MEASURED), []);
    for requirement in &toolchain.environment.requires {
        assert!(
            MEASURED
                .iter()
                .any(|(package, _)| *package == requirement.package.as_str()),
            "{} is required in {}, which the measured set lacks",
            requirement.tool,
            requirement.package
        );
    }
    // A requirement past what Debian 13 has is said.
    let mut ahead = toolchain.clone();
    let gcc = (ahead.environment.requires.iter_mut())
        .find(|requirement| requirement.tool.as_str() == "gcc")
        .expect("glibc's GCC requirement");
    gcc.at_least = atomos_yaml::read("\"21.1\"").expect("a word");
    let said = unmet(&ahead, &MEASURED);
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].to_string().contains("asks for gcc 21.1 at least"),
        "{}",
        said[0]
    );
}

/// `DT_NEEDED`, `DT_RPATH` and `DT_RUNPATH`.
const NEEDED: u64 = 1;
const RPATH: u64 = 15;
const RUNPATH: u64 = 29;

/// The environment's packages as its lock pins them, the GCC's at the
/// version Debian 13 has (the study debianbuild, measured).
const LAID: [(&str, &str); 3] = [
    ("binutils", "2.44-3"),
    ("gcc-14", "14.2.0-19"),
    ("libc6-dev", "2.41-12+deb13u6"),
];

/// What Debian's GCC 14.2.0-19 writes into every file it compiles, read
/// off glibc's files (the study debianbuild, section 1.2).
const DEBIAN_GCC: &str = "GCC: (Debian 14.2.0-19) 14.2.0";

/// What the line's own toolchain makes may name, its environment laid as
/// `laid` says.
fn own_with(laid: &[(&str, &str)]) -> Own {
    let toolchain = atomos_base_line::toolchain().expect("the line's toolchain");
    Own::of(
        &toolchain,
        &atomos_base_line::toolchain_recipes().expect("its recipes"),
        laid,
    )
}

/// What the line's own toolchain makes may name.
fn own() -> Own {
    own_with(&LAID)
}

/// Requirement: what the toolchain's own files may name is the official
/// LLVM's Clang and LLD, which build the runtime, the environment's GCC
/// at the version its lock pins, which builds glibc -- and no other GCC --
/// and the libraries its root ships: the C library's, its loader among
/// them, and LLVM's runtime, never GCC's (brief toolchaindebian, item 4;
/// brief llvmruntimes, items 2 and 3). Technique: the line's own data,
/// and the environment laid at another GCC's version and without it.
/// Oracle: the recipes' outputs as written, and the `.comment` strings
/// read off the runtime's files (its measurement record) and off glibc's
/// (the study debianbuild).
#[test]
fn the_line_s_own_are_its_compilers_and_the_libraries_it_ships() {
    let own = own();
    let llvm = [
        "clang version 23.1.8 (https://github.com/llvm/llvm-project \
         8bd1f7f0e77138b8a5a310dd1d74e74510aa32a3)",
        "Linker: LLD 23.1.8 (https://github.com/llvm/llvm-project \
         8bd1f7f0e77138b8a5a310dd1d74e74510aa32a3)",
    ];
    assert_eq!(own.comments, [llvm[0], llvm[1], DEBIAN_GCC]);
    // The GCC is whatever the lock pins: a point release's moves it; a
    // package laid that is not the GCC (the command's, `gcc`), none laid, a
    // version Debian Policy does not allow or one with an epoch, whose
    // writing no build shows, allow none.
    assert_eq!(
        own_with(&[("gcc-14", "14.2.0-20")]).comments,
        [llvm[0], llvm[1], "GCC: (Debian 14.2.0-20) 14.2.0"]
    );
    assert_eq!(own_with(&[("gcc", "4:14.2.0-1")]).comments, llvm);
    assert_eq!(own_with(&[("gcc-14", "not a version!")]).comments, llvm);
    assert_eq!(own_with(&[("gcc-14", "1:14.2.0-19")]).comments, llvm);
    assert_eq!(own_with(&[("gcc-14", "0:14.2.0-19")]).comments, llvm);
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
    // glibc's, by the environment's GCC.
    let mut library = Builder::new();
    library
        .named(NEEDED, "libc.so.6")
        .named(NEEDED, "ld-linux-x86-64.so.2")
        .comment(DEBIAN_GCC);
    assert_eq!(contaminations(LIBM, &library.bytes(), &own()), []);
    // A program, by Clang and LLD and with glibc's start files in it, as
    // the probe's programs read (the study debianbuild, run2m.log).
    let mut program = Builder::new();
    program
        .interpreter(INTERPRETER)
        .named(NEEDED, "libc.so.6")
        .comment(&own().comments[0])
        .comment(&own().comments[1])
        .comment(DEBIAN_GCC);
    assert_eq!(
        contaminations("/usr/bin/probe", &program.bytes(), &own()),
        []
    );
    // glibc's own programs and libc.so.6 ask for the loader where glibc
    // installs it (`Makeconfig:581`, the review of gnupart's fix round).
    let mut glibc_s = Builder::new();
    glibc_s.interpreter(LOADER).named(NEEDED, "libc.so.6");
    assert_eq!(
        contaminations("usr/sbin/ldconfig", &glibc_s.bytes(), &own()),
        []
    );
    // A gconv module searches beside itself alone (measurement 0355), as
    // the root's entries and the plan's paths name it.
    let mut module = Builder::new();
    module
        .named(NEEDED, "libc.so.6")
        .named(RUNPATH, "$ORIGIN:$ORIGIN/../lib");
    for path in ["usr/lib/gconv/IBM1047.so", "/usr/lib/gconv/libJIS.so"] {
        assert_eq!(contaminations(path, &module.bytes(), &own()), [], "{path}");
    }
    // An object file loads nothing: it is held to its bytes and to what
    // made it, the environment's GCC.
    let mut object = Builder::new();
    object
        .file_type(1)
        .named(RUNPATH, "/usr/local/lib")
        .comment(DEBIAN_GCC);
    assert_eq!(contaminations(CRT1, &object.bytes(), &own()), []);
    // A static library of the line's own objects, its symbol table a
    // member of no ELF.
    let archive = ar(&[("/", b"symbols".as_slice()), ("start.o/", &object.bytes())]);
    assert_eq!(contaminations(NONSHARED, &archive, &own()), []);
    // A core holds nothing a compiler wrote.
    let mut core = Builder::new();
    core.file_type(4).comment("GCC: (GNU) 16.2.0");
    assert_eq!(contaminations("core", &core.bytes(), &own()), []);
    let mut named = Builder::new();
    named.file_type(1).named(RUNPATH, "/opt/llvm/lib");
    assert_eq!(
        contaminations(CRT1, &named.bytes(), &own()),
        [Contamination::Path("/opt/llvm/")]
    );
    // A file that is no ELF file is held to its bytes alone.
    assert_eq!(
        contaminations("usr/lib/gconv/gconv-modules", b"gconv modules\n", &own()),
        []
    );
    assert_eq!(contaminations(LIBM, b"", &own()), []);
}

/// Requirement: only glibc's gconv modules search for libraries, and only
/// beside themselves (brief toolchaindebian, item 4: "No `DT_RUNPATH`/
/// `DT_RPATH` but glibc's own `$ORIGIN` in its gconv modules"). Technique:
/// decision table over the file's place and the directory searched.
/// Oracle: measurement 0355's reading of the root (14 gconv modules with
/// `$ORIGIN`, no other file with a search path).
#[test]
fn only_a_gconv_module_searches_and_only_beside_itself() {
    assert_eq!(SEARCHING, "/usr/lib/gconv/");
    let searching = |directory: &str| {
        let mut file = Builder::new();
        file.named(NEEDED, "libc.so.6").named(RUNPATH, directory);
        file.bytes()
    };
    for (path, directory, said) in [
        ("usr/lib/gconv/UTF-7.so", "$ORIGIN", None),
        ("usr/lib/gconv/UTF-7.so", "$ORIGIN/../lib", None),
        ("usr/lib/gconv/UTF-7.so", "/usr/lib", Some("/usr/lib")),
        ("usr/lib/libc++.so.1.0", "$ORIGIN", Some("$ORIGIN")),
        ("usr/lib/gconvert/x.so", "$ORIGIN", Some("$ORIGIN")),
        ("usr/lib/gconv", "$ORIGIN", Some("$ORIGIN")),
    ] {
        let expected: Vec<Contamination> = said
            .map(|directory| Contamination::SearchPath(directory.to_owned()))
            .into_iter()
            .collect();
        assert_eq!(
            contaminations(path, &searching(directory), &own()),
            expected,
            "{path} {directory}"
        );
    }
    let mut both = Builder::new();
    both.named(RPATH, "$ORIGIN");
    let said = contaminations(LIBM, &both.bytes(), &own());
    assert_eq!(said, [Contamination::SearchPath("$ORIGIN".to_owned())]);
    assert_eq!(
        said[0].to_string(),
        "it searches $ORIGIN for libraries, and only the line's gconv modules search, beside \
         themselves ($ORIGIN)"
    );
}

/// Places of the root a file of the tests stands at.
const LIBM: &str = "usr/lib/libm.so.6";
const CRT1: &str = "usr/lib/crt1.o";
const NONSHARED: &str = "usr/lib/libc_nonshared.a";

/// Requirement: a library linked against the environment's
/// `/usr/lib/x86_64-linux-gnu` fails -- one that searches it, and one that
/// needs a library only the environment has there, Debian's libstdc++
/// (brief toolchaindebian, item 4: the first breaker). Technique: breaker.
/// Oracle: the directory as Debian names it, and the root's libraries.
#[test]
fn a_library_linked_against_debian_s_multiarch_directory_fails() {
    let mut searching = Builder::new();
    searching
        .named(RUNPATH, "/usr/lib/x86_64-linux-gnu")
        .named(NEEDED, "libc.so.6");
    assert_eq!(
        contaminations(LIBM, &searching.bytes(), &own()),
        [
            Contamination::Path("/x86_64-linux-gnu"),
            Contamination::SearchPath("/usr/lib/x86_64-linux-gnu".to_owned()),
        ]
    );
    let mut linked = Builder::new();
    linked
        .named(NEEDED, "libstdc++.so.6")
        .named(NEEDED, "libc.so.6")
        .comment(DEBIAN_GCC);
    let found = contaminations(LIBM, &linked.bytes(), &own());
    assert_eq!(found, [Contamination::Needed("libstdc++.so.6".to_owned())]);
    assert_eq!(
        found[0].to_string(),
        "it needs libstdc++.so.6, which the line does not ship"
    );
    // Named anywhere in it, as a configuration file or a string would.
    let said = b"prefix=/usr\nlibdir=/usr/lib/x86_64-linux-gnu\n";
    assert_eq!(
        contaminations("usr/lib/pkgconfig/x.pc", said, &own()),
        [Contamination::Path("/x86_64-linux-gnu")]
    );
    let message = contaminations("usr/lib/pkgconfig/x.pc", said, &own())[0].to_string();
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

/// Requirement: a file another GCC made -- another version of the
/// environment's, or a GCC of a build of its own -- is said, a start file
/// and a static library's member too, as each program later linked with
/// it would carry it; and an archive that cannot be read is not taken as
/// clean (brief toolchaindebian, item 4: the second breaker; the review of
/// block gnupart, finding 4). Technique: breakers. Oracle: the
/// `.comment` each GCC writes (`gcc/version.cc`).
#[test]
fn a_file_another_gcc_made_fails() {
    for other in ["GCC: (Debian 14.2.0-18) 14.2.0", "GCC: (GNU) 16.2.0"] {
        let mut library = Builder::new();
        library
            .named(NEEDED, "libc.so.6")
            .comment(DEBIAN_GCC)
            .comment(other);
        assert_eq!(
            contaminations(LIBM, &library.bytes(), &own()),
            [Contamination::Comment(other.to_owned())],
            "{other}"
        );
    }
    let other = "GCC: (Debian 14.2.0-18) 14.2.0";
    let mut start = Builder::new();
    start.file_type(1).comment(other);
    let start = start.bytes();
    let another = Contamination::Comment(other.to_owned());
    assert_eq!(
        contaminations(CRT1, &start, &own()),
        std::slice::from_ref(&another)
    );
    let archive = ar(&[("//", b"long names\n".as_slice()), ("crt1.o/", &start)]);
    let found = contaminations(NONSHARED, &archive, &own());
    assert_eq!(
        found,
        [Contamination::Member {
            name: "crt1.o".to_owned(),
            why: Box::new(another),
        }]
    );
    assert_eq!(
        found[0].to_string(),
        "its member crt1.o: it says it was made by \"GCC: (Debian 14.2.0-18) 14.2.0\", which is \
         no compiler of the line"
    );
    // The environment's own GCC, where its package is not laid: no GCC is
    // the line's then.
    let mut glibc_s = Builder::new();
    glibc_s.file_type(1).comment(DEBIAN_GCC);
    assert_eq!(
        contaminations(CRT1, &glibc_s.bytes(), &own_with(&[])),
        [Contamination::Comment(DEBIAN_GCC.to_owned())]
    );
    // Cut inside its member: nothing of it is said clean.
    let cut = &archive[..archive.len() - 8];
    assert_eq!(
        contaminations(NONSHARED, cut, &own()),
        [Contamination::Archive(
            atomos_archive_read::ar::Error::PastTheEnd {
                at: 8 + 60 + 12,
                size: u64::try_from(start.len()).expect("a size")
            }
        )]
    );
    // A thin archive names files outside it, which are not what ships.
    assert_eq!(
        contaminations(NONSHARED, b"!<thin>\n", &own()),
        [Contamination::Archive(atomos_archive_read::ar::Error::Thin)]
    );
}

/// Requirement: the runtime, which the official Clang builds, names the
/// official LLVM's compilers alone -- the environment's GCC, which builds
/// glibc, made none of it (brief toolchaindebian item 4; review of
/// toolchaindebian, finding 4) -- in each file a runtime pass installs, a
/// directory's below it too, and in each member of its static libraries;
/// glibc's files may name that GCC as before. Technique: breaker, and
/// decision table over the place (a runtime file, below a runtime
/// directory, glibc's, a path that only begins like a runtime one). Oracle:
/// the toolchain's own `compiler.comments` and llvm-runtimes' outputs.
#[test]
fn the_runtime_names_the_official_llvm_alone() {
    let clang = "clang version 23.1.8 (https://github.com/llvm/llvm-project \
                 8bd1f7f0e77138b8a5a310dd1d74e74510aa32a3)";
    let made_by = |comments: &[&str]| {
        let mut library = Builder::new();
        library.named(NEEDED, "libc.so.6");
        for comment in comments {
            library.comment(comment);
        }
        library.bytes()
    };
    let gcc_made = made_by(&[clang, DEBIAN_GCC]);
    let clang_made = made_by(&[clang]);
    let own = own();
    for runtime in [
        "usr/lib/libc++.so.1.0",
        "usr/lib/libunwind.so.1.0",
        "usr/lib/clang/23/lib/x86_64-pc-linux-gnu/clang_rt.crtbegin.o",
    ] {
        assert_eq!(
            contaminations(runtime, &gcc_made, &own),
            [Contamination::NotClang(DEBIAN_GCC.to_owned())],
            "{runtime}"
        );
        assert_eq!(contaminations(runtime, &clang_made, &own), [], "{runtime}");
    }
    // glibc's own, and a path that only begins as the runtime's does.
    for elsewhere in [LIBM, "usr/lib/clangx/libz.so.1"] {
        assert_eq!(
            contaminations(elsewhere, &gcc_made, &own),
            [],
            "{elsewhere}"
        );
    }
    // A member of the runtime's static library.
    let mut member = Builder::new();
    member.file_type(1).comment(DEBIAN_GCC);
    let archive = ar(&[
        ("//", b"long names\n".as_slice()),
        ("unwind.o/", &member.bytes()),
    ]);
    let found = contaminations("usr/lib/libunwind.a", &archive, &own);
    assert_eq!(
        found,
        [Contamination::Member {
            name: "unwind.o".to_owned(),
            why: Box::new(Contamination::NotClang(DEBIAN_GCC.to_owned())),
        }]
    );
    assert_eq!(
        found[0].to_string(),
        "its member unwind.o: it says it was made by \"GCC: (Debian 14.2.0-19) 14.2.0\", and the \
         runtime the official Clang builds is made by it and its LLD alone"
    );
    // Another compiler's is said as such, wherever the file lies.
    assert_eq!(
        contaminations(
            "usr/lib/libc++.so.1.0",
            &made_by(&["GCC: (GNU) 16.2.0"]),
            &own
        ),
        [Contamination::Comment("GCC: (GNU) 16.2.0".to_owned())]
    );
    assert!(own.clang_built.contains(&"/usr/lib/clang".to_owned()));
    assert!(
        !own.clang_built
            .iter()
            .any(|path| path == "/usr/lib/libm.so.6")
    );
}

/// Requirement: each way a file takes the environment is said, the
/// environment's other compilers, loader, libraries and search paths among
/// them. Technique: breaker. Oracle: what Debian's own Clang writes.
#[test]
fn each_way_of_the_environment_is_said() {
    let mut debian = Builder::new();
    debian
        .interpreter("/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")
        .named(NEEDED, "libc.so.6")
        .named(NEEDED, "libfoo.so.1")
        .named(RPATH, "/usr/local/lib:/opt/llvm/lib")
        .comment(DEBIAN_GCC)
        .comment("Debian clang version 19.1.7 (3+b1)");
    let found = contaminations(LIBM, &debian.bytes(), &own());
    assert_eq!(
        found,
        [
            Contamination::Path("/x86_64-linux-gnu"),
            Contamination::Path("/opt/llvm/"),
            Contamination::Interpreter("/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".to_owned()),
            Contamination::Needed("libfoo.so.1".to_owned()),
            Contamination::SearchPath("/usr/local/lib".to_owned()),
            Contamination::SearchPath("/opt/llvm/lib".to_owned()),
            Contamination::Comment("Debian clang version 19.1.7 (3+b1)".to_owned()),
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
    library.comment(DEBIAN_GCC);
    let whole = library.bytes();
    // Another machine's: the reader's first refusal.
    let mut foreign = whole.clone();
    foreign[0x12] = 183;
    assert_eq!(
        contaminations(LIBM, &foreign, &own()),
        [Contamination::Unreadable(atomos_elf::Error::NotX86_64)]
    );
    // A comment section past the file's end.
    let mut past = whole;
    let header = past.len() - 2 * 64;
    past[header + 24..header + 32].copy_from_slice(&u64::MAX.to_le_bytes());
    let found = contaminations(LIBM, &past, &own());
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
                own.comments[index % own.comments.len()].clone()
            } else {
                format!("clang version 19.1.{index} (Debian)")
            };
            file.comment(&comment);
            if !line_s {
                expected.push(Contamination::Comment(comment));
            }
        }
        prop_assert_eq!(contaminations(LIBM, &file.bytes(), &own), expected);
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

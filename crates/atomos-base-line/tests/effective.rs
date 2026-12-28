// SPDX-License-Identifier: Apache-2.0

//! The effective switches against the records real builds wrote: each
//! build system's own record of what it took, made on a build VM by the
//! commands the recipe's plan runs (docs/build/recipes.md, "The effective
//! switches"), held to what the line's recipes and two fixture projects
//! ask. The records are the oracle: each is what its upstream wrote, kept
//! as it was written.

use atomos_recipe::BASE;
use atomos_recipe::checks::{Log, ran};
use atomos_recipe::effective::{Effective, Format, Refused, Requested, held, held_to};
use atomos_recipe::found::foreign;
use atomos_recipe::options::{Untaken, option, taken};
use atomos_recipe::plan::{Step, plan};
use atomos_recipe::symbols;
use atomos_recipe::system::Build;

/// The crate's directory.
const HERE: &str = env!("CARGO_MANIFEST_DIR");

/// A kernel's kind of build, without its switches: the fragment it starts
/// from.
const KERNEL: &str = "kernel:\n  fragments:\n    - file: a.config\n      sha256: \
                      0000000000000000000000000000000000000000000000000000000000000000\n";

/// The `.config` the line's kernel recipe's release wrote on a build VM,
/// named by that release: a recipe moved to another release has no golden
/// until its own is made.
fn line_kernel_record() -> String {
    record(&format!("linux-{}.config", line_recipe("linux").version))
}

/// A record kept from the build VM.
fn record(file: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(HERE)
            .join("tests/fixtures/effective")
            .join(file),
    )
    .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)))
}

/// The line's recipe `name`.
fn line_recipe(name: &str) -> atomos_recipe::Recipe {
    atomos_base_line::recipes()
        .expect("the line's recipes")
        .into_iter()
        .find(|recipe| recipe.name.as_str() == name)
        .expect("the recipe")
}

/// The line's recipe `name`'s build.
fn line_build(name: &str) -> Build {
    line_recipe(name).build
}

/// A build read from `text`.
fn build(text: &str) -> Build {
    atomos_yaml::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The record `text` of `build`, held as a recipe of the line asks it.
fn line_held(build: &Build, text: &str) -> Result<Effective, Refused> {
    held(build, &Requested::all(build, &BASE.layout), text)
}

/// Each switch of `refused`, as its difference says it.
fn differences(refused: Result<Effective, Refused>) -> Vec<String> {
    match refused {
        Err(Refused::Differs(differ)) => differ.iter().map(ToString::to_string).collect(),
        other => panic!("refused for its switches: {other:?}"),
    }
}

/// Requirement: OpenSSL's build took every switch its recipe asks -- what
/// it leaves out and what it keeps on purpose: TLS 1.0 and 1.1 (decision
/// 0261), MD4, DES and the legacy provider (D-20261223-0556-2), RC4
/// (D-20261223-0640), the thread pool Argon2id's lanes run on (roadmap
/// M4.245) -- and the record says so (brief recipeeffective, test 5;
/// archreview-r37 R37-5), and its test programs are not built
/// (D-20261225-0414-8). Technique: integration over the record `perl
/// configdata.pm --options` printed after `Configure` ran with the plan's
/// switches, OpenSSL 3.5.10 on a build VM (atomos-build18, 2026-12-28,
/// with `no-tests`). Oracle: the upstream record itself.
#[test]
fn openssl_s_record_holds_every_switch_its_recipe_asks() {
    let build = line_build("openssl");
    let effective = line_held(&build, &record("openssl-options")).expect("taken as asked");
    for (feature, state) in [
        ("tls1", "enabled"),
        ("tls1_1", "enabled"),
        ("legacy", "enabled"),
        ("md4", "enabled"),
        ("des", "enabled"),
        ("rc4", "enabled"),
        ("rc2", "disabled"),
        ("ssl3", "disabled"),
        ("ktls", "enabled"),
        ("thread-pool", "enabled"),
        ("default-thread-pool", "enabled"),
        ("tests", "disabled"),
    ] {
        assert_eq!(
            effective.entries.get(feature).map(String::as_str),
            Some(state),
            "{feature}"
        );
    }
    // The record is whole: the features no switch names are in it too,
    // with the state the release's defaults gave them.
    assert!(effective.entries.len() > 100, "{}", effective.entries.len());
    // A record of a build that dropped a feature asked for refuses it.
    let dropped = record("openssl-options").replace("    rc4\n", "");
    assert_eq!(
        differences(line_held(&build, &dropped)),
        ["enable-rc4: requested enabled, effective absent from OpenSSL's configdata.pm --options"]
    );
}

/// Verifies: REQ-BUILD-22, 0300. Technique: scenario. Oracle: reference.
///
/// util-linux's build took every switch its recipe asks, each read back
/// from the output variable, conditional, definition, check or summary
/// line it decides: the programs in `/usr/bin` and `/usr/sbin`, none of
/// PAM's or the console's log-ins, no set-ID mode, every library a program
/// links found by its switch -- GNU Readline and libmagic among them, each
/// from its recipe of the line -- and none the host holds taken by its
/// default (D-20261227-2310; decision 0300, point 4 as amended 2026-12-28),
/// and a switch the build ignored fails (the coordinator, 2026-12-24). The
/// record is the whole `config.log` of `./configure` run with the plan's
/// arguments, its compiler and its profile's flags, util-linux 2.42.4 on a
/// build VM whose host holds PAM, GNU Readline 8.2, libsystemd and libudev,
/// the line's ncurses, readline and libmagic built by their recipes' plans
/// as its inputs, each found by `-L` and `-rpath-link` as the plan names
/// them, and the host's libcap-ng standing in for the fourth
/// (atomos-build19, 2026-12-30, Clang 19); what decides is the upstream
/// record itself.
#[test]
fn util_linux_s_config_log_holds_every_switch_its_recipe_asks() {
    let build = line_build("util-linux");
    let effective = line_held(&build, &record("config.log")).expect("taken as asked");
    for (entry, value) in [
        ("output bindir", "/usr/bin"),
        ("output sbindir", "/usr/sbin"),
        ("checked whether to build static libraries", "no"),
        ("conditional BUILD_LIBMOUNT", "true"),
        ("conditional BUILD_LIBFDISK", "true"),
        ("conditional HAVE_BTRFS", "true"),
        ("conditional HAVE_ECONF", "false"),
        ("conditional BUILD_LIBLASTLOG2", "false"),
        ("conditional HAVE_CRYPTSETUP", "false"),
        ("conditional USE_LIBMOUNT_UDEV_SUPPORT", "false"),
        ("conditional HAVE_UDEV", "false"),
        ("conditional BUILD_LOGIN", "false"),
        ("conditional BUILD_SU", "false"),
        ("conditional BUILD_RUNUSER", "false"),
        ("conditional BUILD_CHFN_CHSH", "false"),
        ("conditional HAVE_USER", "false"),
        ("conditional BUILD_AGETTY", "false"),
        ("conditional BUILD_SULOGIN", "false"),
        ("conditional MAKEINSTALL_DO_SETUID", "false"),
        ("conditional MAKEINSTALL_DO_CHOWN", "false"),
        ("conditional MAKEINSTALL_DO_TTY_SETGID", "false"),
        ("define HAVE_LIBNCURSESW", "1"),
        ("define HAVE_LIBTINFO", "1"),
        ("conditional HAVE_READLINE", "true"),
        ("conditional HAVE_CAP_NG", "true"),
        ("define HAVE_MAGIC", "1"),
        ("conditional BUILD_CRAMFS", "false"),
        ("conditional BUILD_MINIX", "false"),
        ("conditional BUILD_BFS", "false"),
        ("conditional HAVE_UTIL", "true"),
        ("conditional USE_HWCLOCK_GPLv3_DATETIME", "true"),
        ("conditional USE_HWCLOCK_CMOS", "true"),
        ("define USE_LIBMOUNT_MOUNTFD_SUPPORT", "1"),
        ("define HAVE_WIDECHAR", "1"),
        ("define ENABLE_NLS", "1"),
        ("summary Python", "no"),
        ("summary Systemd support", "no"),
        ("summary Wide-char support", "yes"),
    ] {
        assert_eq!(
            effective.entries.get(entry).map(String::as_str),
            Some(value),
            "{entry}"
        );
    }
    // Its run-checks -- whether it cross-compiles, thread-local storage
    // three times -- each ran its program.
    let runs = ran(Log::Autoconf, &record("config.log")).expect("every program ran");
    let checks: Vec<&str> = runs.iter().map(|run| run.check.as_str()).collect();
    assert_eq!(
        checks,
        [
            "whether we are cross compiling",
            "whether the target supports thread-local storage",
            "whether the target supports thread-local storage",
            "whether the target supports thread-local storage",
        ]
    );
}

/// Verifies: REQ-BUILD-22, 0300. Technique: fault-injection. Oracle: reference.
///
/// A util-linux build that took a switch otherwise than its recipe asks is
/// refused, each by the switch it ignored, read from the same record
/// changed in one place: login built where the host holds PAM's headers (the
/// same host at the release's defaults alone built login, su, runuser, chfn
/// and chsh); a C library without libutil.a, which finds no openpty and
/// builds no script; the release's own place for its essential programs,
/// /bin; a host without linux/btrfs.h, whose libmount lacks Btrfs's
/// subvolumes, which a person's own disk may carry; mkfs.minix built, a tool
/// of what the line's kernel refuses to mount (Q-074); libcryptsetup taken
/// into libmount's verity hook; a host without the mount API's headers; the
/// host's Python, which configure run without `--without-python` on the
/// same VM found and said in its summary alone; and a build that found no
/// GNU Readline or no libmagic -- its inputs not where the linker looks
/// (`--with-readline` ends configure otherwise, configure.ac:1266-1269,
/// but `--with-libmagic` does not, configure.ac:1749-1760) -- whose fdisk
/// edits no line and whose `more` knows ELF and a.out alone.
#[test]
fn a_util_linux_build_that_took_a_switch_otherwise_is_refused_by_it() {
    let build = line_build("util-linux");
    for (asked, taken, said) in [
        (
            "BUILD_LOGIN_TRUE='#'",
            "BUILD_LOGIN_TRUE=''",
            "--disable-login: requested false, effective true",
        ),
        (
            "HAVE_UTIL_TRUE=''",
            "HAVE_UTIL_TRUE='#'",
            "--with-util: requested true, effective false",
        ),
        (
            "bindir='/usr/bin'",
            "bindir='/bin'",
            "--bindir=/usr/bin: requested /usr/bin, effective /bin",
        ),
        (
            "HAVE_BTRFS_TRUE=''",
            "HAVE_BTRFS_TRUE='#'",
            "--with-btrfs: requested true, effective false",
        ),
        (
            "BUILD_MINIX_TRUE='#'",
            "BUILD_MINIX_TRUE=''",
            "--disable-minix: requested false, effective true",
        ),
        (
            "HAVE_CRYPTSETUP_TRUE='#'",
            "HAVE_CRYPTSETUP_TRUE=''",
            "--without-cryptsetup: requested false, effective true",
        ),
        (
            "#define USE_LIBMOUNT_MOUNTFD_SUPPORT 1\n",
            "",
            "--enable-libmount-mountfd-support: requested 1, effective not defined",
        ),
        (
            "        Python:                    \n",
            "        Python:                    /usr/bin/python3\n",
            "--without-python: requested no, effective yes",
        ),
        (
            "HAVE_READLINE_TRUE=''",
            "HAVE_READLINE_TRUE='#'",
            "--with-readline: requested true, effective false",
        ),
        (
            "#define HAVE_MAGIC 1\n",
            "",
            "--with-libmagic: requested 1, effective not defined",
        ),
    ] {
        let record = record("config.log");
        assert!(record.contains(asked), "{asked}");
        assert_eq!(
            differences(line_held(&build, &record.replace(asked, taken))),
            [said]
        );
    }
}

/// Requirement: kbd's build took every switch its recipe asks -- no
/// compressed data and no library to read it, no vlock, no XKB conversion,
/// no tests built (D-20261225-0414-8), translations kept (roadmap M24.19,
/// D-20261220-2110) -- and a build that
/// sees a library of its host is refused: the build declares no libbz2, and
/// configure looks for one with `AC_CHECK_LIB` whatever `--without-bzip2`
/// says (configure.ac:295-301@v2.10.0), so on a host that has it the
/// switch's record is not what the recipe asks (the coordinator, fix round
/// 1: the cause is the host, which the hermetic sandbox takes away; no
/// switch of ours covers it). Technique: integration over the whole
/// `config.log` of the plan's own `./configure` in two build roots, one
/// without libbz2 and one with the host's, and breakers of a conditional
/// and a definition. Oracle: the upstream records themselves, both of
/// atomos-build13 (2026-12-28, Clang 19.1.7): the first in a mount namespace
/// where libbz2's files read empty, standing in for the sandbox; the second
/// on the host as it is, whose summary said "with dlopen libbz2: yes".
#[test]
fn kbd_s_config_log_holds_every_switch_its_recipe_asks() {
    let build = line_build("kbd");
    let log = record("kbd/config.log");
    let effective = line_held(&build, &log).expect("taken as asked");
    for (entry, value) in [
        ("conditional VLOCK", "false"),
        ("conditional ENABLE_COMPRESS", "false"),
        ("conditional USE_ZLIB", "false"),
        ("conditional USE_BZIP2", "false"),
        ("conditional USE_LZMA", "false"),
        ("conditional USE_ZSTD", "false"),
        ("conditional USE_XKB", "false"),
        ("conditional TESTS_MEMCHECK", "false"),
        ("conditional BUILD_TESTS", "false"),
        ("conditional OPTIONAL_PROGS", "false"),
        ("conditional BUILD_LIBKEYMAP", "false"),
        ("conditional BUILD_LIBKFONT", "false"),
        ("define ENABLE_NLS", "1"),
    ] {
        assert_eq!(
            effective.entries.get(entry).map(String::as_str),
            Some(value),
            "{entry}"
        );
    }
    // The same configure on the host as it is: libbz2 found by the check the
    // switch does not reach, and that alone refused.
    assert_eq!(
        differences(line_held(&build, &record("kbd/config-host-libbz2.log"))),
        ["--without-bzip2: requested false, effective true"]
    );
    // Compression left to its default: configure takes the host's gzip and
    // installs every keymap and font compressed.
    let compressed = log
        .replace("ENABLE_COMPRESS_FALSE=''", "ENABLE_COMPRESS_FALSE='#'")
        .replace("ENABLE_COMPRESS_TRUE='#'", "ENABLE_COMPRESS_TRUE=''");
    assert_ne!(compressed, log, "the fixture's lines");
    assert_eq!(
        differences(line_held(&build, &compressed)),
        ["--disable-compress: requested false, effective true"]
    );
    // The translations dropped: no ENABLE_NLS defined.
    let untranslated = log.replace("#define ENABLE_NLS 1\n", "");
    assert_ne!(untranslated, log, "the fixture's lines");
    assert_eq!(
        differences(line_held(&build, &untranslated)),
        ["--enable-nls: requested 1, effective not defined"]
    );
    // Its run-checks -- whether it cross-compiles, and six checks
    // of the C library -- each ran its program.
    let runs = ran(Log::Autoconf, &log).expect("every program ran");
    let checks: Vec<&str> = runs.iter().map(|run| run.check.as_str()).collect();
    assert_eq!(
        checks,
        [
            "whether we are cross compiling",
            "for working chown",
            "for working fork",
            "whether lstat correctly handles trailing slash",
            "whether stat accepts an empty string",
            "whether malloc (0) returns nonnull",
            "whether realloc (0, 0) returns nonnull",
        ]
    );
}

/// Requirement: GNU Readline's configure took every switch its recipe asks
/// -- the line's ncurses as the terminal library, libtinfow named to the
/// shared libraries, no static archives -- each held by the output variable
/// it names, and a build that took another terminal library, or installed
/// the archives, is refused (brief readlinemagic, item 1). Its inputs:
/// integration over the config.log of readline 8.3 with its six patches,
/// configured by the line's plan with the line's ncurses 6.6 as its input
/// on a build VM (atomos-build19, 2026-12-30); breakers of each variable.
/// Oracle: the upstream record itself, whose libreadline.so.8.3 named
/// libtinfow.so.6 and no other terminal library (readelf -d).
///
/// Verifies: 0300. Technique: partition. Oracle: reference.
#[test]
fn readline_s_config_log_holds_every_switch_its_recipe_asks() {
    let build = line_build("readline");
    let log = record("readline/config.log");
    let effective = line_held(&build, &log).expect("taken as asked");
    for (entry, value) in [
        ("output TERMCAP_LIB", "-lncursesw"),
        ("output SHLIB_LIBS", " -ltinfow"),
        ("output STATIC_INSTALL_TARGET", ""),
    ] {
        assert_eq!(
            effective.entries.get(entry).map(String::as_str),
            Some(value),
            "{entry}"
        );
    }
    // configure's own search, which takes the first library of its host
    // that has tgetent -- the C library, termcap, tinfo, curses, ncursesw,
    // ncurses (aclocal.m4:925-940).
    let termcap = log.replace("TERMCAP_LIB='-lncursesw'", "TERMCAP_LIB='-ltermcap'");
    assert_ne!(termcap, log, "the fixture's lines");
    assert_eq!(
        differences(line_held(&build, &termcap)),
        ["bash_cv_termcap_lib=libncursesw: requested -lncursesw, effective -ltermcap"]
    );
    let tinfo = log.replace("SHLIB_LIBS=' -ltinfow'", "SHLIB_LIBS=' -ltinfo'");
    assert_ne!(tinfo, log, "the fixture's lines");
    assert_eq!(
        differences(line_held(&build, &tinfo)),
        ["--with-shared-termcap-library=-ltinfow: requested  -ltinfow, effective  -ltinfo"]
    );
    let archives = log.replace(
        "STATIC_INSTALL_TARGET=''",
        "STATIC_INSTALL_TARGET='install-static'",
    );
    assert_ne!(archives, log, "the fixture's lines");
    assert_eq!(
        differences(line_held(&build, &archives)),
        ["--disable-static: requested , effective install-static"]
    );
    // Its run-checks -- whether it cross-compiles, and seven checks of the
    // C library -- each ran its program.
    let runs = ran(Log::Autoconf, &log).expect("every program ran");
    let checks: Vec<&str> = runs.iter().map(|run| run.check.as_str()).collect();
    assert_eq!(
        checks,
        [
            "whether we are cross compiling",
            "for working chown",
            "for working strcoll",
            "if signal handlers must be reinstalled when invoked",
            "for presence of POSIX-style sigsetjmp/siglongjmp",
            "whether or not strcoll and strcmp differ",
            "for wcwidth broken with unicode combining characters",
            "size of wchar_t",
        ]
    );
}

/// Requirement: file's configure, asked for libmagic alone, took every switch
/// its recipe asks -- no decompressing library, neither seccomp nor Landlock
/// -- each held by the definition it names being absent, and a build that
/// found any of them on its host is refused, by the switch that asked it
/// away (brief readlinemagic, items 1 and 4). Its inputs: integration over
/// two config.logs of file 5.48, both with the plan's environment on a
/// build VM (atomos-build14, 2026-12-30): one of the plan's arguments, one
/// of the release's defaults alone, which found libseccomp, Landlock's
/// header and four of the six libraries on that host; and breakers of the
/// two libraries the host lacked. Oracle: the upstream records themselves.
///
/// Verifies: 0300. Technique: partition. Oracle: reference.
#[test]
fn libmagic_s_config_log_holds_every_switch_its_recipe_asks() {
    let build = line_build("libmagic");
    let log = record("libmagic/config.log");
    let effective = line_held(&build, &log).expect("taken as asked");
    for define in [
        "ZLIBSUPPORT",
        "BZLIBSUPPORT",
        "XZLIBSUPPORT",
        "ZSTDLIBSUPPORT",
        "LZLIBSUPPORT",
        "LRZIPLIBSUPPORT",
        "HAVE_LIBSECCOMP",
        "HAVE_LINUX_LANDLOCK_H",
    ] {
        assert_eq!(
            effective.entries.get(&format!("define {define}")),
            None,
            "{define}"
        );
    }
    // The release's defaults on the same host: each library and header it
    // found refused by the switch that asks it away.
    assert_eq!(
        differences(line_held(&build, &record("libmagic/config-defaults.log"))),
        [
            "--disable-zlib: requested not defined, effective 1",
            "--disable-bzlib: requested not defined, effective 1",
            "--disable-xzlib: requested not defined, effective 1",
            "--disable-zstdlib: requested not defined, effective 1",
            "--disable-libseccomp: requested not defined, effective 1",
            "--disable-landlock: requested not defined, effective 1",
        ]
    );
    // The two libraries no build VM has: found, each refused alone too.
    for (switch, define) in [
        ("--disable-lzlib", "LZLIBSUPPORT"),
        ("--disable-lrziplib", "LRZIPLIBSUPPORT"),
    ] {
        let found = log.replace(
            "#define PACKAGE_NAME \"file\"\n",
            &format!("#define PACKAGE_NAME \"file\"\n#define {define} 1\n"),
        );
        assert_ne!(found, log, "the fixture's lines");
        assert_eq!(
            differences(line_held(&build, &found)),
            [format!("{switch}: requested not defined, effective 1")],
            "{define}"
        );
    }
    // Its run-checks -- whether it cross-compiles, mmap and fork -- each
    // ran its program.
    let runs = ran(Log::Autoconf, &log).expect("every program ran");
    let checks: Vec<&str> = runs.iter().map(|run| run.check.as_str()).collect();
    assert_eq!(
        checks,
        [
            "whether we are cross compiling",
            "for working mmap",
            "for working fork",
        ]
    );
}

/// Requirement: glibc's one configure took every switch its recipe asks,
/// each held by the definition or the output variable it names, with the
/// text config.log records of it -- and a switch the build ignored fails
/// (the review of gnupart, finding 5). Technique: integration over the
/// whole `config.log` of the glibc pass's configure with the plan's
/// arguments, at 21db70be by Debian 13's GCC in a root laid from the
/// toolchain's environment packages alone, no `g++` among them (atomos-build12,
/// 2026-12-29; measurement 0508), and one breaker per kind of symbol.
/// Oracle: the upstream record itself.
#[test]
fn glibc_s_config_log_holds_every_switch_its_recipe_asks() {
    let glibc = atomos_base_line::toolchain_recipes()
        .expect("the toolchain's recipes")
        .into_iter()
        .find(|recipe| recipe.name.as_str() == "glibc")
        .expect("glibc");
    let effective = line_held(&glibc.build, &record("glibc-config.log")).expect("taken as asked");
    for (entry, value) in [
        (
            "define __LINUX_KERNEL_VERSION",
            "(6 * 65536 + 12 * 256 + 0)",
        ),
        ("define STACK_PROTECTOR_LEVEL", "3"),
        ("define BIND_NOW", "1"),
        ("define DEFAULT_DL_X86_CET_CONTROL", "cet_elf_property"),
        ("output libc_cv_fortify_source", "yes"),
        ("output rtld_early_cflags", "-march=x86-64"),
        ("output use_nscd", "no"),
        ("output libc_cv_rtlddir", "/usr/lib"),
    ] {
        assert_eq!(
            effective.entries.get(entry).map(String::as_str),
            Some(value),
            "{entry}"
        );
    }
    // The toolchain pass's own switches are its placement's (pass 2 of
    // data/toolchain.yaml), asked after the recipe's by that pass's hold
    // step: the record holds them, and keeps what they are held to.
    let toolchain = atomos_base_line::toolchain().expect("the line's toolchain");
    let recipes = atomos_base_line::toolchain_recipes().expect("the toolchain's recipes");
    let passes = toolchain.passes(&recipes).expect("the passes");
    let pass = passes
        .iter()
        .find(|pass| {
            pass.recipe.name.as_str() == "glibc"
                && pass
                    .switches
                    .iter()
                    .any(|switch| switch.spelled() == "BUILD_CC=gcc")
        })
        .expect("the pass that builds the C library for the line");
    let mut asked = Requested::all(&glibc.build, &BASE.layout);
    asked.extend(
        pass.switches
            .iter()
            .filter_map(|switch| switch.held().ok().cloned()),
    );
    let kept = held(&glibc.build, &asked, &record("glibc-config.log")).expect("taken as asked");
    for (entry, value) in [
        ("output sysheaders", "/destination/usr/include"),
        ("output BUILD_CC", "gcc"),
    ] {
        assert_eq!(
            kept.entries.get(entry).map(String::as_str),
            Some(value),
            "{entry}"
        );
    }
    // A build that took another stack protector, or kept the name service
    // cache daemon, is refused by the switch that asked otherwise.
    let weaker = record("glibc-config.log").replace(
        "#define STACK_PROTECTOR_LEVEL 3\n",
        "#define STACK_PROTECTOR_LEVEL 2\n",
    );
    assert_eq!(
        differences(line_held(&glibc.build, &weaker)),
        ["--enable-stack-protector=strong: requested 3, effective 2"]
    );
    let with_nscd = record("glibc-config.log").replace("use_nscd='no'", "use_nscd='yes'");
    assert_eq!(
        differences(line_held(&glibc.build, &with_nscd)),
        ["--disable-nscd: requested no, effective yes"]
    );
}

/// A Makefile build took every variable its recipe gives on make's command
/// line, read back from make's own data base, and one the Makefile overrides,
/// or never received, is refused (brief recipekinds, item 1: "a Makefile driven
/// by variables"; decision 0300). Its inputs: integration over the data base
/// `make --print-data-base` printed with the plan's variables, zstd 1.6.0's
/// `lib`, in the plan's places on a build VM (atomos-build12, 2026-12-24); what
/// decides: the upstream record itself, and GNU make's origins (6.10 "Variables
/// from the Environment", 6.7 "The override Directive").
///
/// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle: reference.
#[test]
fn zstd_s_make_database_holds_every_variable_its_recipe_gives() {
    let build = line_build("zstd");
    let database = record("zstd/make-database");
    let effective = line_held(&build, &database).expect("taken as asked");
    for (variable, value) in [
        ("PREFIX", "/usr"),
        ("LIBDIR", "/usr/lib"),
        ("ZSTD_LEGACY_SUPPORT", "0"),
        ("ZSTD_LIB_DEPRECATED", "0"),
        ("ZSTD_LIB_COMPRESSION", "1"),
    ] {
        assert_eq!(
            effective.entries.get(variable).map(String::as_str),
            Some(value),
            "{variable}"
        );
    }
    // The environment's variables are not the recipe's: CC and the flags
    // come from the plan's environment, not its command line.
    assert_eq!(effective.entries.get("CC"), None);
    // A variable never given is absent from the command line's.
    let never_given = database.replace("# command line\nZSTD_LEGACY_SUPPORT = 0\n", "");
    assert_ne!(never_given, database, "the fixture's lines");
    assert_eq!(
        differences(line_held(&build, &never_given)),
        ["ZSTD_LEGACY_SUPPORT=0: requested 0, effective absent from GNU make's data base"]
    );
    // A Makefile's override of a variable given is the build's, not the
    // recipe's, and refused.
    let overridden = database.replace(
        "# command line\nZSTD_LEGACY_SUPPORT = 0\n",
        "# 'override' directive (from 'Makefile', line 1)\nZSTD_LEGACY_SUPPORT := 5\n",
    );
    assert_ne!(overridden, database, "the fixture's line");
    assert_eq!(
        differences(line_held(&build, &overridden)),
        [
            "ZSTD_LEGACY_SUPPORT=0: requested 0, effective 5, set by an override directive of \
             the Makefile"
        ]
    );
}

/// Verifies: 0300. Technique: partition. Oracle: reference.
///
/// `SELinux`'s two libraries were built as their recipes ask: libsepol for
/// its headers and static library alone, without its CIL compiler, whose
/// oracle is a guest of its own (docs/build/selinux-oracle.md), and
/// libselinux without the clients of translations, booleans and the X
/// server's labels that nothing atomos runs calls (D-20261229-2247,
/// D-20261223-0556-4). Its inputs: integration over the data base `make
/// --print-data-base` printed with each plan's variables, the userspace
/// release 3.12.2 in the plan's places on build VMs (atomos-build2,
/// libselinux's on atomos-build7, 2026-12-30, Clang 19.1.7, brief
/// selinuxrecipes), each variable given
/// a class of its own, and the class of a variable never given: the CIL
/// compiler built after all. What decides: the upstream records
/// themselves, and GNU make's origins.
#[test]
fn selinux_s_libraries_make_databases_hold_every_variable_their_recipes_give() {
    for (recipe, given) in [
        (
            "libsepol",
            &[
                ("PREFIX", "/usr"),
                ("LIBDIR", "/usr/lib"),
                ("DISABLE_SHARED", "y"),
                ("DISABLE_CIL", "y"),
            ][..],
        ),
        (
            "libselinux",
            &[
                ("PREFIX", "/usr"),
                ("LIBDIR", "/usr/lib"),
                ("SHLIBDIR", "/usr/lib"),
                ("DISABLE_SETRANS", "y"),
                ("DISABLE_BOOL", "y"),
                ("DISABLE_X11", "y"),
                ("DISABLE_RPM", "y"),
                ("EXTRA_LD_FLAGS", "--undefined-version"),
            ][..],
        ),
    ] {
        let build = line_build(recipe);
        let database = record(&format!("{recipe}/make-database"));
        let effective = line_held(&build, &database).expect("taken as asked");
        for (variable, value) in given {
            assert_eq!(
                effective.entries.get(*variable).map(String::as_str),
                Some(*value),
                "{recipe}: {variable}"
            );
        }
    }
    let build = line_build("libsepol");
    let database = record("libsepol/make-database");
    let compiler = database.replace("# command line\nDISABLE_CIL = y\n", "");
    assert_ne!(compiler, database, "the fixture's lines");
    assert_eq!(
        differences(line_held(&build, &compiler)),
        ["DISABLE_CIL=y: requested y, effective absent from GNU make's data base"]
    );
}

/// Configure's settings that no conditional or definition records are held
/// where they are recorded -- libxcrypt's valued switch
/// `--enable-hashes=yescrypt` by its output variable, libtool's
/// `--disable-static` by its check's logged result -- and curl's features
/// turned off by the definitions their switches make, each refused where the
/// build took another value (brief recipekinds, items 1 and 4: "valued
/// switches", "a setting recorded only as an output variable or by libtool",
/// "an inverted define"). Its inputs: integration over the whole `config.log`
/// of each, configured with the plan's arguments in its places on a build VM;
/// what decides: the upstream records themselves.
///
/// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle: reference.
#[test]
fn configure_s_variables_checks_and_inverse_definitions_hold_their_switches() {
    let build = line_build("libxcrypt");
    let log = record("libxcrypt/config.log");
    let effective = line_held(&build, &log).expect("taken as asked");
    for (entry, value) in [
        ("output hashes_enabled", ",yescrypt,"),
        ("checked whether to build static libraries", "no"),
    ] {
        assert_eq!(
            effective.entries.get(entry).map(String::as_str),
            Some(value),
            "{entry}"
        );
    }
    // Its confdefs.h defines a function-like macro, read as such.
    assert!(effective.entries.len() > 50, "{}", effective.entries.len());
    let every_hash = log.replace(
        "hashes_enabled=',yescrypt,'",
        "hashes_enabled=',yescrypt,sha512crypt,'",
    );
    assert_ne!(every_hash, log, "the fixture's line");
    assert_eq!(
        differences(line_held(&build, &every_hash)),
        ["--enable-hashes=yescrypt: requested ,yescrypt,, effective ,yescrypt,sha512crypt,"]
    );
    let static_too = log.replace(
        "checking whether to build static libraries\nconfigure:14894: result: no\n",
        "checking whether to build static libraries\nconfigure:14894: result: yes\n",
    );
    assert_ne!(static_too, log, "the fixture's line");
    assert_eq!(
        differences(line_held(&build, &static_too)),
        ["--disable-static: requested no, effective yes"]
    );
    let curl = line_build("curl");
    let log = record("curl/config.log");
    let effective = line_held(&curl, &log).expect("taken as asked");
    assert_eq!(
        effective
            .entries
            .get("define CURL_DISABLE_LDAP")
            .map(String::as_str),
        Some("1")
    );
    // confdefs.h's own line, not the copies the logged tests print.
    let with_ldap = log.replace("\n#define CURL_DISABLE_LDAP 1\n", "\n");
    assert_ne!(with_ldap, log, "the fixture's line");
    assert_eq!(
        differences(line_held(&curl, &with_ldap)),
        ["--disable-ldap: requested 1, effective not defined"]
    );
}

/// A `configure` made by Thomas Dickey's autoconf -- which logs no output
/// variables and refuses no unknown option -- took every switch its recipe
/// asks, read back from its `confdefs.h` and the answers it logged, a switch it
/// ignored refused; its run-checks each ran their program; and the script, read
/// before it runs, takes every switch asked and is refused one it does not
/// (brief recipekinds, item 1: "ncurses Dickey autoconf ... read from the
/// script, never by trying"). Its inputs: integration over the whole
/// `config.log` of ncurses 6.6 configured with its plan's arguments on a build
/// VM (atomos-build12, 2026-12-24), and over its script's option parser and its
/// option comments (`configure:195-497` and every `# Check whether` line); what
/// decides: the upstream record and script themselves.
///
/// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle: reference.
#[test]
fn ncurses_s_dickey_log_holds_its_switches_and_its_script_takes_them() {
    let recipe = line_recipe("ncurses");
    let log = record("ncurses/config.log");
    let effective = line_held(&recipe.build, &log).expect("taken as asked");
    for (entry, value) in [
        ("checked if you want to build shared libraries", "yes"),
        ("checked if you want to build static libraries", "no"),
        ("checked if you want to build with Ada", "no"),
        (
            "checked for /usr/bin/pkg-config library directory",
            "/usr/lib/pkgconfig",
        ),
        ("define USE_WIDEC_SUPPORT", "1"),
    ] {
        assert_eq!(
            effective.entries.get(entry).map(String::as_str),
            Some(value),
            "{entry}"
        );
    }
    let narrow = log.replace("\n#define USE_WIDEC_SUPPORT 1\n", "\n");
    assert_ne!(narrow, log, "the fixture's line");
    assert_eq!(
        differences(line_held(&recipe.build, &narrow)),
        ["--enable-widec: requested 1, effective not defined"]
    );
    let with_ada = log.replace(
        "checking if you want to build with Ada\nconfigure:3973: result: no\n",
        "checking if you want to build with Ada\nconfigure:3973: result: yes\n",
    );
    assert_ne!(with_ada, log, "the fixture's line");
    assert_eq!(
        differences(line_held(&recipe.build, &with_ada)),
        ["--without-ada: requested no, effective yes"]
    );
    let runs = ran(Log::Autoconf, &log).expect("every program ran");
    assert_eq!(runs.len(), 16);
    // The script takes every switch the plan asks, and no other.
    let script = record("ncurses/configure-options");
    let options: Vec<String> = recipe
        .build
        .switches()
        .iter()
        .filter_map(|switch| option(switch.toggle()))
        .collect();
    assert_eq!(options.len(), recipe.build.switches().len());
    assert_eq!(taken(&script, &options), Ok(()));
    assert_eq!(
        taken(&script, &["--enable-no-such-thing".to_owned()]),
        Err(Untaken(vec!["--enable-no-such-thing".to_owned()]))
    );
}

/// Requirement: a configure or meson run-check whose program the loader
/// refused -- a library it loads laid `noexec`, as a `link` input is laid
/// -- fails, naming the check, its status and the library, so that the
/// input is made `run`; the same check with its library runnable passes
/// (basebuildplan section 3.2; the coordinator, 2026-12-24). Technique:
/// integration over two fixture projects with one run-check each, against
/// a probe library, configured on a build VM (atomos-build3, 2026-12-24)
/// once with the library's directory as any other and once bind-mounted
/// `noexec` in a user and mount namespace (`tests/fixtures/effective/
/// runcheck`). Oracle: the records -- configure said "checking whether the
/// probe library runs... no" and meson "runs: NO (127)", both ending 0.
#[test]
fn a_run_check_against_a_library_laid_noexec_is_refused() {
    let refused =
        |log: Log, file: &str| atomos_error::said(&ran(log, &record(file)).expect_err(file));
    let runs = ran(Log::Autoconf, &record("runcheck/config-ran.log")).expect("ran");
    assert_eq!(
        runs.last().map(ToString::to_string).as_deref(),
        Some("whether the probe library runs: status 0")
    );
    assert_eq!(
        refused(Log::Autoconf, "runcheck/config.log"),
        "a run-check's program did not run -- whether the probe library runs: status 127, the \
         loader: libprobe.so: failed to map segment from shared object: what it loads is an \
         input the build runs, not only links against, and is declared so"
    );
    let runs = ran(Log::Meson, &record("runcheck/meson-log-ran.txt")).expect("ran");
    assert_eq!(
        runs.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["the probe library runs: status 0"]
    );
    assert_eq!(
        refused(Log::Meson, "runcheck/meson-log.txt"),
        "a run-check's program did not run -- the probe library runs: status 127, the loader: \
         libprobe.so: failed to map segment from shared object: what it loads is an input the \
         build runs, not only links against, and is declared so"
    );
}

/// Requirement: systemd's build took every switch its recipe asks -- what
/// it keeps on purpose (polkit for logind's console switch, decision 0293;
/// the BPF framework that makes the walls hold, archreview-r29; `SELinux`,
/// whose policy PID 1 loads before any unit, D-20261229-2247; `AppArmor`,
/// Q-576; resolved for multicast DNS alone, Q-574; PID 1's metrics,
/// D-20261223-1738) and what it leaves out, its tests among them
/// (D-20261225-0414-8) -- and no option of the build is
/// the build host's: every option its record leaves `auto` is a meson
/// feature, which `-Dauto_features=disabled` disables; every run-check of
/// its configuration ran its program, and none reads the build host's
/// `/etc` (brief systemdrecipe, item 1;
/// archreview-r30 and r38 addenda); and what it was given outside its
/// places, which the hold of what a build found refuses, said by path and
/// line (the coordinator's ruling of 2026-12-28 on the glib block).
/// Technique: integration over the records the plan's own `meson setup`
/// wrote, systemd v263 on a build VM
/// (atomos-build2, 2026-12-30, Clang 19.1.7, meson 1.7.0; libselinux the
/// line's recipe built, brief selinuxrecipes), under the plan's
/// `--buildtype=release` and `-Dtests=false`, every switch held; error
/// guessing -- the record of a build that dropped polkit. Oracle: the
/// upstream records themselves, and meson's documented `auto_features`.
#[test]
fn systemd_s_record_holds_every_switch_and_no_option_is_the_build_host_s() {
    let build = line_build("systemd");
    let text = record("systemd/intro-buildoptions.json");
    let effective = line_held(&build, &text).expect("taken as asked");
    for (option, value) in [
        ("auto_features", "disabled"),
        ("polkit", "enabled"),
        ("bpf-framework", "enabled"),
        ("selinux", "enabled"),
        ("apparmor", "enabled"),
        ("report", "enabled"),
        ("resolve", "true"),
        ("nss-resolve", "enabled"),
        ("default-mdns", "resolve"),
        ("dns-servers", ""),
        ("sbat-distro", ""),
        ("vmlinux-h", "disabled"),
        ("oomd", "false"),
        ("initrd", "false"),
        ("mountfsd", "true"),
        ("nsresourced", "true"),
        ("mode", "release"),
        ("system-alloc-uid-min", "100"),
        ("system-uid-max", "999"),
        ("system-alloc-gid-min", "100"),
        ("system-gid-max", "999"),
    ] {
        assert_eq!(
            effective.entries.get(option).map(String::as_str),
            Some(value),
            "{option}"
        );
    }
    // Every option left `auto` is a feature, which the plan's
    // `auto_features` disables: none is the host's.
    assert_eq!(left_auto(&text), Vec::<String>::new());
    // A build that dropped polkit is refused.
    let dropped = text.replacen(
        "\"name\": \"polkit\",\n    \"value\": \"enabled\"",
        "\"name\": \"polkit\",\n    \"value\": \"disabled\"",
        1,
    );
    assert_ne!(dropped, text, "the record names polkit as meson writes it");
    assert_eq!(
        differences(line_held(&build, &dropped)),
        ["-Dpolkit=enabled: requested enabled, effective disabled"]
    );
    // Every run-check of its configuration ran its program.
    let log = record("systemd/meson-log.txt");
    ran(Log::Meson, &log).expect("every run-check ran");
    // Recorded before the line laid its inputs as one root, against the
    // build host's development files: the hold of what a build found
    // refuses it (the glib block's fix round, 2026-12-28) -- libselinux's
    // pkg-config file naming `/usr` among them.
    assert_eq!(
        foreign(&log, "")
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [
            "-L/usr/lib/x86_64-linux-gnu (meson-log.txt, line 2309)",
            "-I/usr/include/libmount (meson-log.txt, line 2389)",
            "-I/usr/include/blkid (meson-log.txt, line 2389)",
            "-L/usr/lib (meson-log.txt, line 2456)",
            "-I/usr/include/tss2 (meson-log.txt, line 2686)",
        ]
    );
    // No command of its configuration reads the build host's /etc: an
    // option left at its default there (the system-account range read
    // /etc/login.defs) would make the build the host's.
    let host: Vec<&str> = log
        .lines()
        .filter(|line| line.starts_with("Running command:") && line.contains(" /etc/"))
        .collect();
    assert_eq!(host, Vec::<&str>::new());
}

/// Requirement: Mesa's build took every switch its recipe asks -- the
/// drivers of the hardware atomos supports for Wayland alone
/// (D-20261223-0556, D-20261227-1051, Q-301), no LLVM and no software rasteriser
/// (D-20261226-1715-2), the internal shaders by the mesa-clc recipe's tools
/// -- and no option of the build is the build host's: an option left `auto`
/// is a meson feature, which `-Dauto_features=disabled` disables, or one of
/// three that Mesa decides from its other options alone; every run-check of
/// its configuration ran its program (brief mesarecipe). Technique:
/// integration over the records a `meson setup` with the plan's switches
/// and variables wrote under the release configuration (measurement 0449:
/// `--buildtype=release`, the common flags without an `-O`), Mesa 26.3.3 on
/// a build VM (atomos-build3, 2026-12-28, the official Clang 23.1.8,
/// meson 1.7.0, a Debian 13 build root with the inputs installed into it,
/// Debian's zlib, zstd and expat standing in for the line's recipes);
/// decision table -- NDEBUG is in effect exactly when `b_ndebug` is `true`,
/// or `if-release` under the release build type; error guessing -- the
/// record of a build that took LLVM, and one whose build type fell back to
/// `plain`, where Mesa's assertions stay in. Oracle: the upstream records
/// themselves; `meson.build:599` (`egl-native-platform`, read only for a
/// platform meson cannot detect), `:1032-1033` (`precomp-compiler`, `auto`
/// is not `enabled`) and `src/compiler/clc/meson.build:13-14`
/// (`mesa-clc-bundle-headers`, read only where Mesa builds its own clc).
#[test]
fn mesa_s_record_holds_every_switch_and_no_option_is_the_build_host_s() {
    let build = line_build("mesa");
    let text = record("mesa/intro-buildoptions.json");
    let effective = line_held(&build, &text).expect("taken as asked");
    for (option, value) in [
        ("auto_features", "disabled"),
        ("platforms", "wayland"),
        ("gallium-drivers", "iris,radeonsi,virgl"),
        ("vulkan-drivers", "intel,amd"),
        ("llvm", "disabled"),
        ("mesa-clc", "system"),
        ("video-codecs", "av1dec,av1enc,vp9dec,jpegdec"),
        ("intel-elk", "true"),
        ("xmlconfig", "auto"),
    ] {
        assert_eq!(
            effective.entries.get(option).map(String::as_str),
            Some(value),
            "{option}"
        );
    }
    let options: Vec<atomos_json::Value> = atomos_json::from_str(&text).expect("the record");
    let feature = atomos_json::json!(["enabled", "disabled", "auto"]);
    let left: Vec<&str> = options
        .iter()
        .filter(|option| option["value"] == "auto")
        .filter(|option| option["choices"] != feature)
        .filter_map(|option| option["name"].as_str())
        .collect();
    assert_eq!(
        left,
        [
            "egl-native-platform",
            "mesa-clc-bundle-headers",
            "precomp-compiler"
        ]
    );
    // Built in its project's release configuration, and so without
    // assertions: NDEBUG is in effect by Mesa's own rule.
    assert_eq!(
        effective.entries.get("buildtype").map(String::as_str),
        Some("release")
    );
    assert_eq!(asserting(&options), Some(false), "NDEBUG under release");
    // A build that took LLVM is refused.
    let with_llvm = text.replacen(
        "\"name\": \"llvm\",\n    \"value\": \"disabled\"",
        "\"name\": \"llvm\",\n    \"value\": \"enabled\"",
        1,
    );
    assert_ne!(with_llvm, text, "the record names llvm as meson writes it");
    assert_eq!(
        differences(line_held(&build, &with_llvm)),
        ["-Dllvm=disabled: requested disabled, effective enabled"]
    );
    // One built as the former plan did, `plain`, is refused, and would
    // have kept its assertions.
    let plain = text.replacen(
        "\"name\": \"buildtype\",\n    \"value\": \"release\"",
        "\"name\": \"buildtype\",\n    \"value\": \"plain\"",
        1,
    );
    assert_ne!(
        plain, text,
        "the record names the buildtype as meson writes it"
    );
    assert_eq!(
        differences(line_held(&build, &plain)),
        ["--buildtype=release: requested release, effective plain"]
    );
    let plain: Vec<atomos_json::Value> = atomos_json::from_str(&plain).expect("the record");
    assert_eq!(asserting(&plain), Some(true), "assertions under plain");
    ran(Log::Meson, &record("mesa/meson-log.txt")).expect("every run-check ran");
}

/// Whether a Mesa build of these options keeps its assertions: not where
/// NDEBUG is in effect -- `b_ndebug` `true`, or `if-release` under the
/// `release` buildtype (Mesa's `with_mesa_ndebug`,
/// `meson.build:61-62@mesa-26.3.3`, which adds `-DNDEBUG`, `:82-83`, as
/// meson's own `b_ndebug` does). None where the record lacks either option.
fn asserting(options: &[atomos_json::Value]) -> Option<bool> {
    let value = |name: &str| {
        options
            .iter()
            .find(|option| option["name"] == name)
            .and_then(|option| option["value"].as_str())
    };
    let (ndebug, buildtype) = (value("b_ndebug")?, value("buildtype")?);
    Some(!(ndebug == "true" || (buildtype == "release" && ndebug == "if-release")))
}

/// The options of meson's record `text` (`intro-buildoptions.json`) left
/// `auto` that are no feature -- whose choices are not meson's three: a
/// value the build host decides, which `auto_features` does not reach.
fn left_auto(text: &str) -> Vec<String> {
    let options: Vec<atomos_json::Value> = atomos_json::from_str(text).expect("the record");
    let feature = atomos_json::json!(["enabled", "disabled", "auto"]);
    options
        .iter()
        .filter(|option| option["value"] == "auto")
        .filter(|option| option["choices"] != feature)
        .filter_map(|option| option["name"].as_str())
        .map(str::to_owned)
        .collect()
}

/// Requirement: GLib's build took every switch its recipe asks -- its
/// debug infrastructure off as upstream advises distributions
/// (`meson.options:121@2.90.3`), its translations on (D-20261220-2110),
/// introspection and its own tests off -- under meson's release build type,
/// and no option of the build is the build host's: every option its record
/// leaves `auto` is a meson feature, which `-Dauto_features=disabled`
/// disables; every run-check of its configuration that compiled ran its
/// program; and each of its four inputs was looked up in that input's own
/// files, at that recipe's release (brief 02-glib; roadmap M24.22). And
/// the breaker of the hold of what a build found: the inputs' pkg-config
/// files name `/usr`, and on this host, which has Debian's development
/// packages, meson took libmount's headers and library from it, which the
/// plan's hold refuses by path and line (`atomos_recipe::found`; the
/// coordinator's ruling of 2026-12-28) -- recorded before the line laid its
/// inputs as one root, where what their files name is where they lie
/// (docs/build/recipes.md, "GLib").
/// Technique: integration over the records the plan's `meson setup` wrote,
/// as it was before it named meson's machine file (`plan::MESON_MACHINE`,
/// which only `CMake`'s lookups read: that zlib-rs is found through
/// `CMake` with it these records do not show), GLib 2.90.3 on a build VM
/// (atomos-build16, 2026-12-28, Clang 19, meson 1.7.0), its four inputs
/// built by their own plans and laid read-only and `noexec` at
/// `/inputs/<recipe>`, as the sandbox lays a
/// `link` input; error guessing -- the record of a build that kept GLib's
/// debug infrastructure, and one that left the file monitor's backend
/// `auto`. Oracle: the upstream records themselves, meson's
/// documented `auto_features`, and the input recipes' versions -- zlib's
/// the `ZLIB_VERSION` of zlib-rs's `zlib.h`, `1.3.2.zlib-rs-0.6.10`.
#[test]
fn glib_s_record_holds_every_switch_and_looks_each_input_up_in_its_own() {
    let build = line_build("glib");
    let text = record("glib/intro-buildoptions.json");
    let effective = line_held(&build, &text).expect("taken as asked");
    for (option, value) in [
        ("buildtype", "release"),
        ("auto_features", "disabled"),
        ("glib_debug", "disabled"),
        ("nls", "enabled"),
        ("libmount", "enabled"),
        ("file_monitor_backend", "inotify"),
        ("introspection", "disabled"),
        ("tests", "false"),
    ] {
        assert_eq!(
            effective.entries.get(option).map(String::as_str),
            Some(value),
            "{option}"
        );
    }
    // Every option left `auto` is a feature, which the plan's
    // `auto_features` disables: none is the host's.
    assert_eq!(left_auto(&text), Vec::<String>::new());
    // The file monitor's backend, a choice of GLib's own, left `auto`: the
    // build host would decide it.
    let guessed = text.replacen(
        "\"name\": \"file_monitor_backend\",\n    \"value\": \"inotify\"",
        "\"name\": \"file_monitor_backend\",\n    \"value\": \"auto\"",
        1,
    );
    assert_ne!(
        guessed, text,
        "the record names the backend as meson writes it"
    );
    assert_eq!(left_auto(&guessed), ["file_monitor_backend"]);
    // A build that kept GLib's debug infrastructure is refused.
    let debugging = text.replacen(
        "\"name\": \"glib_debug\",\n    \"value\": \"disabled\"",
        "\"name\": \"glib_debug\",\n    \"value\": \"enabled\"",
        1,
    );
    assert_ne!(
        debugging, text,
        "the record names glib_debug as meson writes it"
    );
    assert_eq!(
        differences(line_held(&build, &debugging)),
        ["-Dglib_debug=disabled: requested disabled, effective enabled"]
    );
    // Every run-check of its configuration that compiled ran its program
    // (one did not compile: whether va_lists copy as values), its inputs laid
    // `noexec`: none loads an input, which would be `run`.
    let log = record("glib/meson-log.txt");
    ran(Log::Meson, &log).expect("every run-check ran");
    // Each library GLib's build looked up is its input's, at the input
    // recipe's release: by its pkg-config file for three, by CMake's
    // FindZLIB under the plan's `CMAKE_PREFIX_PATH` for zlib-rs, which
    // ships no `zlib.pc` -- and that one found where the plan lays it.
    let version = |name: &str| line_recipe(name).version.to_string();
    let found: Vec<&str> = log
        .lines()
        .filter(|line| line.starts_with("Run-time dependency ") && line.contains(" found: YES "))
        .collect();
    assert_eq!(
        found,
        [
            format!(
                "Run-time dependency libpcre2-8 found: YES {}",
                version("pcre2")
            ),
            format!(
                "Run-time dependency libffi found: YES {}",
                version("libffi")
            ),
            "Run-time dependency zlib found: YES 1.3.2".to_owned(),
            format!(
                "Run-time dependency mount found: YES {}",
                version("util-linux")
            ),
        ]
    );
    assert!(
        log.lines()
            .any(|line| line == "Libraries:            ['/inputs/zlib-rs/usr/lib/libz.so']"),
        "zlib is zlib-rs's, where the plan lays it"
    );
    // What it was given outside its places, where the log says it: the
    // hold refuses this build.
    assert_eq!(
        foreign(&log, "")
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [
            "-L/usr/lib (meson-log.txt, line 7477)",
            "-I/usr/include/libmount (meson-log.txt, line 7730)",
            "-I/usr/include/blkid (meson-log.txt, line 7730)",
            "/usr/lib/x86_64-linux-gnu/libmount.so (meson-log.txt, line 7772)",
        ]
    );
}

/// Requirement: under `-Dauto_features=disabled`, which every meson plan
/// sets and holds, no `auto` feature is decided by the build host: a
/// feature no switch names stays `auto` in the record, and the build
/// disables it; a switch that enables one is held to the record (brief
/// recipeeffective, item 2 and test 5). Technique: integration over a
/// fixture project with a feature of each default, configured on a build
/// VM (`tests/fixtures/effective/meson`). Oracle: meson's documented
/// behaviour -- `auto_features` "overrides the value of all `auto`
/// features"; an `enabled` feature whose dependency is missing fails at
/// configure (the run's evidence: "Dependency "atomos-absent-library" not
/// found", exit 1; the same project without `auto_features` looks for it
/// and goes on, the host deciding). The record was made again with the
/// plan's `--buildtype=release` (atomos-build16, 2026-12-27, meson 1.7.0),
/// which the hold holds: a record of another build type is refused
/// (review of buildtuning's fix round 1, finding 1).
#[test]
fn a_meson_record_holds_the_switches_and_no_auto_feature_is_the_host_s() {
    let reason = "      verified_in: [meson.options:1]\n      reason: {row: M24.2}\n";
    let asked = build(&format!(
        "meson:\n  switches:\n    - enable: present\n{reason}    - set: strict\n      value: \
         \"true\"\n{reason}    - set: level\n      value: high\n{reason}    - set: count\n      \
         value: \"7\"\n{reason}    - set: names\n      value: x,y\n{reason}"
    ));
    let text = record("intro-buildoptions.json");
    let effective = line_held(&asked, &text).expect("taken as asked");
    assert_eq!(
        effective.entries.get("auto_features").map(String::as_str),
        Some("disabled")
    );
    assert_eq!(
        effective.entries.get("buildtype").map(String::as_str),
        Some("release")
    );
    // A record of another build type -- a project's own default_options
    // that won over the plan's -- is refused.
    let minsize = text.replacen(
        "\"name\": \"buildtype\",\n    \"value\": \"release\"",
        "\"name\": \"buildtype\",\n    \"value\": \"minsize\"",
        1,
    );
    assert_ne!(
        minsize, text,
        "the record names buildtype as meson writes it"
    );
    assert_eq!(
        differences(line_held(&asked, &minsize)),
        ["--buildtype=release: requested release, effective minsize"]
    );
    assert_eq!(
        effective.entries.get("absent").map(String::as_str),
        Some("auto")
    );
    let enabled = build(&format!(
        "meson:\n  switches:\n    - enable: absent\n{reason}"
    ));
    assert_eq!(
        differences(line_held(&enabled, &record("intro-buildoptions.json"))),
        ["-Dabsent=enabled: requested enabled, effective auto"]
    );
}

/// Requirement: a `CMake` build's cache holds every switch with its value,
/// a variable the project never declared is no option of it -- held only
/// as a `variable`, as given --, and an option
/// the project hid because its dependency is unmet is not taken (brief
/// recipeeffective, item 2). Technique: integration over a fixture project
/// configured on a build VM with `--warn-uninitialized`
/// (`tests/fixtures/effective/cmake`). Oracle: `CMake`'s cache -- an
/// option the project declares has its type, one given on the command line
/// alone stays `UNINITIALIZED` ("Manually-specified variables were not used
/// by the project", the run's evidence), and `cmake_dependent_option` keeps
/// a value given for an option whose dependency is unmet as an `INTERNAL`
/// entry while the build takes its forced value (the run's evidence:
/// `EFFECTIVE_DEPENDENT:INTERNAL=ON` in the cache, "`EFFECTIVE_DEPENDENT`
/// as built: OFF"). The cache was made again with the plan's
/// `-DCMAKE_BUILD_TYPE=Release` and C enabled, as the line's `CMake`
/// recipes have it (atomos-build16, 2026-12-27, `CMake` 3.31.6, GCC 14.2):
/// enabling a language declares `CMAKE_BUILD_TYPE:STRING`, which the hold
/// holds, and a cache whose project forced another build type is refused
/// (review of buildtuning's fix round 1, finding 1).
#[test]
fn a_cmake_cache_holds_the_switches_the_project_declares() {
    let reason = "      verified_in: [CMakeLists.txt:6]\n      reason: {row: M24.2}\n";
    let asked = build(&format!(
        "cmake:\n  switches:\n    - enable: EFFECTIVE_SHARED\n{reason}    - set: \
         EFFECTIVE_LEVEL\n      value: high\n{reason}"
    ));
    let cache = record("CMakeCache.txt");
    let effective = line_held(&asked, &cache).expect("taken as asked");
    assert_eq!(
        effective
            .entries
            .get("CMAKE_BUILD_TYPE")
            .map(String::as_str),
        Some("Release")
    );
    let forced = cache.replacen(
        "CMAKE_BUILD_TYPE:STRING=Release",
        "CMAKE_BUILD_TYPE:STRING=MinSizeRel",
        1,
    );
    assert_ne!(
        forced, cache,
        "the cache names the build type as CMake writes it"
    );
    assert_eq!(
        differences(line_held(&asked, &forced)),
        ["-DCMAKE_BUILD_TYPE=Release: requested Release, effective MinSizeRel"]
    );
    let undeclared = build(&format!(
        "cmake:\n  switches:\n    - enable: EFFECTIVE_UNDECLARED\n{reason}"
    ));
    assert_eq!(
        differences(line_held(&undeclared, &record("CMakeCache.txt"))),
        ["-DEFFECTIVE_UNDECLARED=ON: requested ON, effective ON, given and never declared"]
    );
    // A variable the project reads without declaring it -- llvm-libgcc's
    // opt-in -- is asked as one, and held to the entry CMake keeps of it.
    let variable = build(&format!(
        "cmake:\n  switches:\n    - variable: EFFECTIVE_UNDECLARED\n      value: \"ON\"\n{reason}"
    ));
    let held = line_held(&variable, &record("CMakeCache.txt")).expect("held as given");
    assert_eq!(
        held.entries.get("EFFECTIVE_UNDECLARED").map(String::as_str),
        Some("ON, given and never declared")
    );
    let dependent = build(&format!(
        "cmake:\n  switches:\n    - enable: EFFECTIVE_DEPENDENT\n{reason}"
    ));
    assert_eq!(
        differences(line_held(&dependent, &record("CMakeCache.txt"))),
        [
            "-DEFFECTIVE_DEPENDENT=ON: requested ON, effective ON, an entry of type INTERNAL, \
             hidden from the user"
        ]
    );
}

/// Requirement: a cargo build's root takes the features its recipe asks
/// (brief recipeeffective, item 2: "the resolved features"). Technique:
/// integration over what `cargo tree` printed of zlib-rs 0.6.10's
/// `libz-rs-sys-cdylib` with the plan's features, on a build VM. Oracle:
/// cargo's resolution itself; a recipe that turns the default features off
/// is refused by the same record, which has them on.
#[test]
fn a_cargo_root_takes_the_features_its_recipe_asks() {
    let build = line_build("zlib-rs");
    let effective = line_held(&build, &record("cargo-tree")).expect("taken as asked");
    assert_eq!(
        effective.entries.get("gz").map(String::as_str),
        Some("enabled")
    );
    let text = include_str!("../data/recipes/zlib-rs.yaml").replace(
        "      - enable: gz\n",
        "      - enable: gz\n        verified_in: [libz-rs-sys-cdylib/Cargo.toml:41]\n        \
         reason: {row: M24.18}\n      - disable: default\n",
    );
    let without_defaults = atomos_recipe::read("zlib-rs", &text).expect("a recipe");
    assert_eq!(
        differences(line_held(&without_defaults.build, &record("cargo-tree"))),
        ["--no-default-features: requested not enabled, effective enabled"]
    );
}

/// Requirement: the line's kernel took every switch its recipe asks on the
/// fragments it starts from -- every symbol after `make olddefconfig`
/// with the value asked, none dropped by a dependency or kept by a
/// `select` (brief kernelline: "config golden"; archreview-r30 item 1) --
/// and what the owner decided of the kernel is what it took. Technique:
/// golden: the `.config` the recipe's fragments and switches resolved to
/// on a build VM, the kernel built from it (2026-12-30, brief
/// kernelownconfig, by the official Clang 23.1.8 with the line's `KCFLAGS`
/// and a test's module certificate; made again 2026-12-31 with `SELinux`'s
/// switches beside them, roadmap M24.103, and again with IPE's switches and
/// its platform keyring), held as the plan's hold step
/// holds it. Oracle: Kconfig's own record of what it took, and the owner's
/// decisions read as its values: the LSM order and `AppArmor` (decision
/// 0300), `SELinux` built beside it with no switch of its own at run time --
/// no permissive mode, no `selinux=` -- and no statistics of its cache
/// (D-20261229-2247; the selinuxhardening study, §2, its breaker B2.3:
/// `SELINUX_DEVELOP` and `SELINUX_BOOTPARAM` said unset here, and a
/// configuration that sets either refused by the hold in
/// `a_kernel_that_keeps_a_switch_of_selinux_s_at_run_time_is_refused`),
/// IPE with no policy built in, believing the trusted keys and the platform
/// keyring the firmware's db fills, which dm-verity's root-hash signatures
/// do not read, and no secondary keyring (Q-578 as the coordinator ruled it
/// on 2026-12-30, option A; M24.14), lockdown forced to integrity, no 32-bit
/// (D-20261223-0229-3),
/// people's media as modules (D-20261223-0640-5, NTFS by ntfs3 alone:
/// D-20261223-0417-2), the development environments' namespaces
/// (D-20261223-0652), the module certificate trusted (M24.11, M24.14), the
/// tests' modules of the same tree (M24.16).
#[test]
fn the_line_s_kernel_took_every_switch_its_recipe_asks() {
    let golden = line_kernel_record();
    let release = line_recipe("linux").version;
    assert!(
        golden.contains(&format!(
            "\n# Linux/x86_64 {release} Kernel Configuration\n"
        )),
        "the release's own configuration"
    );
    let effective = line_held(&line_build("linux"), &golden)
        .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
    let line = |symbol: &str| effective.entries.get(symbol).map(String::as_str);
    for (symbol, taken) in [
        (
            "LSM",
            "CONFIG_LSM=\"landlock,lockdown,yama,apparmor,ipe,bpf\"",
        ),
        ("SECURITY_APPARMOR", "CONFIG_SECURITY_APPARMOR=y"),
        ("SECURITY_SELINUX", "CONFIG_SECURITY_SELINUX=y"),
        // IPE, its root-hash property, and no policy of its own (Q-578).
        ("SECURITY_IPE", "CONFIG_SECURITY_IPE=y"),
        ("IPE_PROP_DM_VERITY", "CONFIG_IPE_PROP_DM_VERITY=y"),
        ("IPE_BOOT_POLICY", "CONFIG_IPE_BOOT_POLICY=\"\""),
        // A policy signed by the project's db key, believed from the
        // platform keyring the firmware's db fills (Q-578, option A).
        // The integrity subsystem's signatures, which the keyring stands on.
        ("INTEGRITY_SIGNATURE", "CONFIG_INTEGRITY_SIGNATURE=y"),
        (
            "INTEGRITY_ASYMMETRIC_KEYS",
            "CONFIG_INTEGRITY_ASYMMETRIC_KEYS=y",
        ),
        (
            "INTEGRITY_PLATFORM_KEYRING",
            "CONFIG_INTEGRITY_PLATFORM_KEYRING=y",
        ),
        ("LOAD_UEFI_KEYS", "CONFIG_LOAD_UEFI_KEYS=y"),
        (
            "IPE_POLICY_SIG_PLATFORM_KEYRING",
            "CONFIG_IPE_POLICY_SIG_PLATFORM_KEYRING=y",
        ),
        ("SECURITY_LANDLOCK", "CONFIG_SECURITY_LANDLOCK=y"),
        (
            "LOCK_DOWN_KERNEL_FORCE_INTEGRITY",
            "CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY=y",
        ),
        ("VFAT_FS", "CONFIG_VFAT_FS=y"),
        ("EXFAT_FS", "CONFIG_EXFAT_FS=m"),
        ("EXT4_FS", "CONFIG_EXT4_FS=m"),
        ("BTRFS_FS", "CONFIG_BTRFS_FS=m"),
        ("NTFS3_FS", "CONFIG_NTFS3_FS=m"),
        ("UDF_FS", "CONFIG_UDF_FS=m"),
        ("ISO9660_FS", "CONFIG_ISO9660_FS=m"),
        ("USER_NS", "CONFIG_USER_NS=y"),
        ("FUSE_FS", "CONFIG_FUSE_FS=m"),
        ("DEBUG_INFO_BTF", "CONFIG_DEBUG_INFO_BTF=y"),
        // The module certificate in the trusted keys, no key of its own
        // (the review of kernelline, finding 1).
        (
            "SYSTEM_TRUSTED_KEYS",
            "CONFIG_SYSTEM_TRUSTED_KEYS=\"certs/atomos-release-modules.pem\"",
        ),
        ("MODULE_SIG_KEY", "CONFIG_MODULE_SIG_KEY=\"\""),
        // A task's children listed without checkpoint/restore (finding 3).
        ("PROC_CHILDREN", "CONFIG_PROC_CHILDREN=y"),
        // kcmp stays, as Kconfig takes it without checkpoint/restore: no
        // fragment departs from it.
        ("KCMP", "CONFIG_KCMP=y"),
        // The tests' modules of the same tree (finding 2, roadmap M24.16).
        ("DRM_VKMS", "CONFIG_DRM_VKMS=m"),
        ("USB_LIBCOMPOSITE", "CONFIG_USB_LIBCOMPOSITE=m"),
        ("USB_F_UVC", "CONFIG_USB_F_UVC=m"),
        ("USB_DUMMY_HCD", "CONFIG_USB_DUMMY_HCD=m"),
        // Built by the compiler the plan names, LLVM=1.
        ("CC_IS_CLANG", "CONFIG_CC_IS_CLANG=y"),
    ] {
        assert_eq!(line(symbol), Some(taken), "{symbol}");
    }
    // Not set is no entry, as Kconfig reads it.
    for symbol in [
        "IA32_EMULATION",
        "X86_X32_ABI",
        "EFI_MIXED",
        "NTFS_FS",
        "KEXEC",
        "KEXEC_FILE",
        "HIBERNATION",
        "DEVMEM",
        "PROC_KCORE",
        "IO_URING",
        "FIREWIRE",
        "SECURITY_SELINUX_DEVELOP",
        "SECURITY_SELINUX_BOOTPARAM",
        "SECURITY_SELINUX_AVC_STATS",
        // No secondary keyring for anything; the platform keyring for IPE
        // alone, never for dm-verity's root-hash signatures (M24.14).
        "SECONDARY_TRUSTED_KEYRING",
        "INTEGRITY_MACHINE_KEYRING",
        "IPE_POLICY_SIG_SECONDARY_KEYRING",
        "DM_VERITY_VERIFY_ROOTHASH_SIG_PLATFORM_KEYRING",
        "CHECKPOINT_RESTORE",
        "MSEAL_SYSTEM_MAPPINGS",
        "USB_NET2280",
        "USB_EG20T",
    ] {
        assert_eq!(line(symbol), None, "{symbol}");
    }
}

/// Verifies: M24.103 (the selinuxhardening study, §2, breaker B2.3;
/// D-20261229-2247): `SELinux`'s switches at run time stay out of the line's
/// kernel -- a kernel whose configuration keeps its permissive mode
/// (`SECURITY_SELINUX_DEVELOP`) or its `selinux=` (`_BOOTPARAM`) is refused
/// by the plan's hold before it is built, naming the switch. Technique:
/// breaker, the golden with either set as Kconfig writes it. Oracle: the
/// recipe's switches, which ask both unset.
#[test]
fn a_kernel_that_keeps_a_switch_of_selinux_s_at_run_time_is_refused() {
    let golden = line_kernel_record();
    for (symbol, said) in [
        (
            "SECURITY_SELINUX_DEVELOP",
            "# CONFIG_SECURITY_SELINUX_DEVELOP is not set: requested # \
             CONFIG_SECURITY_SELINUX_DEVELOP is not set, effective \
             CONFIG_SECURITY_SELINUX_DEVELOP=y",
        ),
        (
            "SECURITY_SELINUX_BOOTPARAM",
            "# CONFIG_SECURITY_SELINUX_BOOTPARAM is not set: requested # \
             CONFIG_SECURITY_SELINUX_BOOTPARAM is not set, effective \
             CONFIG_SECURITY_SELINUX_BOOTPARAM=y",
        ),
    ] {
        let unset = format!("# CONFIG_{symbol} is not set\n");
        assert_eq!(golden.matches(unset.as_str()).count(), 1, "{symbol}");
        let kept = golden.replace(unset.as_str(), &format!("CONFIG_{symbol}=y\n"));
        assert_eq!(
            differences(line_held(&line_build("linux"), &kept)),
            [said],
            "{symbol}"
        );
    }
}

/// Verifies: M24.103 (brief selinuxkernel, item 2): the line a test image
/// starts `SELinux` first by is the line kernel's order of security modules
/// with `selinux` in `apparmor`'s place, every other member kept and in its
/// place, so that what the `SELinux` blocks' guests boot differs from what
/// ships in the exclusive module alone. Technique: one representative.
/// Oracle: the order the line's kernel took, as the golden keeps it.
#[test]
fn a_test_image_starts_selinux_in_the_place_of_apparmor_in_the_line_s_order() {
    let effective = line_held(&line_build("linux"), &line_kernel_record())
        .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
    let order = effective
        .entries
        .get("LSM")
        .and_then(|line| line.strip_prefix("CONFIG_LSM=\""))
        .and_then(|value| value.strip_suffix('"'))
        .expect("the order the kernel took");
    let modules: Vec<&str> = order.split(',').collect();
    assert_eq!(
        modules
            .iter()
            .filter(|module| **module == "apparmor")
            .count(),
        1,
        "{order}"
    );
    let selinux_first: Vec<&str> = modules
        .into_iter()
        .map(|module| {
            if module == "apparmor" {
                "selinux"
            } else {
                module
            }
        })
        .collect();
    assert_eq!(
        atomos_image_names::SELINUX_FIRST,
        format!("lsm={}", selinux_first.join(","))
    );
}

/// Requirement: k3s's program was built with every switch its recipe asks
/// -- cgo on, each build tag, each `-X` value its own build script gives
/// (brief k3srecipe, point 2) -- and its record says so; a tag the
/// recipe asks that the build did not take is refused by name. Technique:
/// integration over the record `go version -m bin/k3s` printed after the
/// plan's `go build`, k3s v1.37.4+k3s1 with Go 1.26.12 built from source
/// by the chain, on a build VM. Oracle: Go's own build information.
#[test]
fn k3s_s_record_holds_every_switch_its_recipe_asks() {
    let build = line_build("k3s");
    let effective = line_held(&build, &record("go-build-information")).expect("taken as asked");
    for (entry, value) in [
        ("go", "go1.26.12"),
        ("CGO_ENABLED", "1"),
        ("GOAMD64", "v3"),
        ("-buildmode", "pie"),
        ("tag no_cri_dockerd", "enabled"),
        (
            "-X github.com/k3s-io/k3s/pkg/version.Version",
            "v1.37.4+k3s1",
        ),
    ] {
        assert_eq!(
            effective.entries.get(entry).map(String::as_str),
            Some(value),
            "{entry}"
        );
    }
    let text = include_str!("../data/recipes/k3s.yaml").replace(
        "      - enable: no_cri_dockerd\n",
        "      - enable: selinux\n        verified_in: [scripts/build:105]\n        \
         reason: {upstream: [scripts/build:105]}\n      - enable: no_cri_dockerd\n",
    );
    let with_selinux = atomos_recipe::read("k3s", &text).expect("a recipe");
    assert_eq!(
        differences(line_held(
            &with_selinux.build,
            &record("go-build-information")
        )),
        ["selinux: requested enabled, effective not enabled"]
    );
}

/// Requirement: Chromium's build took every switch its recipe asks, the
/// plan's official configuration and executor, and what that
/// configuration implies -- CFI, `ThinLTO`, PGO, `MiraclePtr` -- and its
/// record says so; it keeps only what is asked, GN's other arguments being
/// worked out from the host; and a switch the build took otherwise is
/// refused by name (brief chromiumbuild). Technique: integration over the
/// record `gn args out/A --list --json` printed after `gn gen` of the lab's
/// build directory `out/A` with the recipe's arguments (in the lab's order,
/// `use_siso=false` last), Chromium 159.0.8154.112 in a Debian 13 root on a
/// build VM (2026-12-29). Oracle: GN's own record of the build's arguments.
#[test]
fn chromium_s_record_holds_every_switch_its_recipe_asks() {
    let build = line_build("chromium");
    let effective = line_held(&build, &record("gn-arguments")).expect("taken as asked");
    for (entry, value) in [
        ("is_official_build", "true"),
        ("use_siso", "false"),
        ("thin_lto_enable_cache", "false"),
        ("is_cfi", "true"),
        ("use_thin_lto", "true"),
        ("chrome_pgo_phase", "2"),
        ("enable_backup_ref_ptr_support", "true"),
        ("ozone_platform", "\"wayland\""),
        ("ffmpeg_branding", "\"Chrome\""),
        ("use_gtk", "false"),
        ("use_system_libffi", "true"),
    ] {
        assert_eq!(
            effective.entries.get(entry).map(String::as_str),
            Some(value),
            "{entry}"
        );
    }
    assert!(!effective.entries.contains_key("concurrent_links"));
    let text = include_str!("../data/recipes/chromium.yaml")
        .replace("      - disable: use_cups\n", "      - enable: use_cups\n");
    let with_cups = atomos_recipe::read("chromium", &text).expect("a recipe");
    assert_eq!(
        differences(line_held(&with_cups.build, &record("gn-arguments"))),
        ["use_cups=true: requested true, effective false"]
    );
}

/// Requirement: a string k3s's link sets that is a module's version, or the
/// module that replaces it, is the module the build took -- so that a bump
/// of the pin whose `go.mod` moves containerd fails where the recipe's
/// string was left behind, though the link set it as asked (k3srecipe
/// review, finding 2). Technique: a breaker of the record -- go.mod's
/// containerd replaced by the next version and by another fork, the
/// strings the link set unchanged. Oracle: Go's own build information,
/// whose `dep` and `=>` lines are what `go.mod` and `go.sum` gave the
/// build.
#[test]
fn a_module_s_version_the_link_sets_is_the_one_the_build_took() {
    let build = line_build("k3s");
    let record = record("go-build-information");
    let effective = line_held(&build, &record).expect("taken as asked");
    for (entry, value) in [
        ("module github.com/containerd/containerd/v2", "v2.3.8-k3s1"),
        (
            "replacement github.com/containerd/containerd/v2",
            "github.com/k3s-io/containerd/v2",
        ),
        ("module sigs.k8s.io/cri-tools", "v1.37.0-k3s1"),
        (
            "module github.com/cloudnativelabs/kube-router/v2",
            "v2.12.1-k3s1",
        ),
    ] {
        assert_eq!(
            effective.entries.get(entry).map(String::as_str),
            Some(value),
            "{entry}"
        );
    }
    let moved = record
        .replace(
            "=>\tgithub.com/k3s-io/containerd/v2\tv2.3.8-k3s1\t",
            "=>\tgithub.com/k3s-io/containerd/v2\tv2.3.9-k3s1\t",
        )
        .replace(
            "=>\tgithub.com/k3s-io/kube-router/v2\tv2.12.1-k3s1\t",
            "=>\tgithub.com/rancher/kube-router/v2\tv2.12.1-k3s1\t",
        );
    assert_ne!(moved, record, "the breaker changes the record");
    assert_eq!(
        differences(line_held(&build, &moved)),
        [
            "-X github.com/containerd/containerd/v2/version.Version=v2.3.8-k3s1, module \
             github.com/containerd/containerd/v2: requested v2.3.8-k3s1, effective v2.3.9-k3s1"
        ]
    );
    let forked = record.replace(
        "=>\tgithub.com/k3s-io/containerd/v2\t",
        "=>\tgithub.com/rancher/containerd/v2\t",
    );
    assert_eq!(
        differences(line_held(&build, &forked)),
        [
            "-X github.com/containerd/containerd/v2/version.Package=github.com/k3s-io/containerd/v2, \
             replacement github.com/containerd/containerd/v2: requested \
             github.com/k3s-io/containerd/v2, effective github.com/rancher/containerd/v2"
        ]
    );
}

/// Requirement: every string a Go build's link sets names a variable of
/// its program, and one that names none -- which Go's linker ignores
/// without a word, and Go's record still shows as given -- fails the
/// build naming it (brief k3srecipe, point 2; self-review: eight of k3s's
/// own build's twenty-five strings name no variable of its program).
/// Technique: integration over what `go tool nm` printed of a program
/// built with `-X main.Version=1.0 -X main.Built=2026-12-10
/// -X main.Missing=x`, with Go 1.26.12 built by the chain on a build VM.
/// Oracle: `cmd/link`'s `-X`, which sets a variable the program declares
/// and ignores any other.
#[test]
fn a_string_the_link_sets_to_no_variable_is_refused() {
    let asked = |names: &[&str]| {
        let mut text = "go:\n  programs:\n    - package: .\n      name: a\n      \
                        verified_in: [main.go:1]\n  switches:\n    - disable: cgo\n      \
                        verified_in: [main.go:1]\n      reason: {row: M24.74}\n"
            .to_owned();
        for name in names {
            text.push_str("    - set: ");
            text.push_str(name);
            text.push_str(
                "\n      value: x\n      verified_in: [main.go:1]\n      reason: {row: M24.74}\n",
            );
        }
        build(&text)
    };
    let table = record("go-symbols");
    assert_eq!(
        symbols::set(&asked(&["main.Version", "main.Built"]), &[&table]),
        Ok(())
    );
    let refused = symbols::set(&asked(&["main.Version", "main.Missing"]), &[&table])
        .expect_err("a string of no variable");
    assert_eq!(
        refused,
        symbols::Refused::Unset(vec![symbols::Unset {
            name: "main.Missing".to_owned()
        }])
    );
}

/// Requirement: a kernel symbol the recipe asks that `make olddefconfig`
/// left unset -- `CONFIG_DEBUG_INFO_BTF=y` without its dependencies, the
/// case archreview-r29 found by hand -- fails the build naming it, its
/// requested and its effective value (brief recipeeffective, test 1).
/// Technique: boundary, on Linux 7.3.10's own `.config` after
/// `olddefconfig` from a requested fragment, on a build VM. Oracle:
/// `scripts/kconfig/merge_config.sh -s` on the same fragment ("Value
/// requested for `CONFIG_DEBUG_INFO_BTF` not in final .config", "Requested
/// and effective config differ": the run's evidence).
#[test]
fn a_kernel_symbol_olddefconfig_dropped_is_refused_as_merge_config_refuses_it() {
    let requested = record("requested.config");
    assert!(requested.contains("CONFIG_DEBUG_INFO_BTF=y\n"));
    let reason = "      verified_in: [lib/Kconfig.debug:398-405]\n      reason: {row: M24.2}\n";
    let kernel = build(&format!(
        "{KERNEL}  switches:\n    - enable: DEBUG_INFO_BTF\n{reason}    - disable: MODULES\n{reason}"
    ));
    assert_eq!(
        differences(line_held(&kernel, &record("effective.config"))),
        [
            "CONFIG_DEBUG_INFO_BTF=y: requested CONFIG_DEBUG_INFO_BTF=y, effective # \
          CONFIG_DEBUG_INFO_BTF is not set"
        ]
    );
    let taken = build(&format!(
        "{KERNEL}  switches:\n    - disable: MODULES\n{reason}"
    ));
    let effective = line_held(&taken, &record("effective.config")).expect("taken as asked");
    assert!(effective.entries.len() > 500, "{}", effective.entries.len());
}

/// Requirement: the system's `openssl.cnf`, which OpenSSL's install lays in
/// every image that carries OpenSSL, activates no provider: the legacy
/// provider is loaded only by the programs the rulings name, each in a
/// library context of its own (D-20261223-0556-2; the coordinator's
/// rulings on archreview-r30 R30-4 and r37 R37-5). A security invariant
/// (class S): what activates the legacy provider for every program is
/// absent. Technique: the file the build installs -- `install_ssldirs`
/// copies the release's `apps/openssl.cnf` -- read as OpenSSL reads it,
/// from `openssl_conf` through the providers' sections, with no file
/// included from elsewhere (`.include`) that could; the file held to the
/// release the recipe pins by its tag and its SHA-256
/// (`openssl.cnf.source`). The release's file,
/// which the install copies; the installed tree's, once the facility runs
/// a plan (roadmap M24.4). Oracle: OpenSSL's
/// config(5) -- a provider is activated by `activate` in its section --
/// and OSSL_PROVIDER-default(7): "if no providers are activated
/// explicitly, the default one is activated implicitly".
#[test]
fn the_system_s_openssl_cnf_activates_no_provider() {
    let text = record("openssl.cnf");
    // The file is the release's that the recipe pins: its tag and its
    // SHA-256, read from the release on a build VM, so that a recipe moved
    // to another release fails here until the file is taken from that one.
    let source = record("openssl.cnf.source");
    let [tag, path, digest] = <[&str; 3]>::try_from(source.split_whitespace().collect::<Vec<_>>())
        .unwrap_or_else(|words| panic!("tag, path and SHA-256: {words:?}"));
    assert_eq!(
        tag,
        line_recipe("openssl").tag.as_str(),
        "the recipe's release"
    );
    assert_eq!(path, "apps/openssl.cnf");
    assert_eq!(
        atomos_hexadecimal::encode(atomos_recipe::value::Sha256::of(text.as_bytes()).bytes()),
        digest,
        "the release's file, unchanged"
    );
    assert!(
        !text
            .lines()
            .any(|line| line.trim_start().starts_with(".include")),
        "it includes no other file"
    );
    // Each section's settings, `name = value`, comments and the section
    // headings' spaces aside.
    let mut sections: std::collections::BTreeMap<String, Vec<(String, String)>> =
        std::collections::BTreeMap::new();
    let mut current = String::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            current = name.trim().to_owned();
        } else if let Some((name, value)) = line.split_once('=') {
            sections
                .entry(current.clone())
                .or_default()
                .push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    let value = |section: &str, name: &str| -> Option<String> {
        sections
            .get(section)?
            .iter()
            .find(|(of, _)| of == name)
            .map(|(_, value)| value.clone())
    };
    let init = value("", "openssl_conf").expect("the file names its initialisation");
    let providers = value(&init, "providers").expect("its providers' section");
    let named = sections.get(&providers).expect("the providers' section");
    assert_eq!(
        named,
        &[("default".to_owned(), "default_sect".to_owned())],
        "only the default provider is named"
    );
    for (_, section) in named {
        assert_eq!(
            value(section, "activate"),
            None,
            "{section} activates nothing"
        );
    }
    assert!(
        sections
            .values()
            .flatten()
            .all(|(name, _)| name != "activate"),
        "no section activates a provider"
    );
}

/// Requirement: FFmpeg's two builds took every switch their recipes ask,
/// their whole component set, their licence and the compilers the plan
/// gives them among them, and a build that took a component its list does
/// not name (one of libavdevice's among them), another licence, another
/// compiler or stripped its libraries is refused naming the switch
/// (decision 0399, points 4 and 9; the brief ffmpegrecipe's licence and
/// component tests; the block's review of 2026-12-29, finding 2).
/// Technique: integration over the records FFmpeg 9.1's configure wrote
/// with the recipes' switches (ffmpegone lab, atomos-build17, 2027-01-01),
/// and one change to each. Oracle: the records themselves.
#[test]
fn ffmpeg_s_records_hold_every_switch_its_components_and_its_licence() {
    for (name, file) in [
        ("ffmpeg", "ffmpeg/image-records"),
        ("ffmpeg-corpus", "ffmpeg/corpus-records"),
    ] {
        let build = line_build(name);
        let effective = line_held(&build, &record(file)).expect("taken as asked");
        assert!(effective.entries.contains_key("components"), "{name}");
        assert_eq!(
            effective
                .entries
                .get("define FFMPEG_LICENSE")
                .map(String::as_str),
            Some("\"LGPL version 2.1 or later\""),
            "{name}"
        );
        let text = record(file);
        let gpl = text.replacen(
            "#define FFMPEG_LICENSE \"LGPL version 2.1 or later\"",
            "#define FFMPEG_LICENSE \"GPL version 2 or later\"",
            1,
        );
        assert_ne!(
            gpl, text,
            "the record names the licence as configure writes it"
        );
        assert_eq!(
            differences(line_held(&build, &gpl)),
            [
                "licence: requested \"LGPL version 2.1 or later\", effective \"GPL version 2 \
                 or later\""
            ],
            "{name}"
        );
    }
    // The plan's own hold: the compilers it gives configure as options
    // too, held to the make fragment's CC and CXX.
    let recipe = line_recipe("ffmpeg");
    let Some(Step::Hold { format, asked, .. }) = plan(&recipe, &BASE)
        .steps
        .into_iter()
        .find(|step| matches!(step, Step::Hold { .. }))
    else {
        panic!("a hold");
    };
    let text = record("ffmpeg/image-records");
    let effective = held_to(format, &asked, &text).expect("taken as asked");
    assert_eq!(
        effective.entries.get("output CC").map(String::as_str),
        Some("clang")
    );
    for (wanted, took, says) in [
        (
            "CC=clang",
            "CC=gcc",
            "--cc=clang: requested clang, effective gcc",
        ),
        (
            "CXX=clang++",
            "CXX=g++",
            "--cxx=clang++: requested clang++, effective g++",
        ),
    ] {
        let other = text.replacen(&format!("\n{wanted}\n"), &format!("\n{took}\n"), 1);
        assert_ne!(other, text, "the record names {wanted}");
        assert_eq!(differences(held_to(format, &asked, &other)), [says]);
    }
    // A decoder the list leaves out -- DTS, until the owner's answer to
    // pat-1 -- taken by a build breaks the set.
    let build = line_build("ffmpeg");
    let dts = text.replacen(
        "#define CONFIG_DCA_DECODER 0",
        "#define CONFIG_DCA_DECODER 1",
        1,
    );
    assert_ne!(dts, text, "the record names the DTS decoder");
    let refused = differences(line_held(&build, &dts));
    assert_eq!(refused.len(), 1);
    assert!(
        refused[0].starts_with("--disable-everything: requested bsf aac_adtstoasc")
            && refused[0].contains("decoder cyuv, decoder dca, decoder dds"),
        "{}",
        refused[0]
    );
    let stripped = text.replacen("STRIPTYPE=nostrip", "STRIPTYPE=direct", 1);
    assert_ne!(stripped, text, "the record names the stripping");
    assert_eq!(
        differences(line_held(&build, &stripped)),
        ["--disable-stripping: requested nostrip, effective direct"]
    );
    // A device of libavdevice's, a class no list names, breaks the set.
    let device = text.replacen(
        "#define CONFIG_V4L2_INDEV 0",
        "#define CONFIG_V4L2_INDEV 1",
        1,
    );
    assert_ne!(device, text, "the record names the V4L2 device");
    let refused = differences(line_held(&build, &device));
    assert_eq!(refused.len(), 1);
    assert!(
        refused[0].ends_with(", CONFIG_V4L2_INDEV"),
        "{}",
        refused[0]
    );
}

/// Requirement: the corpus's 10-bit Kvazaar is given `KVZ_BIT_DEPTH=10`
/// in `CPPFLAGS` by its plan, and its build took it -- with its archive
/// alone and its program named apart -- as its recipe asks, and a build
/// that took no such definition is refused naming it (the coordinator's
/// ruling of 2026-12-29 on the block ffmpegrecipe's review, point 1).
/// Technique: integration over the log Kvazaar 2.3.2's configure wrote
/// with the plan's switches and `CPPFLAGS` (ffmpegrecipe lab,
/// atomos-build20, 2026-12-29), and one change. Oracle: the log itself.
#[test]
fn the_ten_bit_kvazaar_s_log_holds_its_definition_its_archive_and_its_program_s_name() {
    let recipe = line_recipe("kvazaar-main10");
    let planned = plan(&recipe, &BASE);
    assert!(
        (planned.environment.iter())
            .any(|(name, value)| name == "CPPFLAGS" && value == "-DKVZ_BIT_DEPTH=10"),
        "{:?}",
        planned.environment
    );
    let Some(Step::Hold { format, asked, .. }) =
        (planned.steps.into_iter()).find(|step| matches!(step, Step::Hold { .. }))
    else {
        panic!("a hold");
    };
    let text = record("kvazaar-main10/config.log");
    let effective = held_to(format, &asked, &text).expect("taken as asked");
    for (key, value) in [
        ("output CPPFLAGS", "-DKVZ_DLL_EXPORTS -DKVZ_BIT_DEPTH=10 "),
        ("output program_transform_name", "s&$$&-main10&"),
        ("checked whether to build shared libraries", "no"),
    ] {
        assert_eq!(
            effective.entries.get(key).map(String::as_str),
            Some(value),
            "{key}"
        );
    }
    let eight = text.replacen(
        "CPPFLAGS='-DKVZ_DLL_EXPORTS -DKVZ_BIT_DEPTH=10 '",
        "CPPFLAGS='-DKVZ_DLL_EXPORTS '",
        1,
    );
    assert_ne!(eight, text, "the log keeps CPPFLAGS");
    let refused = differences(held_to(format, &asked, &eight));
    assert_eq!(refused.len(), 1);
    assert!(
        refused[0].starts_with("CPPFLAGS=-DKVZ_BIT_DEPTH=10: requested -DKVZ_DLL_EXPORTS"),
        "{}",
        refused[0]
    );
}

/// Requirement: libvpx's build took every switch its recipe asks -- the
/// VP9 encoder alone, with high bit depth (D-20261222-2339; decision
/// 0399) -- and its examples, tools and documents, which its header does
/// not record, are held to the targets its make fragment builds.
/// Technique: integration over the record libvpx 1.17.0's configure wrote
/// with the recipe's switches (ffmpegrecipe lab, atomos-build20,
/// 2026-12-29), and the examples' target added. Oracle: the record.
#[test]
fn libvpx_s_record_holds_every_switch_and_builds_its_library_alone() {
    let build = line_build("libvpx");
    let text = record("libvpx/configure-records");
    let effective = line_held(&build, &text).expect("taken as asked");
    for (key, value) in [
        ("define CONFIG_VP9_ENCODER", "1"),
        ("define CONFIG_VP9_DECODER", "0"),
        ("define CONFIG_VP8", "0"),
        ("define CONFIG_VP9_HIGHBITDEPTH", "1"),
        ("output ALL_TARGETS", "libs"),
    ] {
        assert_eq!(
            effective.entries.get(key).map(String::as_str),
            Some(value),
            "{key}"
        );
    }
    let examples = text.replacen(
        "ALL_TARGETS += libs",
        "ALL_TARGETS += libs\nALL_TARGETS += examples",
        1,
    );
    assert_ne!(examples, text, "the record names its targets");
    assert_eq!(
        differences(line_held(&build, &examples)),
        [
            "--disable-examples: requested libs, effective libs examples",
            "--disable-tools: requested libs, effective libs examples",
            "--disable-docs: requested libs, effective libs examples",
        ]
    );
}

/// Requirement: every record is read as its own format, and the fuzz
/// targets start from these real records (CONTRIBUTING section 7: a fuzz
/// target for every parser). Technique: the corpus held to the fixtures,
/// blessed with `ATOMOS_BLESS=1`. Oracle: the fixtures.
#[test]
fn the_record_fuzz_targets_seeds_are_the_real_records() {
    let corpus = std::path::Path::new(HERE).join("../../fuzz/corpus");
    for (target, file, format) in [
        (
            "read_kernel_configuration",
            "effective.config",
            Format::Kconfig,
        ),
        (
            "read_meson_options",
            "intro-buildoptions.json",
            Format::Meson,
        ),
        ("read_autoconf_log", "config.log", Format::Autoconf),
        ("read_openssl_options", "openssl-options", Format::Openssl),
        ("read_cmake_cache", "CMakeCache.txt", Format::Cmake),
        ("read_cargo_tree", "cargo-tree", Format::Cargo),
        (
            "read_make_database",
            "zstd/make-database",
            Format::MakeDatabase,
        ),
        ("read_dickey_log", "ncurses/config.log", Format::Dickey),
        (
            "read_go_build_information",
            "go-build-information",
            Format::Go,
        ),
        ("read_gn_arguments", "gn-arguments", Format::Gn),
        (
            "read_configure_records",
            "ffmpeg/image-records",
            Format::Components,
        ),
        (
            "read_configure_records",
            "libvpx/configure-records",
            Format::Components,
        ),
    ] {
        let text = record(file);
        format
            .read(&text)
            .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)));
        // Kept by its own name: zstd's data base as `make-database`.
        atomos_testkit::golden::held(
            corpus
                .join(target)
                .join(std::path::Path::new(file).file_name().expect("a file")),
            &text,
        );
    }
    // The symbols of a Go program, which the strings its link sets are
    // held to.
    let text = record("go-symbols");
    symbols::read(&text)
        .unwrap_or_else(|error| panic!("go-symbols: {}", atomos_error::said(&error)));
    atomos_testkit::golden::held(corpus.join("read_go_symbols/go-symbols"), &text);
    // The run-checks' log of meson, which no record target reads.
    let text = record("runcheck/meson-log.txt");
    Log::Meson
        .read(&text)
        .unwrap_or_else(|error| panic!("meson-log.txt: {}", atomos_error::said(&error)));
    atomos_testkit::golden::held(corpus.join("read_meson_log/meson-log.txt"), &text);
    // The options a script takes: the options ncurses's recipe asks, on
    // the first line, then its script's parser and option comments.
    let options: Vec<String> = line_recipe("ncurses")
        .build
        .switches()
        .iter()
        .filter_map(|switch| option(switch.toggle()))
        .collect();
    let text = format!(
        "{}\n{}",
        options.join(" "),
        record("ncurses/configure-options")
    );
    atomos_testkit::golden::held(corpus.join("judge_configure_options/configure"), &text);
}

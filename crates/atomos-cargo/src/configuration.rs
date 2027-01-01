// SPDX-License-Identifier: Apache-2.0

//! The workspace's one reader of Cargo's configuration,
//! `.cargo/config.toml`: the keys the repository's configuration may hold,
//! each read strictly, and every other line refused by its number.
//!
//! It reads the file line by line, in the one spelling the repository
//! writes each line, beside the `toml` crate's document beneath
//! `atomos-cargo-workspace`'s manifest and lock -- the way decided
//! (decision 0200's amendment of 2026-12-28): the image programs' build
//! reads the configuration, a shipped program links no reading of TOML,
//! and every line this reader does not read is refused, so nothing is read
//! past as absent.
//!
//! cargo reads a `.cargo/config.toml` -- or `.cargo/config` -- from the
//! folder it runs in and every folder above it, and such a file can say far
//! more than the processor: a `rustc-wrapper` that runs anything before
//! every compile, a linker, a source or a `[patch]` that replaces crates.io,
//! a `paths` override, an `include` of another file that says any of these,
//! variables for every build script. So the repository's configuration may
//! hold what it uses and nothing else, and its readers read it here: the
//! `deps` stage of the CI's driver holds every configuration of Cargo's the
//! index holds to it, wherever it stands, since any cargo run below it would
//! take it (`atomos-ci`, decision 0149), and the repository's rules hold its
//! processor (`atomos-conformance`). What a build that runs cargo from `/`
//! hands the compile is written into the one file cargo then reads, its
//! home's `config.toml` ([`Settings::written`]); decision 0045's builder of
//! the image programs, its one caller, is gone (2026-12-26), and the recipe
//! form that replaces it (roadmap M2.2) takes it up.
//!
//! What it reads is an allow-list, line by line -- every line one this
//! reader knows, in the one spelling the repository writes it -- never a
//! list of keys refused, which a key Cargo learns later would pass:
//!
//! - `[target.x86_64-unknown-linux-gnu] rustflags`, as pairs of `-C` and a
//!   `target-cpu` setting, the one pair that has the linker compress a
//!   program's debug sections with zlib ([`COMPRESSED_DEBUG_SECTIONS`]):
//!   a test program's line tables at a quarter of their size, which the
//!   standard library's backtrace reads as they are (measurement 0495), and
//!   nothing a program does changed by it; the one pair that names the
//!   form of the symbols' hash table ([`HASH_STYLE`]), which the host's C
//!   compiler driver chose before;
//! - `[target.x86_64-unknown-linux-gnu] rustdocflags`, of the same form:
//!   rustdoc reads its own flags, never rustc's, so that without them
//!   `cargo doc` and every doctest compile for the oldest x86-64;
//! - `[env] CFLAGS_x86_64_unknown_linux_gnu`, of `-march` and `-mtune`
//!   flags and the flags of the base line's build profile for C
//!   ([`PROFILE_C_FLAGS`]), which the `cc` crate passes to the C it
//!   compiles, so that a crate's C is hardened as a recipe's is;
//! - `[alias] xtask`, the workspace's own tasks (decision 0045), and as
//!   the repository writes it, read and left out of the compile. An alias
//!   of another name is refused: one named for an external subcommand --
//!   `deny`, `audit`, `machete` -- takes its place, so that `cargo deny`
//!   would run whatever it says; and its words are cargo's command line,
//!   where a `--config` says anything a configuration could;
//! - the same three settings for each of the sanitizers' targets
//!   ([`SANITIZER_TARGETS`], CONTRIBUTING §2): `[target.<triple>]
//!   rustflags` and `rustdocflags`, `[env] CFLAGS_<triple>`, each the
//!   very value the target's own is given -- a sanitizer's target builds
//!   the workspace as the target does, for the same processor, which
//!   `atomos-hardware` refuses to be built without, and nothing beside it.
//!   A target's settings are given whole or not at all: one of them that
//!   differs, or is missing beside the others, is refused
//!   ([`Malformed::Unlike`]), so that the sanitizers' builds never drift
//!   from the target's;
//! - `[target.<sanitizer's triple>.tss2-esys]`, the one package whose
//!   build script cannot build for a sanitizer's target:
//!   `tss-esapi-sys` 0.6.0 parses the triple with `target-lexicon` 0.12,
//!   which knows neither, and panics. Its `rustc-link-lib`, the four
//!   libraries of Debian's TPM Software Stack ([`TSS2_LIBRARIES`]), and the
//!   `version` it would have found, from which `tss-esapi`'s own script
//!   reads the major release -- Cargo's override of a package's `links`
//!   ("The `links` Manifest Key", the Cargo Book), under which Cargo runs
//!   no build script of it at all. It goes with `tss-esapi` (roadmap
//!   M3.309, the block tssbinding), whose binding has no build script.
//!
//! The repository's rules (`atomos-conformance`) hold the processor named
//! to atomos's baseline (`atomos_hardware::level::BASELINE`, decision
//! 0301), which they hand the reader ([`Processor::Baseline`]), for both
//! compilers, and nothing beside it: a `target-cpu` or `-march` of a newer
//! level, or a `target-feature` that adds an instruction set, would build
//! programs that stop with an illegal instruction on a machine the
//! installer admits; an older one, a feature taken away, or no processor
//! named at all -- the oldest x86-64 -- builds programs other than those
//! the tests hold. Such a file is refused before anything is built, saying
//! why, rather than failing on the machine. Only the tuning (`-mtune`) is
//! chosen freely: it adds no instruction and takes none away. The deps stage holds a configuration to
//! the keys and their forms alone ([`Processor::Any`]): which processor is
//! named takes no crate from elsewhere and runs nothing, and the CI's
//! driver links nothing of the product (decision 0200), the baseline's
//! crate among it -- so this reader is told the baseline, never linked to it.
//!
//! `[env] ATOMOS_SYSROOT` is read by its one value: the sysroot beneath
//! the workspace, `target/sysroot` whatever target directory cargo builds
//! into (`atomos-sysroot`, roadmap M24.8). It is left out of what a build
//! that runs cargo from `/` is written ([`Settings::written`]), whose
//! environment does not hold the sysroot: a crate that links a library of
//! the sysroot is refused there by its build script, naming what lays it,
//! until the environment carries the sysroot -- never linked against what
//! the environment's packages happen to hold.
//!
//! What cargo gives every program it runs from the file's `[env]` -- a
//! build script, a test program, what `cargo run` runs -- is said here too,
//! as cargo resolves it ([`Settings::environment`]): for a program of the
//! workspace started otherwise than by cargo, such as the CI's flakes
//! stage's test programs, which are so given what cargo would give them.
//!
//! A setting the workspace needs beyond these is added here, on purpose,
//! with what it may say -- never passed on unread.
//!
//! [`basic_string`] is the line readers' reading of TOML's basic string,
//! and [`strings`] of an array of them: this module's, and those of
//! `atomos-toolchain-file`, the one reader of the toolchain's pin, which
//! takes them from here.

use std::ffi::OsString;
use std::path::Path;

/// The table of the target's settings, as the file heads it.
const TARGET_TABLE: &str = "[target.x86_64-unknown-linux-gnu]";

/// The target every program of the workspace is built for.
const TARGET: &str = "x86_64-unknown-linux-gnu";

/// AddressSanitizer's target: the standard library built with it,
/// distributed with the pinned stable release (CONTRIBUTING §2, Q-642).
pub const ADDRESS_SANITIZER: &str = "x86_64-unknown-linux-gnuasan";

/// ThreadSanitizer's target, beside AddressSanitizer's.
pub const THREAD_SANITIZER: &str = "x86_64-unknown-linux-gnutsan";

/// The sanitizers' targets, which the file gives the target's own
/// settings, each the same.
pub const SANITIZER_TARGETS: [&str; 2] = [ADDRESS_SANITIZER, THREAD_SANITIZER];

/// Every target the file gives settings, the target first, each with the
/// variable of the flags the `cc` crate compiles C for it with
/// (`CFLAGS_<triple>`, its dashes underscores).
const TARGETS: [(&str, &str); 3] = [
    (TARGET, CFLAGS),
    (ADDRESS_SANITIZER, "CFLAGS_x86_64_unknown_linux_gnuasan"),
    (THREAD_SANITIZER, "CFLAGS_x86_64_unknown_linux_gnutsan"),
];

/// The package whose `links` a sanitizer's target overrides: Debian's TPM
/// Software Stack's ESAPI, which `tss-esapi-sys` links, and whose build
/// script cannot build for either target.
const TSS2: &str = "tss2-esys";

/// The libraries `tss-esapi-sys`'s build script would have found, by
/// pkg-config, in its order: the system API, the ESAPI, the TCTIs' loader
/// and the marshalling.
pub const TSS2_LIBRARIES: [&str; 4] = ["tss2-sys", "tss2-esys", "tss2-tctildr", "tss2-mu"];

/// The key of the libraries an override of `links` names.
const LINK_LIBRARIES: &str = "rustc-link-lib";

/// The key of the version an override of `links` hands the packages that
/// depend on it (`DEP_TSS2_ESYS_VERSION`).
const VERSION: &str = "version";

/// The table of the variables cargo gives what it runs.
const ENV_TABLE: &str = "[env]";

/// The table of the workspace's own commands: read, and left out.
const ALIAS_TABLE: &str = "[alias]";

/// The one alias the repository defines: `cargo xtask`.
const XTASK: &str = "xtask";

/// What `cargo xtask` runs: the task program, built in its own profile
/// (decision 0200), and nothing else.
const XTASK_COMMAND: &str = "run --locked --quiet --profile tooling --package atomos-xtask --";

/// The setting of rustdoc's flags for the target: `cargo doc` and every
/// doctest, which never read rustc's.
const RUSTDOCFLAGS: &str = "rustdocflags";

/// The codegen setting that has the linker compress every program's debug
/// sections with zlib, as the ELF format allows (`SHF_COMPRESSED`): the
/// line tables a test program keeps at a quarter of their size, read as
/// they are by the standard library's backtrace -- which reads no zstd --
/// and by the debuggers (measurement 0495). A shipped program has none to
/// compress: the release profile strips them.
pub const COMPRESSED_DEBUG_SECTIONS: &str = "link-arg=-Wl,--compress-debug-sections=zlib";

/// The codegen setting that has the linker write the dynamic symbols' hash
/// table in GNU's form alone (`DT_GNU_HASH`, which glibc's loader reads
/// since 2006, and no System V `DT_HASH` beside it): said here, since rustc
/// links through the host's C compiler driver, whose own default it was --
/// Debian's GCC passes `--hash-style=gnu` by its specs -- and not the
/// linker's, LLD's being both tables. rustc says the rest of what such a
/// driver adds itself: `--as-needed`, `-z relro -z now`, `-z noexecstack`
/// and a position-independent program, by its target's own settings.
pub const HASH_STYLE: &str = "link-arg=-Wl,--hash-style=gnu";

/// The linker's arguments rustc's and rustdoc's flags may give, each
/// passed on as written.
const LINKED: [&str; 2] = [COMPRESSED_DEBUG_SECTIONS, HASH_STYLE];

/// The flags of the base line's build profile for C, in their order --
/// `atomos_recipe::profile::PROFILE`'s compile half, which a test of
/// `atomos-recipe` holds this to, and the C half the `cc` crate compiles a
/// crate's C with: the C a crate brings, its bundled library or its
/// assembly, is hardened as a recipe's is. Each passed on exactly as
/// written, none of another spelling: a flag of the C compiler can load a
/// plugin (`-fplugin=`) or hand the linker or the assembler anything
/// (`-Wl,`, `-Wa,`), so no form of them is read, only these.
pub const PROFILE_C_FLAGS: [&str; 11] = [
    "-g",
    "-D_FORTIFY_SOURCE=3",
    "-fstack-protector-strong",
    "-fstack-clash-protection",
    "-fcf-protection=full",
    "-ftrivial-auto-var-init=zero",
    "-fstrict-flex-arrays=3",
    "-Wformat",
    "-Werror=format-security",
    "-ffunction-sections",
    "-fdata-sections",
];

/// The variable of the flags the `cc` crate compiles C for the target with.
const CFLAGS: &str = "CFLAGS_x86_64_unknown_linux_gnu";

/// The variable that names atomos's sysroot (`atomos_sysroot::VARIABLE`),
/// and the one value it is read with: [`SYSROOT_BENEATH`], relative to the
/// workspace.
const SYSROOT: (&str, &str) = (
    "ATOMOS_SYSROOT",
    "{ value = \"target/sysroot\", relative = true }",
);

/// Where [`SYSROOT`]'s value lays the sysroot: beneath the workspace, the
/// directory that holds `.cargo/`, which cargo resolves a value of
/// `relative = true` against.
const SYSROOT_BENEATH: &str = "target/sysroot";

/// Every variable the file's `[env]` may name, which cargo gives every
/// program it runs ([`Settings::environment`]): the C compiler's flags,
/// for the target and for each sanitizer's, and the sysroot.
pub const ENVIRONMENT: [&str; 4] = [TARGETS[0].1, TARGETS[1].1, TARGETS[2].1, SYSROOT.0];

/// The codegen settings a `-C` is read with: those that choose the
/// processor, of which only the baseline's `target-cpu` is passed on.
const CODEGEN: [&str; 2] = ["target-cpu=", "target-feature="];

/// The C compiler's flags `CFLAGS` may carry: those that choose the
/// processor.
const C_FLAGS: [&str; 2] = ["-march=", "-mtune="];

/// The processor no setting may name: the one that compiles, whatever it
/// is -- a build machine's processor would reach the programs, and two
/// machines would build two programs.
const HOST_DEPENDENT: &str = "native";

/// The settings that name the processor the instructions are chosen for,
/// which must name the baseline where a reading holds them to it.
const PROCESSOR: [&str; 2] = ["target-cpu=", "-march="];

/// The setting that adds or takes away instruction sets, or links the C
/// library statically: none is passed on where a reading holds the
/// processor to the baseline, which is the processor whole.
const FEATURES: &str = "target-feature=";

/// What a reading holds the processor a configuration names to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Processor {
    /// Any of its own, in the settings' forms, never the one that
    /// compiles: the deps stage's reading, which holds a configuration to
    /// what Cargo may be made to do, and links nothing of the product to
    /// know the baseline (decision 0200).
    Any,
    /// The baseline, by the word both compilers name it with
    /// (`atomos_hardware::level::Level::word`, decision 0301): named for
    /// both compilers, and nothing beside it but the tuning -- the
    /// repository's rules' reading (`atomos-conformance`).
    Baseline(&'static str),
}

/// What the workspace's `.cargo/config.toml` gives the compile.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Settings {
    /// The flags rustc is given for the target, in their order.
    pub rustflags: Vec<String>,
    /// The flags rustdoc is given for the target, in their order: none
    /// where the file names none.
    pub rustdocflags: Vec<String>,
    /// The flags the `cc` crate compiles C for the target with, where the
    /// file names any.
    pub cflags: Option<String>,
    /// Where the sysroot lies beneath the workspace, where the file names
    /// it (its `[env]` key `ATOMOS_SYSROOT`).
    pub sysroot: Option<&'static str>,
    /// The sanitizers' targets the file gives the target's settings, each
    /// the same, in the order of [`SANITIZER_TARGETS`].
    pub sanitizers: Vec<&'static str>,
    /// The sanitizers' targets the file overrides `tss2-esys`'s `links`
    /// for, each with the version it hands on, in the order of the file.
    pub tss2: Vec<(&'static str, String)>,
}

atomos_error::error! {
    /// Why a `.cargo/config.toml` is refused: each says the line, counting
    /// from one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// A line that is none of the keys the repository uses.
        #[error(
            "line {line}, {text:?}, is no setting of Cargo's configuration the repository uses: only \
             [target.x86_64-unknown-linux-gnu] rustflags and rustdocflags, which choose the \
             processor, compress the debug sections and name the hash table's form, and [env] \
             CFLAGS_x86_64_unknown_linux_gnu, which chooses the processor and the build profile's C \
             flags, the same for each sanitizer's target, \
             x86_64-unknown-linux-gnuasan and x86_64-unknown-linux-gnutsan, with \
             [target.<its triple>.tss2-esys] rustc-link-lib and version, and [alias] xtask, each as \
             the repository writes it; anything else could take a crate from elsewhere or run a \
             program unread"
        )]
        Unpassed {
            /// The line.
            line: usize,
            /// What it says.
            text: String,
        },
        /// A flag that chooses more than the processor, but for the linker's
        /// arguments the file may give and the build profile's C flags.
        #[error(
            "line {line}: {flag:?} is no flag that chooses the processor -- -C target-cpu= for \
             rustc and rustdoc, -march= or -mtune= for C -- nor the debug sections' compression, -C \
             {COMPRESSED_DEBUG_SECTIONS}, nor the hash table's form, -C {HASH_STYLE}, nor for C one \
             of the build profile's flags, as written: {}",
            PROFILE_C_FLAGS.join(" ")
        )]
        Flag {
            /// The line.
            line: usize,
            /// The flag.
            flag: String,
        },
        /// A flag that builds for another processor than the baseline, or adds
        /// to its instructions.
        #[error(
            "line {line}: {flag:?} builds for another processor than atomos's baseline, {level}: a \
             newer one's instructions stop a program on machines atomos supports, and an older one \
             or one with features taken away is not what the programs are tested on -- name \
             target-cpu={level} and -march={level}, and no target feature",
            level = baseline
        )]
        NotTheBaseline {
            /// The line.
            line: usize,
            /// The flag.
            flag: String,
            /// The baseline it was held to.
            baseline: &'static str,
        },
        /// A file that does not name the baseline for both compilers, whose
        /// programs would be built for the oldest x86-64.
        #[error(
            "the file names no processor for {compiler}, so its programs would be built for the \
             oldest x86-64, which is not what they are tested on -- name {flag}{level} (decision \
             0301)",
            level = baseline
        )]
        NoProcessor {
            /// The compiler that is told none.
            compiler: &'static str,
            /// The flag that names it, without its value.
            flag: &'static str,
            /// The baseline it was to name.
            baseline: &'static str,
        },
        /// A table or a setting said a second time.
        #[error("line {0} says again what an earlier line said")]
        Twice(usize),
        /// A sanitizer's target given a setting other than the target's own,
        /// or none of one the target is given, or one the target is not.
        #[error(
            "line {line}: {target} is given other {setting} than x86_64-unknown-linux-gnu, or not \
             the same of them: a sanitizer's target builds the workspace as the target does -- for \
             the same processor, with the same compression and the same C flags -- so it is given \
             each of the target's settings, the very same, or none at all"
        )]
        Unlike {
            /// The line that names the target, its table's or its variable's,
            /// where the setting is not there, or the setting's own.
            line: usize,
            /// The sanitizer's target.
            target: &'static str,
            /// The setting, as the file names it.
            setting: &'static str,
        },
        /// An override of `tss2-esys`'s `links` that lacks one of its two
        /// settings.
        #[error(
            "line {line}: [target.{target}.tss2-esys] gives no {setting}: cargo runs no build script \
             where a table overrides it, so the table gives both -- rustc-link-lib, the TPM's four \
             libraries, without which they are not linked, and version, which tss-esapi's build \
             script reads"
        )]
        Unlinked {
            /// The line of the table's heading.
            line: usize,
            /// The sanitizer's target.
            target: &'static str,
            /// The setting it lacks, as the file names it.
            setting: &'static str,
        },
    }
}

/// The table a line is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Table {
    /// None yet: the top of the file.
    Top,
    /// A target's, by its place in [`TARGETS`].
    Target(usize),
    /// The override of `tss2-esys`'s `links` for a sanitizer's target, by
    /// its place in [`TARGETS`].
    Linked(usize),
    /// The variables'.
    Env,
    /// The aliases'.
    Alias,
}

/// What the file gives one target, each setting with the line that says
/// it.
#[derive(Debug, Clone, Default)]
struct Given {
    /// The first line that names the target: its table's, or its C flags'.
    named: Option<usize>,
    /// rustc's flags.
    rustflags: Option<(usize, Vec<String>)>,
    /// rustdoc's flags.
    rustdocflags: Option<(usize, Vec<String>)>,
    /// The C compiler's flags.
    cflags: Option<(usize, String)>,
    /// The line of the heading of its override of `tss2-esys`'s `links`,
    /// with whether the override gives the libraries and the version.
    linked: Option<(usize, bool, bool)>,
}

impl Given {
    /// The target's table or variable named at `line`, where nothing named
    /// it before.
    fn name(&mut self, line: usize) {
        self.named.get_or_insert(line);
    }

    /// The setting its override of `tss2-esys`'s `links` lacks, with the
    /// line of the override's heading, where it has one.
    fn unlinked(&self) -> Option<(usize, &'static str)> {
        match self.linked? {
            (line, false, _) => Some((line, LINK_LIBRARIES)),
            (line, true, false) => Some((line, VERSION)),
            (_, true, true) => None,
        }
    }

    /// The first of its settings that is not `target`'s own -- of another
    /// value, or there where the target's is not, or not there where the
    /// target's is -- by the name the file says it with and the line that
    /// says it, or that names the target where it is not there.
    fn unlike(&self, target: &Self, cflags: &'static str) -> Option<(usize, &'static str)> {
        /// A setting's value, without its line.
        fn value<T>(setting: Option<&(usize, T)>) -> Option<&T> {
            setting.map(|(_, value)| value)
        }
        /// The line that says a setting of the target's -- or, where it is
        /// not there, the one that names the target -- where its value is
        /// not the target's.
        fn differs<T: PartialEq>(
            own: Option<&(usize, T)>,
            theirs: Option<&(usize, T)>,
            named: usize,
        ) -> Option<usize> {
            (value(own) != value(theirs)).then(|| own.map_or(named, |(line, _)| *line))
        }
        let named = self.named.unwrap_or_default();
        differs(self.rustflags.as_ref(), target.rustflags.as_ref(), named)
            .map(|line| (line, "rustflags"))
            .or_else(|| {
                differs(
                    self.rustdocflags.as_ref(),
                    target.rustdocflags.as_ref(),
                    named,
                )
                .map(|line| (line, RUSTDOCFLAGS))
            })
            .or_else(|| {
                differs(self.cflags.as_ref(), target.cflags.as_ref(), named)
                    .map(|line| (line, cflags))
            })
    }
}

/// What `text`, a `.cargo/config.toml`, gives the compile: the settings
/// that choose the processor, held to `processor`.
///
/// # Errors
///
/// [`Malformed`]: a line that is no comment, no table this reads, and no
/// setting of it; a flag that chooses more than the processor; a table or
/// a setting said twice; a sanitizer's target given other settings than
/// the target ([`Malformed::Unlike`]); an override of `tss2-esys`'s `links`
/// without its libraries or its version ([`Malformed::Unlinked`]); and
/// held to [`Processor::Baseline`], a processor
/// other than the baseline, a target feature, no processor named for rustc
/// or C, or rustdoc's flags that name none. A file without rustdoc's flags
/// is read: the image programs' build runs no rustdoc, and the workspace's
/// own file is held to name them by its rule (C-PROCESSOR-1).
pub fn read(text: &str, processor: Processor) -> Result<Settings, Malformed> {
    let (mut settings, given) = lines(text, processor)?;
    let [target, sanitizers @ ..] = &given;
    for ((name, cflags), sanitizer) in TARGETS.iter().skip(1).zip(sanitizers) {
        if let Some((line, setting)) = sanitizer.unlinked() {
            return Err(Malformed::Unlinked {
                line,
                target: name,
                setting,
            });
        }
        if sanitizer.named.is_none() {
            continue;
        }
        if let Some((line, setting)) = sanitizer.unlike(target, cflags) {
            return Err(Malformed::Unlike {
                line,
                target: name,
                setting,
            });
        }
        settings.sanitizers.push(*name);
    }
    let flags = |given: &Option<(usize, Vec<String>)>| {
        given
            .as_ref()
            .map_or_else(Vec::new, |(_, flags)| flags.clone())
    };
    settings.rustflags = flags(&target.rustflags);
    settings.rustdocflags = flags(&target.rustdocflags);
    settings.cflags = target.cflags.as_ref().map(|(_, flags)| flags.clone());
    if let Processor::Baseline(baseline) = processor {
        held_to_baseline(&settings, target.rustdocflags.is_some(), baseline)?;
    }
    Ok(settings)
}

/// Every line of `text` read, each setting held to `processor` by its form:
/// the settings of the target's own table and variables beside the
/// sysroot's and the overrides, and what each target is given, by its
/// place in [`TARGETS`].
///
/// # Errors
///
/// [`Malformed`]: a line that is no comment, no table this reads and no
/// setting of it, a flag out of its form, a table or a setting said twice.
fn lines(text: &str, processor: Processor) -> Result<(Settings, [Given; 3]), Malformed> {
    let mut settings = Settings::default();
    let mut given: [Given; 3] = Default::default();
    let mut table = Table::Top;
    let mut seen: Vec<(Table, &str)> = Vec::new();
    for (at, line) in text.lines().enumerate() {
        let number = at + 1;
        let unpassed = || Malformed::Unpassed {
            line: number,
            text: line.to_owned(),
        };
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let setting = line.split_once(" = ");
        let cflags = setting
            .and_then(|(name, _)| TARGETS.iter().position(|(_, variable)| *variable == name));
        let said = match (table, setting, cflags) {
            (_, None, _) => {
                table = heading(line).ok_or_else(unpassed)?;
                headed(table, number, &mut given);
                (Table::Top, line)
            }
            (Table::Alias, Some((XTASK, value)), _)
                if basic_string(value) == Some(XTASK_COMMAND) =>
            {
                (table, XTASK)
            }
            (Table::Target(index), Some(("rustflags", value)), _) => {
                let flags = strings(value).ok_or_else(unpassed)?;
                rustflags(&flags, number, processor)?;
                of(&mut given, index).rustflags = Some((number, flags));
                (table, "rustflags")
            }
            (Table::Target(index), Some((RUSTDOCFLAGS, value)), _) => {
                let flags = strings(value).ok_or_else(unpassed)?;
                rustflags(&flags, number, processor)?;
                of(&mut given, index).rustdocflags = Some((number, flags));
                (table, RUSTDOCFLAGS)
            }
            (Table::Linked(index), Some((LINK_LIBRARIES, value)), _)
                if strings(value).is_some_and(|libraries| libraries == TSS2_LIBRARIES) =>
            {
                let target = of(&mut given, index);
                target.linked = target
                    .linked
                    .map(|(line, _, version)| (line, true, version));
                (table, LINK_LIBRARIES)
            }
            (Table::Linked(index), Some((VERSION, value)), _) => {
                let version = basic_string(value)
                    .filter(|version| is_version(version))
                    .ok_or_else(unpassed)?;
                settings.tss2.extend(
                    TARGETS
                        .get(index)
                        .map(|(target, _)| (*target, version.to_owned())),
                );
                let target = of(&mut given, index);
                target.linked = target
                    .linked
                    .map(|(line, libraries, _)| (line, libraries, true));
                (table, VERSION)
            }
            (Table::Env, Some((name, value)), _) if (name, value) == SYSROOT => {
                settings.sysroot = Some(SYSROOT_BENEATH);
                (table, SYSROOT.0)
            }
            (Table::Env, Some((name, value)), Some(index)) => {
                let flags = basic_string(value).ok_or_else(unpassed)?;
                for flag in flags
                    .split(' ')
                    .filter(|flag| !PROFILE_C_FLAGS.contains(flag))
                {
                    held(flag, &C_FLAGS, number, processor)?;
                }
                let target = of(&mut given, index);
                target.name(number);
                target.cflags = Some((number, flags.to_owned()));
                (table, name)
            }
            _ => return Err(unpassed()),
        };
        if seen.contains(&said) {
            return Err(Malformed::Twice(number));
        }
        seen.push(said);
    }
    Ok((settings, given))
}

/// What each target is `given` told of the table `table` whose heading is
/// at line `number`: a target's names it, and an override of `tss2-esys`'s
/// `links` begins, giving nothing yet.
fn headed(table: Table, number: usize, given: &mut [Given; 3]) {
    match table {
        Table::Target(index) => of(given, index).name(number),
        Table::Linked(index) => of(given, index).linked = Some((number, false, false)),
        Table::Top | Table::Env | Table::Alias => {}
    }
}

/// What the file gives the target at `index` of [`TARGETS`]: every index
/// this reader makes is a target's place in that list -- the target's,
/// AddressSanitizer's or ThreadSanitizer's --, so none is out of it.
fn of(given: &mut [Given; 3], index: usize) -> &mut Given {
    let [target, address, thread] = given;
    match index {
        0 => target,
        1 => address,
        _ => thread,
    }
}

/// `settings` held to the baseline `baseline`: rustc's and C's flags
/// name it, and rustdoc's where the file gives them (`rustdoc`).
///
/// # Errors
///
/// [`Malformed::NoProcessor`], naming the first compiler told none.
fn held_to_baseline(
    settings: &Settings,
    rustdoc: bool,
    baseline: &'static str,
) -> Result<(), Malformed> {
    if !settings
        .rustflags
        .iter()
        .any(|flag| flag.starts_with(PROCESSOR[0]))
    {
        return Err(Malformed::NoProcessor {
            compiler: "rustc, in [target.x86_64-unknown-linux-gnu] rustflags",
            flag: "-C target-cpu=",
            baseline,
        });
    }
    if !settings
        .cflags
        .iter()
        .flat_map(|flags| flags.split(' '))
        .any(|flag| flag.starts_with(PROCESSOR[1]))
    {
        return Err(Malformed::NoProcessor {
            compiler: "C, in [env] CFLAGS_x86_64_unknown_linux_gnu",
            flag: "-march=",
            baseline,
        });
    }
    if rustdoc
        && !settings
            .rustdocflags
            .iter()
            .any(|flag| flag.starts_with(PROCESSOR[0]))
    {
        return Err(Malformed::NoProcessor {
            compiler: "rustdoc, in [target.x86_64-unknown-linux-gnu] rustdocflags",
            flag: "-C target-cpu=",
            baseline,
        });
    }
    Ok(())
}

/// The table `line` heads, where it is one this reader reads: a target's,
/// the override of `tss2-esys`'s `links` for a sanitizer's target, the
/// variables' or the aliases'.
fn heading(line: &str) -> Option<Table> {
    match line {
        ENV_TABLE => return Some(Table::Env),
        ALIAS_TABLE => return Some(Table::Alias),
        _ => {}
    }
    let inner = line.strip_prefix("[target.")?.strip_suffix(']')?;
    let linked = inner
        .strip_suffix(TSS2)
        .and_then(|triple| triple.strip_suffix('.'));
    let index = |triple: &str| TARGETS.iter().position(|(target, _)| *target == triple);
    match linked {
        Some(triple) => index(triple).filter(|index| *index > 0).map(Table::Linked),
        None => index(inner).map(Table::Target),
    }
}

/// Whether `version` is a release's version as pkg-config says it:
/// numbers, a dot between each two.
fn is_version(version: &str) -> bool {
    version
        .split('.')
        .all(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
}

/// This reader's own source, as a program was built from it: the one
/// reader of the pin reads the pin's strings with [`basic_string`], so a
/// program that acts by the pin holds it too, to say whether a checkout's
/// reader is the one it was built from (`atomos_ci::schedule::CODE`).
pub const SOURCE: &[u8] = include_bytes!("configuration.rs");

/// The string `value` is, written as TOML's basic string without an escape
/// -- every string the workspace's Cargo files and a release's manifest are
/// read for -- or none for anything else, an escape among it: nothing is
/// read one way here and another by cargo.
#[must_use]
pub fn basic_string(value: &str) -> Option<&str> {
    value
        .strip_prefix('"')?
        .strip_suffix('"')
        .filter(|inner| !inner.contains(['"', '\\']))
}

impl Settings {
    /// The variables cargo gives every program it runs in the workspace at
    /// `workspace` -- the directory that holds the file's `.cargo/` -- as
    /// the file's `[env]` names them and cargo resolves them: the C
    /// compiler's flags as written, the target's and each sanitizer's
    /// target's the file gives them -- the same --, and the sysroot beneath
    /// the workspace. cargo gives each only where the environment it runs
    /// in has none of that name (`[env]`'s `force`, which the file sets
    /// for none): which of them a program is given is so its caller's to
    /// say.
    #[must_use]
    pub fn environment(&self, workspace: &Path) -> Vec<(&'static str, OsString)> {
        let mut given = Vec::new();
        if let Some(cflags) = &self.cflags {
            for (target, variable) in TARGETS {
                if target == TARGET || self.sanitizers.contains(&target) {
                    given.push((variable, OsString::from(cflags)));
                }
            }
        }
        if let Some(beneath) = self.sysroot {
            given.push((SYSROOT.0, workspace.join(beneath).into_os_string()));
        }
        given
    }

    /// cargo's home's `config.toml`: crates.io answered from `crates`, a
    /// directory of them, nothing fetched, and these settings -- the
    /// target's: the sanitizers' targets are left out, for which no build
    /// that runs cargo from `/` builds.
    #[must_use]
    pub fn written(&self, crates: &str) -> String {
        use std::fmt::Write as _;
        let mut config = format!(
            "[source.crates-io]\nreplace-with = \"atomos\"\n\n[source.atomos]\ndirectory = \
             \"{crates}\"\n\n[net]\noffline = true\n"
        );
        // Writing into a String cannot fail.
        let array = |flags: &[String]| {
            flags
                .iter()
                .map(|flag| format!("\"{flag}\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        if !self.rustflags.is_empty() || !self.rustdocflags.is_empty() {
            let _ = write!(config, "\n{TARGET_TABLE}\n");
        }
        if !self.rustflags.is_empty() {
            let _ = writeln!(config, "rustflags = [{}]", array(&self.rustflags));
        }
        if !self.rustdocflags.is_empty() {
            let _ = writeln!(config, "{RUSTDOCFLAGS} = [{}]", array(&self.rustdocflags));
        }
        if let Some(cflags) = &self.cflags {
            let _ = write!(config, "\n{ENV_TABLE}\n{CFLAGS} = \"{cflags}\"\n");
        }
        config
    }
}

/// The flags of `flags`, rustc's or rustdoc's for the target, line
/// `line`: each a `-C` and a setting of [`CODEGEN`], held to `processor`,
/// or one of the linker's arguments of [`LINKED`].
fn rustflags(flags: &[String], line: usize, processor: Processor) -> Result<(), Malformed> {
    flags.chunks(2).try_for_each(|pair| match pair {
        [option, setting] if option == "-C" && LINKED.contains(&setting.as_str()) => Ok(()),
        [option, setting] if option == "-C" => held(setting, &CODEGEN, line, processor),
        _ => Err(Malformed::Flag {
            line,
            flag: pair.first().cloned().unwrap_or_default(),
        }),
    })
}

/// `flag`, line `line`, if it begins with one of `allowed` and the rest is
/// a word of lower-case letters, digits and `-_.,+` that names a processor
/// of its own rather than the one that compiles ([`HOST_DEPENDENT`]) -- and,
/// held to [`Processor::Baseline`], that processor is the baseline, and no
/// target feature is set beside it.
fn held(flag: &str, allowed: &[&str], line: usize, processor: Processor) -> Result<(), Malformed> {
    let value = allowed
        .iter()
        .find_map(|prefix| flag.strip_prefix(prefix))
        .filter(|value| {
            !value.is_empty()
                && value.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_.,+".contains(&byte)
                })
                && *value != HOST_DEPENDENT
        });
    let Some(value) = value else {
        return Err(Malformed::Flag {
            line,
            flag: flag.to_owned(),
        });
    };
    let Processor::Baseline(baseline) = processor else {
        return Ok(());
    };
    let names_the_processor = PROCESSOR.iter().any(|prefix| flag.starts_with(prefix));
    if (names_the_processor && value != baseline) || flag.starts_with(FEATURES) {
        return Err(Malformed::NotTheBaseline {
            line,
            flag: flag.to_owned(),
            baseline,
        });
    }
    Ok(())
}

/// The strings `value` is, an array of [`basic_string`]s on one line, a comma
/// between each two: none for anything else.
#[must_use]
pub fn strings(value: &str) -> Option<Vec<String>> {
    let mut rest = value.strip_prefix('[')?.strip_suffix(']')?.trim();
    let mut strings = Vec::new();
    while !rest.is_empty() {
        let inner = rest.strip_prefix('"')?;
        let end = inner.find('"')?;
        strings.push(basic_string(&rest[..end + 2])?.to_owned());
        rest = inner[end + 1..].trim_start();
        if let Some(after) = rest.strip_prefix(',') {
            rest = after.trim_start();
            if rest.is_empty() {
                return None;
            }
        } else if !rest.is_empty() {
            return None;
        }
    }
    Some(strings)
}

#[cfg(test)]
mod tests {
    use atomos_hardware::level::BASELINE;

    use super::{
        ADDRESS_SANITIZER, COMPRESSED_DEBUG_SECTIONS, HASH_STYLE, LINK_LIBRARIES, Malformed,
        PROFILE_C_FLAGS, Processor, SANITIZER_TARGETS, Settings, THREAD_SANITIZER, VERSION,
        XTASK_COMMAND,
    };

    /// `text` with each `BASELINE` the baseline's name, so that the tests
    /// hold whichever level it is.
    fn on_the_baseline(text: &str) -> String {
        text.replace("BASELINE", BASELINE.word())
    }

    /// The build's reading: `text` held to the baseline.
    fn read(text: &str) -> Result<Settings, Malformed> {
        super::read(text, Processor::Baseline(BASELINE.word()))
    }

    /// The deps stage's reading: `text` held to the keys and their forms.
    fn keys(text: &str) -> Result<Settings, Malformed> {
        super::read(text, Processor::Any)
    }

    /// The workspace's own, as it is.
    const OURS: &str = include_str!("../../../.cargo/config.toml");

    /// The C flags the workspace's own file gives every target: the
    /// processor, then the build profile's.
    fn our_cflags() -> String {
        on_the_baseline(&format!("-march=BASELINE {}", PROFILE_C_FLAGS.join(" ")))
    }

    /// Verifies: REQ-DEP-2. Technique: scenario, the workspace's own file.
    /// Oracle: specification -- read, the processor's flags, the debug
    /// sections' compression, the hash table's form and the build
    /// profile's C flags given, and written for cargo's home as they are.
    #[test]
    fn the_workspace_s_own_file_gives_the_processor_the_compression_and_nothing_else() {
        let settings = read(OURS).expect("ours reads");
        assert_eq!(
            settings.rustflags,
            [
                "-C".to_owned(),
                on_the_baseline("target-cpu=BASELINE"),
                "-C".to_owned(),
                COMPRESSED_DEBUG_SECTIONS.to_owned(),
                "-C".to_owned(),
                HASH_STYLE.to_owned()
            ]
        );
        assert_eq!(settings.rustdocflags, settings.rustflags);
        assert_eq!(settings.cflags, Some(our_cflags()));
        assert_eq!(settings.sanitizers, SANITIZER_TARGETS);
        assert_eq!(
            settings.tss2,
            [
                (ADDRESS_SANITIZER, "4.1.3".to_owned()),
                (THREAD_SANITIZER, "4.1.3".to_owned())
            ]
        );
        assert_eq!(
            settings.written("/cargo/registry/src/index"),
            format!(
                "{}{}\"\n",
                on_the_baseline(
                    "[source.crates-io]\nreplace-with = \"atomos\"\n\n[source.atomos]\n\
                     directory = \"/cargo/registry/src/index\"\n\n[net]\noffline = true\n\n\
                     [target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \
                     \"target-cpu=BASELINE\", \"-C\", \
                     \"link-arg=-Wl,--compress-debug-sections=zlib\", \"-C\", \
                     \"link-arg=-Wl,--hash-style=gnu\"]\n\
                     rustdocflags = [\"-C\", \"target-cpu=BASELINE\", \"-C\", \
                     \"link-arg=-Wl,--compress-debug-sections=zlib\", \"-C\", \
                     \"link-arg=-Wl,--hash-style=gnu\"]\n\n\
                     [env]\nCFLAGS_x86_64_unknown_linux_gnu = \""
                ),
                our_cflags()
            )
        );
    }

    /// Verifies: REQ-DEP-2, decision 0301. Technique: equivalence
    /// partitioning -- rustdoc's flags there with the processor, there with
    /// none, there alone, and not there. Oracle: specification -- read and
    /// written back where they name the baseline, refused naming rustdoc
    /// where they name none, and a file without them read.
    #[test]
    fn rustdoc_s_flags_name_the_processor_where_the_file_gives_them() {
        let processor = on_the_baseline(
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\"]\n\
             [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n",
        );
        let without = read(&processor).expect("a file without rustdoc's flags reads");
        assert_eq!(without.rustdocflags, Vec::<String>::new());
        let given = read(&format!(
            "{processor}[target.x86_64-unknown-linux-gnu]\n{}",
            on_the_baseline("rustdocflags = [\"-C\", \"target-cpu=BASELINE\"]\n")
        ));
        // The target's table said twice is refused, as any table is.
        assert_eq!(given, Err(Malformed::Twice(5)));
        let text = on_the_baseline(
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\"]\n\
             rustdocflags = [\"-C\", \"target-cpu=BASELINE\"]\n\
             [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n",
        );
        let settings = read(&text).expect("it reads");
        assert_eq!(
            settings.rustdocflags,
            ["-C".to_owned(), on_the_baseline("target-cpu=BASELINE")]
        );
        let none = text.replace(
            &on_the_baseline("rustdocflags = [\"-C\", \"target-cpu=BASELINE\"]"),
            "rustdocflags = []",
        );
        let refused = read(&none).expect_err(&none);
        assert_eq!(
            refused,
            Malformed::NoProcessor {
                compiler: "rustdoc, in [target.x86_64-unknown-linux-gnu] rustdocflags",
                flag: "-C target-cpu=",
                baseline: BASELINE.word(),
            }
        );
        assert!(
            refused
                .to_string()
                .contains("names no processor for rustdoc"),
            "{}",
            atomos_error::said(&refused)
        );
        let newer = text.replace(
            &on_the_baseline("rustdocflags = [\"-C\", \"target-cpu=BASELINE\"]"),
            "rustdocflags = [\"-C\", \"target-cpu=x86-64-v4\"]",
        );
        assert_eq!(
            read(&newer),
            Err(Malformed::NotTheBaseline {
                line: 3,
                flag: "target-cpu=x86-64-v4".to_owned(),
                baseline: BASELINE.word(),
            })
        );
        assert_eq!(keys(&none).map(|read| read.rustdocflags), Ok(Vec::new()));
        // rustdoc's flags alone are written in the target's table.
        let alone = Settings {
            rustdocflags: vec!["-C".to_owned(), "target-cpu=x".to_owned()],
            ..Settings::default()
        };
        assert_eq!(
            alone.written("/c"),
            "[source.crates-io]\nreplace-with = \"atomos\"\n\n[source.atomos]\ndirectory = \
             \"/c\"\n\n[net]\noffline = true\n\n[target.x86_64-unknown-linux-gnu]\n\
             rustdocflags = [\"-C\", \"target-cpu=x\"]\n"
        );
    }

    /// Verifies: REQ-CI-6121. Technique: scenario, the workspace's own file,
    /// and settings of nothing. Oracle: specification, cargo's resolution
    /// of `[env]` -- a value as written, and one of `relative = true`
    /// beneath the directory that holds `.cargo/`, whatever target
    /// directory cargo builds into; nothing where the file names nothing.
    #[test]
    fn the_variables_cargo_gives_what_it_runs_are_said_as_cargo_resolves_them() {
        let settings = read(OURS).expect("ours reads");
        let workspace = std::path::Path::new("/w/atomos");
        assert_eq!(
            settings.environment(workspace),
            [
                (
                    "CFLAGS_x86_64_unknown_linux_gnu",
                    std::ffi::OsString::from(our_cflags())
                ),
                (
                    "CFLAGS_x86_64_unknown_linux_gnuasan",
                    std::ffi::OsString::from(our_cflags())
                ),
                (
                    "CFLAGS_x86_64_unknown_linux_gnutsan",
                    std::ffi::OsString::from(our_cflags())
                ),
                (
                    "ATOMOS_SYSROOT",
                    std::ffi::OsString::from("/w/atomos/target/sysroot")
                ),
            ]
        );
        assert_eq!(
            super::SYSROOT.1,
            format!(
                "{{ value = \"{}\", relative = true }}",
                super::SYSROOT_BENEATH
            )
        );
        let names: Vec<&str> = settings
            .environment(workspace)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(names, super::ENVIRONMENT);
        assert_eq!(Settings::default().environment(workspace), []);
    }

    /// The target's settings as the tests of the sanitizers' targets give
    /// them, `BASELINE` its name: rustc's and rustdoc's flags, and C's.
    /// A reading of a file: the build's, held to the baseline, or the deps
    /// stage's.
    type Reading = fn(&str) -> Result<Settings, Malformed>;

    const TARGET_S: &str = "[target.x86_64-unknown-linux-gnu]\n\
                            rustflags = [\"-C\", \"target-cpu=BASELINE\"]\n\
                            rustdocflags = [\"-C\", \"target-cpu=BASELINE\"]\n\
                            [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n";

    /// Verifies: REQ-DEP-2, REQ-CI-6198. Technique: equivalence
    /// partitioning over a sanitizer's target's settings -- each the
    /// target's, for both and for one alone -- in both readings. Oracle:
    /// specification (CONTRIBUTING §2) -- the target's settings, the very
    /// same, read and named, and its C flags given as cargo gives them.
    #[test]
    fn a_sanitizer_s_target_given_the_target_s_settings_whole_is_read() {
        let target = on_the_baseline(TARGET_S);
        // Both, before the target's own table, and their C flags after its.
        let whole = given_whole();
        let readings: [Reading; 2] = [read, keys];
        for reading in readings {
            let settings = reading(&whole).expect("it reads");
            assert_eq!(settings.sanitizers, SANITIZER_TARGETS);
            assert_eq!(
                settings,
                reading(&target)
                    .map(|own| Settings {
                        sanitizers: SANITIZER_TARGETS.to_vec(),
                        ..own
                    })
                    .expect("the target's reads")
            );
            let variables: Vec<&str> = settings
                .environment(std::path::Path::new("/w"))
                .into_iter()
                .map(|(name, _)| name)
                .collect();
            assert_eq!(
                variables,
                [
                    "CFLAGS_x86_64_unknown_linux_gnu",
                    "CFLAGS_x86_64_unknown_linux_gnuasan",
                    "CFLAGS_x86_64_unknown_linux_gnutsan"
                ]
            );
        }
        // One of them alone: named alone, and its C flags alone given.
        let one = format!(
            "{target}{}{}",
            cflags(THREAD_SANITIZER),
            on_the_baseline(&format!(
                "[target.{THREAD_SANITIZER}]\nrustflags = [\"-C\", \"target-cpu=BASELINE\"]\n\
                 rustdocflags = [\"-C\", \"target-cpu=BASELINE\"]\n"
            ))
        );
        let settings = read(&one).expect("it reads");
        assert_eq!(settings.sanitizers, [THREAD_SANITIZER]);
        assert_eq!(settings.environment(std::path::Path::new("/w")).len(), 2);
    }

    /// The target's settings given each sanitizer's target, and their C
    /// flags after the target's own: the whole of what the file gives them.
    fn given_whole() -> String {
        let given = |triple: &str| {
            on_the_baseline(&format!(
                "[target.{triple}]\nrustflags = [\"-C\", \"target-cpu=BASELINE\"]\n\
                 rustdocflags = [\"-C\", \"target-cpu=BASELINE\"]\n"
            ))
        };
        format!(
            "{}{}{}{}{}",
            given(ADDRESS_SANITIZER),
            given(THREAD_SANITIZER),
            on_the_baseline(TARGET_S),
            cflags(ADDRESS_SANITIZER),
            cflags(THREAD_SANITIZER)
        )
    }

    /// The C flags of the target `triple`, on the baseline.
    fn cflags(triple: &str) -> String {
        on_the_baseline(&format!(
            "CFLAGS_{} = \"-march=BASELINE\"\n",
            triple.replace('-', "_")
        ))
    }

    /// Verifies: REQ-DEP-2, REQ-CI-6198. Technique: equivalence
    /// partitioning over a sanitizer's target's settings unlike the
    /// target's -- one of another value, one missing beside the others, one
    /// the target is not given, its C flags alone. Oracle: specification
    /// (CONTRIBUTING §2) -- refused by the line that says it, or that names
    /// the target where the setting is missing; the build's reading holds
    /// the flags to the baseline first.
    #[test]
    fn a_sanitizer_s_target_unlike_the_target_is_refused_by_its_line() {
        let whole = given_whole();
        let target = on_the_baseline(TARGET_S);
        // The table lines of `whole` are 1-3 (AddressSanitizer's), 4-6
        // (ThreadSanitizer's), 7-9 (the target's), 10-11 the variables',
        // 12 and 13 the sanitizers' C flags; of `c_alone` 6 the C flags.
        let newer = whole.replacen(
            &on_the_baseline("rustflags = [\"-C\", \"target-cpu=BASELINE\"]"),
            "rustflags = [\"-C\", \"target-cpu=x86-64\"]",
            1,
        );
        let without_rustdoc = whole.replacen(
            &on_the_baseline("rustdocflags = [\"-C\", \"target-cpu=BASELINE\"]\n"),
            "",
            2,
        );
        let other_c = whole.replace(
            &cflags(THREAD_SANITIZER),
            &on_the_baseline(
                "CFLAGS_x86_64_unknown_linux_gnutsan = \"-march=BASELINE -mtune=generic\"\n",
            ),
        );
        let no_c = whole.replace(&cflags(ADDRESS_SANITIZER), "");
        let c_alone = format!("{target}{}", cflags(ADDRESS_SANITIZER));
        let c_where_the_target_has_none =
            "[env]\nCFLAGS_x86_64_unknown_linux_gnutsan = \"-mtune=generic\"\n".to_owned();
        for (text, line, target, setting) in [
            (&newer, 2, ADDRESS_SANITIZER, "rustflags"),
            (&without_rustdoc, 1, ADDRESS_SANITIZER, "rustdocflags"),
            (
                &other_c,
                13,
                THREAD_SANITIZER,
                "CFLAGS_x86_64_unknown_linux_gnutsan",
            ),
            (
                &no_c,
                1,
                ADDRESS_SANITIZER,
                "CFLAGS_x86_64_unknown_linux_gnuasan",
            ),
            (&c_alone, 6, ADDRESS_SANITIZER, "rustflags"),
            (
                &c_where_the_target_has_none,
                2,
                THREAD_SANITIZER,
                "CFLAGS_x86_64_unknown_linux_gnutsan",
            ),
        ] {
            let refused = keys(text).expect_err(text);
            assert_eq!(
                refused,
                Malformed::Unlike {
                    line,
                    target,
                    setting
                },
                "{text}"
            );
            assert!(
                refused.to_string().starts_with(&format!(
                    "line {line}: {target} is given other {setting} than x86_64-unknown-linux-gnu"
                )),
                "{}",
                atomos_error::said(&refused)
            );
        }
        // The build's reading holds the flags to the baseline first, a
        // sanitizer's as the target's.
        assert!(
            matches!(read(&newer), Err(Malformed::NotTheBaseline { line: 2, .. })),
            "{:?}",
            read(&newer)
        );
    }

    /// Verifies: REQ-DEP-2, REQ-CI-6198. Technique: equivalence
    /// partitioning over the override of a package's `links` -- the one
    /// read, for each sanitizer's target; for the target, for another
    /// package, with other libraries, another key, a version out of its
    /// form, each said twice. Oracle: specification (the Cargo Book,
    /// "Overriding build scripts") -- read, its version kept with its
    /// target; every other refused by its line.
    #[test]
    fn the_tpm_s_libraries_are_given_a_sanitizer_s_target_in_place_of_their_build_script() {
        let linked = |triple: &str, libraries: &str, version: &str| {
            format!(
                "[target.{triple}.tss2-esys]\nrustc-link-lib = [{libraries}]\nversion = \
                 \"{version}\"\n"
            )
        };
        let four = "\"tss2-sys\", \"tss2-esys\", \"tss2-tctildr\", \"tss2-mu\"";
        let both = format!(
            "{}{}",
            linked(THREAD_SANITIZER, four, "4.1.3"),
            linked(ADDRESS_SANITIZER, four, "10.0")
        );
        let readings: [Reading; 2] = [read, keys];
        for reading in readings {
            let settings =
                reading(&format!("{}{both}", on_the_baseline(TARGET_S))).expect("it reads");
            assert_eq!(
                settings.tss2,
                [
                    (THREAD_SANITIZER, "4.1.3".to_owned()),
                    (ADDRESS_SANITIZER, "10.0".to_owned())
                ]
            );
            assert_eq!(settings.sanitizers, Vec::<&str>::new());
        }
        assert_eq!(
            super::TSS2_LIBRARIES
                .map(|library| format!("\"{library}\""))
                .join(", "),
            four
        );
        for (text, line) in [
            (linked("x86_64-unknown-linux-gnu", four, "4.1.3"), 1),
            (
                linked(ADDRESS_SANITIZER, four, "4.1.3").replace("tss2-esys]", "openssl]"),
                1,
            ),
            (linked(ADDRESS_SANITIZER, "\"tss2-esys\"", "4.1.3"), 2),
            (
                linked(ADDRESS_SANITIZER, &format!("{four}, \"crypto\""), "4.1.3"),
                2,
            ),
            (linked(ADDRESS_SANITIZER, four, "4.1.3-1"), 3),
            (linked(ADDRESS_SANITIZER, four, ""), 3),
            (linked(ADDRESS_SANITIZER, four, "4..3"), 3),
            (linked(ADDRESS_SANITIZER, four, "v4"), 3),
            (
                format!(
                    "{}rustc-link-search = [\"/tmp\"]\n",
                    linked(ADDRESS_SANITIZER, four, "4.1.3")
                ),
                4,
            ),
        ] {
            let refused = keys(&text).expect_err(&text);
            assert!(
                matches!(&refused, Malformed::Unpassed { line: at, .. } if *at == line),
                "{text}: {}",
                atomos_error::said(&refused)
            );
        }
        for (text, line) in [
            (
                format!(
                    "{}version = \"4\"\n",
                    linked(ADDRESS_SANITIZER, four, "4.1.3")
                ),
                4,
            ),
            (
                format!(
                    "{}rustc-link-lib = [{four}]\n",
                    linked(ADDRESS_SANITIZER, four, "4.1.3")
                ),
                4,
            ),
            (
                format!(
                    "{}{}",
                    linked(ADDRESS_SANITIZER, four, "4.1.3"),
                    linked(ADDRESS_SANITIZER, four, "4.1.3")
                ),
                4,
            ),
        ] {
            assert_eq!(keys(&text), Err(Malformed::Twice(line)), "{text}");
        }
    }

    /// Verifies: REQ-DEP-2, REQ-CI-6198. Technique: equivalence
    /// partitioning over an override of `tss2-esys`'s `links` -- without
    /// its libraries, without its version, without either, and of one
    /// sanitizer's target whole beside the other's lacking -- in both
    /// readings. Oracle: specification (the Cargo Book, "Overriding build
    /// scripts": cargo runs no build script where a table overrides it) --
    /// refused by the line of the table's heading, naming the setting it
    /// lacks.
    #[test]
    fn an_override_of_the_tpm_s_libraries_without_its_libraries_or_version_is_refused() {
        let heading = |triple: &str| format!("[target.{triple}.tss2-esys]\n");
        let libraries = "rustc-link-lib = [\"tss2-sys\", \"tss2-esys\", \"tss2-tctildr\", \
                         \"tss2-mu\"]\n";
        let version = "version = \"4.1.3\"\n";
        let whole = format!("{}{libraries}{version}", heading(ADDRESS_SANITIZER));
        let readings: [Reading; 2] = [read, keys];
        for reading in readings {
            for (text, line, target, setting) in [
                (
                    format!("{}{version}", heading(ADDRESS_SANITIZER)),
                    1,
                    ADDRESS_SANITIZER,
                    LINK_LIBRARIES,
                ),
                (
                    format!("{}{libraries}", heading(THREAD_SANITIZER)),
                    1,
                    THREAD_SANITIZER,
                    VERSION,
                ),
                (
                    heading(ADDRESS_SANITIZER),
                    1,
                    ADDRESS_SANITIZER,
                    LINK_LIBRARIES,
                ),
                (
                    format!("{whole}{}{version}", heading(THREAD_SANITIZER)),
                    4,
                    THREAD_SANITIZER,
                    LINK_LIBRARIES,
                ),
            ] {
                let text = format!("{}{text}", on_the_baseline(TARGET_S));
                let line = line + TARGET_S.lines().count();
                let refused = reading(&text).expect_err(&text);
                assert_eq!(
                    refused,
                    Malformed::Unlinked {
                        line,
                        target,
                        setting
                    },
                    "{text}"
                );
                assert!(
                    refused.to_string().starts_with(&format!(
                        "line {line}: [target.{target}.tss2-esys] gives no {setting}: "
                    )),
                    "{}",
                    atomos_error::said(&refused)
                );
            }
        }
    }

    /// Verifies: REQ-DEP-2, REQ-CI-6136. Technique: equivalence
    /// partitioning over the linker's arguments and the C compiler's flags
    /// -- GNU's hash table and every flag of the build profile, in either
    /// reading; the System V form or both, the hash style unwrapped, packed
    /// relocations (not taken, measurement 0571), a profile's flag of
    /// another value or spelling, and flags that load a plugin or hand the
    /// linker or the assembler an argument. Oracle: specification -- the
    /// argument and the profile's flags passed on as written, every other
    /// refused naming it.
    #[test]
    fn the_link_s_defaults_and_the_build_profile_s_c_flags_alone_are_passed_on() {
        let text = |rustflag: &str, cflags: &str| {
            on_the_baseline(&format!(
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\", \
                 \"-C\", \"{rustflag}\"]\n[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"{cflags}\"\n"
            ))
        };
        let readings: [Reading; 2] = [read, keys];
        for reading in readings {
            let settings = reading(&text(HASH_STYLE, &our_cflags())).expect("it reads");
            assert_eq!(
                settings.rustflags,
                [
                    "-C".to_owned(),
                    on_the_baseline("target-cpu=BASELINE"),
                    "-C".to_owned(),
                    HASH_STYLE.to_owned()
                ]
            );
            assert_eq!(settings.cflags, Some(our_cflags()));
        }
        for flag in [
            "link-arg=-Wl,--hash-style=sysv",
            "link-arg=-Wl,--hash-style=both",
            "link-arg=--hash-style=gnu",
            "link-arg=-Wl,-z,pack-relative-relocs",
            "link-arg=-Wl,--pack-dyn-relocs=relr",
        ] {
            assert_eq!(
                keys(&text(flag, &on_the_baseline("-march=BASELINE"))),
                Err(Malformed::Flag {
                    line: 2,
                    flag: flag.to_owned()
                })
            );
        }
        for flag in [
            "-D_FORTIFY_SOURCE=2",
            "-fstack-protector",
            "-fcf-protection=none",
            "-Werror=format",
            "-fplugin=p",
            "-Wl,-z,lazy",
            "-Wa,--noexecstack",
            "-B/tmp",
        ] {
            let refused =
                keys(&text(HASH_STYLE, &format!("{} {flag}", our_cflags()))).expect_err(flag);
            assert_eq!(
                refused,
                Malformed::Flag {
                    line: 4,
                    flag: flag.to_owned()
                }
            );
            assert!(
                refused
                    .to_string()
                    .contains(&format!("as written: {}", PROFILE_C_FLAGS.join(" "))),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-DEP-2. Technique: boundary value -- settings of
    /// nothing. Oracle: specification -- written with the sources alone.
    #[test]
    fn settings_of_nothing_give_cargo_its_sources_alone() {
        assert_eq!(
            Settings::default().written("/c"),
            "[source.crates-io]\nreplace-with = \"atomos\"\n\n[source.atomos]\ndirectory = \
             \"/c\"\n\n[net]\noffline = true\n"
        );
    }

    /// Verifies: REQ-DEP-2, decision 0301. Technique: equivalence
    /// partitioning -- the tuning, the one flag chosen freely. Oracle:
    /// specification -- passed on as it is written.
    #[test]
    fn a_tuning_beside_the_baseline_is_passed_on_as_it_is() {
        // It adds no instruction and takes none away.
        let tuned = read(&on_the_baseline(
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\"]\n\
             [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-mtune=znver4 -march=BASELINE\"\n",
        ))
        .expect("it reads");
        assert_eq!(
            tuned.rustflags,
            ["-C".to_owned(), on_the_baseline("target-cpu=BASELINE")]
        );
        assert_eq!(
            tuned.cflags,
            Some(on_the_baseline("-mtune=znver4 -march=BASELINE"))
        );
    }

    /// Verifies: REQ-DEP-2, decision 0301. Technique: equivalence
    /// partitioning -- no processor for rustc, for C, a table of none, a
    /// tuning alone. Oracle: specification -- refused naming the compiler.
    #[test]
    fn a_file_that_names_no_processor_for_a_compiler_fails_the_build_naming_it() {
        // Without one, the compiler builds for the oldest x86-64: programs
        // other than those the tests hold.
        for (text, compiler, flag) in [
            (
                "# nothing\n\n",
                "rustc, in [target.x86_64-unknown-linux-gnu] rustflags",
                "-C target-cpu=",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = []\n\
                 [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n",
                "rustc, in [target.x86_64-unknown-linux-gnu] rustflags",
                "-C target-cpu=",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\"]\n",
                "C, in [env] CFLAGS_x86_64_unknown_linux_gnu",
                "-march=",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\"]\n\
                 [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-mtune=generic\"\n",
                "C, in [env] CFLAGS_x86_64_unknown_linux_gnu",
                "-march=",
            ),
        ] {
            let text = on_the_baseline(text);
            let refused = read(&text).expect_err(&text);
            assert_eq!(
                refused,
                Malformed::NoProcessor {
                    compiler,
                    flag,
                    baseline: BASELINE.word()
                },
                "{text}"
            );
            assert!(
                refused.to_string().contains(&on_the_baseline(&format!(
                    "names no processor for {compiler}, so its programs would be built for the \
                     oldest x86-64, which is not what they are tested on -- name {flag}BASELINE"
                ))),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-DEP-2, decision 0301. Technique: equivalence
    /// partitioning -- a newer processor, a second one, features added or
    /// taken away, a static C library, a newer or other C processor.
    /// Oracle: specification -- refused naming the line and the flag.
    #[test]
    fn another_processor_than_the_baseline_fails_the_build_naming_its_line_and_flag() {
        // An instruction the baseline lacks would stop the program on a
        // machine the installer admits; the build refuses it instead.
        for (text, line, flag) in [
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v4\"]\n",
                2,
                "target-cpu=x86-64-v4",
            ),
            (
                "# a newer one\n[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \
                 \"target-cpu=BASELINE\", \"-C\", \"target-cpu=znver4\"]\n",
                3,
                "target-cpu=znver4",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-feature=-fma,+avx2\"]\n",
                2,
                "target-feature=-fma,+avx2",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-feature=sha\"]\n",
                2,
                "target-feature=sha",
            ),
            // An older processor in all but its name.
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\", \
                 \"-C\", \"target-feature=-avx2,-fma\"]\n",
                2,
                "target-feature=-avx2,-fma",
            ),
            // A static C library: not a processor's instructions, and a
            // program whose libraries are checked against the environment
            // would link none.
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-feature=+crt-static\"]\n",
                2,
                "target-feature=+crt-static",
            ),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-mtune=generic -march=x86-64-v4\"\n",
                2,
                "-march=x86-64-v4",
            ),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=haswell\"\n",
                2,
                "-march=haswell",
            ),
        ] {
            let text = on_the_baseline(text);
            let refused = read(&text).expect_err(&text);
            assert_eq!(
                refused,
                Malformed::NotTheBaseline {
                    line,
                    flag: flag.to_owned(),
                    baseline: BASELINE.word()
                },
                "{text}"
            );
            assert!(
                refused.to_string().contains(&on_the_baseline(
                    "another processor than atomos's baseline, BASELINE"
                )),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-DEP-2. Technique: equivalence partitioning and syntax
    /// -- each key Cargo knows that no rule allows, the allowed keys in
    /// another table or spelling. Oracle: specification -- refused by the
    /// line that says it.
    #[test]
    fn a_setting_that_would_reach_the_compile_unchecked_is_refused_by_line() {
        for (text, line) in [
            ("[build]\nrustc-wrapper = \"/usr/bin/sccache\"\n", 1),
            (
                "[target.x86_64-unknown-linux-gnu]\nlinker = \"/tmp/ld\"\n",
                2,
            ),
            ("[source.crates-io]\nreplace-with = \"mine\"\n", 1),
            ("[env]\nRUSTC_WRAPPER = \"/tmp/x\"\n", 2),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = { value = \"-O2\" }\n",
                2,
            ),
            ("rustflags = [\"-C\", \"target-cpu=BASELINE\"]\n", 1),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = \"-C target-cpu=a\"\n",
                2,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"a\\\"\"]\n",
                2,
            ),
            ("[target.x86_64-unknown-linux-gnu] # a comment\n", 1),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", ]\n",
                2,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\" \"a\"]\n",
                2,
            ),
            ("[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C]\n", 2),
            ("[target.x86_64-unknown-linux-gnu]\nrustflags = [-C]\n", 2),
            ("[target.'cfg(unix)']\nrustflags = []\n", 1),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu=\"-march=BASELINE\"\n",
                2,
            ),
            ("[env]\nATOMOS_SYSROOT = \"/usr\"\n", 2),
            (
                "[env]\nATOMOS_SYSROOT = { value = \"/\", relative = true }\n",
                2,
            ),
        ] {
            let text = on_the_baseline(text);
            let refused = read(&text).expect_err(&text);
            assert!(
                matches!(&refused, Malformed::Unpassed { line: at, .. } if *at == line),
                "{text}: {}",
                atomos_error::said(&refused)
            );
            assert!(
                refused
                    .to_string()
                    .contains("no setting of Cargo's configuration the repository uses"),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-DEP-2. Technique: equivalence partitioning over the
    /// flags -- one of no processor's, the processor that compiles, a
    /// setting cut short or out of its form. Oracle: specification --
    /// refused naming the flag.
    #[test]
    fn a_flag_that_chooses_more_than_the_processor_is_refused_naming_it() {
        for (text, flag) in [
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"linker=/tmp/ld\"]\n",
                "linker=/tmp/ld",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-L\", \"/tmp\"]\n",
                "-L",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\"]\n",
                "-C",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=\"]\n",
                "target-cpu=",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=A/B\"]\n",
                "target-cpu=A/B",
            ),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE -fplugin=/tmp/p.so\"\n",
                "-fplugin=/tmp/p.so",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=native\"]\n",
                "target-cpu=native",
            ),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=native\"\n",
                "-march=native",
            ),
        ] {
            let text = on_the_baseline(text);
            let refused = read(&text).expect_err(&text);
            assert_eq!(
                refused,
                Malformed::Flag {
                    line: 2,
                    flag: flag.to_owned()
                },
                "{text}"
            );
            assert!(
                refused.to_string().contains("chooses the processor"),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-DEP-2. Technique: equivalence partitioning over the
    /// aliases -- the repository's own; another name, one an external
    /// subcommand has (`deny`), which it would take the place of; the
    /// repository's name running another command, a `--config` in it; and
    /// forms no alias has. Oracle: specification -- the repository's alias
    /// read and left out, every other refused by its line.
    #[test]
    fn the_repository_s_alias_is_left_out_and_any_other_refused() {
        let processor = on_the_baseline(
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\"]\n\
             [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n",
        );
        let settings = read(&format!(
            "{processor}[alias]\nxtask = \"{XTASK_COMMAND}\"\n"
        ))
        .expect("ours reads");
        assert_eq!(
            settings,
            read(&processor).expect("it reads"),
            "nothing of it passed on"
        );
        for (text, line) in [
            ("[alias]\nb-2 = \"build\"\n", 2),
            ("[alias]\ndeny = \"run --package atomos-alpha --\"\n", 2),
            (
                "[alias]\nxtask = \"run --config source.crates-io.replace-with='x' --package \
                 atomos-xtask --\"\n",
                2,
            ),
            ("[alias]\nxtask = [\"run\"]\n", 2),
            ("[alias]\nb = \"build\" \"x\"\n", 2),
            ("[alias]\nrustflags = [\"-C\", \"target-cpu=x\"]\n", 2),
            ("[alias]\n[alias]\n", 2),
            (
                &format!("[alias]\nxtask = \"{XTASK_COMMAND}\"\nxtask = \"{XTASK_COMMAND}\"\n"),
                3,
            ),
        ] {
            let text = on_the_baseline(text);
            let refused = read(&text).expect_err(&text);
            assert!(
                matches!(refused, Malformed::Unpassed { line: at, .. } if at == line)
                    || refused == Malformed::Twice(line),
                "{text}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-DEP-2, decisions 0149 and 0200. Technique: equivalence
    /// partitioning -- settings of no processor, of another than the
    /// baseline, a target feature, the alias alone; and the keys and forms
    /// no reading allows. Oracle: specification -- the deps stage's
    /// reading reads the first as the build passes them, and refuses the
    /// second by their line, as the build does.
    #[test]
    fn the_deps_stage_s_reading_holds_the_keys_and_their_forms_alone() {
        for (text, rustflags, cflags) in [
            ("# nothing\n\n", vec![], None),
            (
                &format!("[alias]\nxtask = \"{XTASK_COMMAND}\"\n") as &str,
                vec![],
                None,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v4\", \
                 \"-C\", \"target-feature=+crt-static\"]\n",
                vec![
                    "-C",
                    "target-cpu=x86-64-v4",
                    "-C",
                    "target-feature=+crt-static",
                ],
                None,
            ),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-mtune=generic\"\n",
                vec![],
                Some("-mtune=generic"),
            ),
        ] {
            assert_eq!(
                keys(text),
                Ok(Settings {
                    rustflags: rustflags.into_iter().map(str::to_owned).collect(),
                    rustdocflags: Vec::new(),
                    cflags: cflags.map(str::to_owned),
                    ..Settings::default()
                }),
                "{text}"
            );
            assert!(read(text).is_err(), "the build refuses {text}");
        }
        for (text, line) in [
            ("include = [\"other.toml\"]\n", 1),
            (
                "[target.x86_64-unknown-linux-gnu]\nlinker = \"/tmp/ld\"\n",
                2,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=native\"]\n",
                2,
            ),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-mtune=generic -fplugin=/tmp/p.so\"\n",
                2,
            ),
            ("[alias]\ndeny = \"run --package atomos-alpha --\"\n", 2),
        ] {
            let refused = keys(text).expect_err(text);
            assert!(
                matches!(
                    refused,
                    Malformed::Unpassed { line: at, .. } | Malformed::Flag { line: at, .. }
                        if at == line
                ),
                "{text}: {}",
                atomos_error::said(&refused)
            );
            assert_eq!(read(text), Err(refused), "{text}");
        }
    }

    /// Verifies: REQ-DEP-2, decision 0200 as amended 2026-12-28 (a shipped
    /// program links no reading of TOML). Technique: equivalence
    /// partitioning over the spellings TOML has for a line the repository
    /// writes otherwise -- an inline table for a table, a multi-line
    /// string, a key in double and in single quotes. Oracle: specification
    /// -- this reader is no reading of TOML: each is refused by its line
    /// (the inline table's by the header it is written under, a table the
    /// repository never writes), by the deps stage's reading and the
    /// build's alike.
    #[test]
    fn a_toml_spelling_the_repository_does_not_write_is_refused_by_its_line() {
        for (text, line) in [
            (
                "[target]\nx86_64-unknown-linux-gnu = { rustflags = [\"-C\", \"target-cpu=x86-64-v3\"] }\n",
                1,
            ),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"\"\"\n-mtune=generic\"\"\"\n",
                2,
            ),
            (
                "[env]\n\"CFLAGS_x86_64_unknown_linux_gnu\" = \"-mtune=generic\"\n",
                2,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\n'rustflags' = [\"-C\", \"target-cpu=x86-64-v3\"]\n",
                2,
            ),
        ] {
            let refused = keys(text).expect_err(text);
            assert!(
                matches!(
                    refused,
                    Malformed::Unpassed { line: at, .. } | Malformed::Flag { line: at, .. }
                        if at == line
                ),
                "{text}: {}",
                atomos_error::said(&refused)
            );
            assert_eq!(read(text), Err(refused), "{text}");
        }
    }

    /// Verifies: REQ-DEP-2. Technique: equivalence partitioning, a table
    /// and each setting said twice. Oracle: specification -- refused by the
    /// second line.
    #[test]
    fn a_table_or_a_setting_said_twice_is_refused() {
        for (text, line) in [
            ("[env]\n[env]\n", 2),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = []\nrustflags = []\n",
                3,
            ),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n\
                 CFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n",
                3,
            ),
            (
                "[env]\nATOMOS_SYSROOT = { value = \"target/sysroot\", relative = true }\n\
                 ATOMOS_SYSROOT = { value = \"target/sysroot\", relative = true }\n",
                3,
            ),
        ] {
            let text = on_the_baseline(text);
            let refused = read(&text).expect_err(&text);
            assert_eq!(refused, Malformed::Twice(line), "{text}");
            assert_eq!(
                refused.to_string(),
                format!("line {line} says again what an earlier line said")
            );
        }
    }

    /// The lines a configuration is drawn from: the repository's own -- its
    /// first [`OURS_LINES`] -- and lines Cargo reads that no rule allows,
    /// each a way to take a crate from elsewhere, to run a program, or to
    /// build for another processor than the baseline.
    const LINES: &[&str] = &[
        "[target.x86_64-unknown-linux-gnu]",
        "rustflags = [\"-C\", \"target-cpu=BASELINE\"]",
        "[env]",
        "CFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"",
        "[alias]",
        "xtask = \"run --locked --quiet --profile tooling --package atomos-xtask --\"",
        "rustdocflags = [\"-C\", \"target-cpu=BASELINE\"]",
        "# a comment",
        "",
        "rustflags = [\"-C\", \"target-feature=+avx2\"]",
        "CFLAGS_x86_64_unknown_linux_gnu = \"-march=x86-64\"",
        "include = [\"other.toml\"]",
        "[[include]]",
        "path = \"/elsewhere/config.toml\"",
        "paths = [\"../serde\"]",
        "[source.crates-io]",
        "replace-with = \"elsewhere\"",
        "[registries.elsewhere]",
        "[build]",
        "rustc-wrapper = \"/usr/bin/sccache\"",
        "[target.x86_64-unknown-linux-gnu.zstd]",
        "linker = \"/tmp/ld\"",
        "runner = \"/tmp/run\"",
        "deny = \"run --package atomos-alpha --\"",
        "RUSTC_BOOTSTRAP = \"1\"",
        "target.x86_64-unknown-linux-gnu.rustflags = [\"-C\", \"target-cpu=a\"]",
        "[unstable]",
    ];

    /// How many of [`LINES`] are the repository's own.
    const OURS_LINES: usize = 9;

    /// [`LINES`], each `BASELINE` the baseline's name.
    fn lines() -> Vec<String> {
        LINES.iter().map(|line| on_the_baseline(line)).collect()
    }

    /// The sections of a configuration the repository may write, each its
    /// table and its setting, in their order: the two that name the
    /// processor, then the alias.
    const SECTIONS: [[usize; 2]; 3] = [[0, 1], [2, 3], [4, 5]];

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-DEP-2. Technique: property, over configurations
        /// drawn line by line from [`LINES`]. Oracle: specification -- a
        /// text is read only where every line of it is the repository's
        /// own, and what is read is what [`Settings::written`] writes back.
        #[test]
        fn a_configuration_is_read_only_of_the_lines_the_repository_uses(
            drawn in proptest::collection::vec(proptest::sample::select(lines()), 0..8)
        ) {
            let text = drawn.join("\n");
            if let Ok(settings) = read(&text) {
                proptest::prop_assert!(
                    drawn.iter().all(|line| lines()[..OURS_LINES].contains(line)),
                    "{text}"
                );
                let tables: String = settings
                    .written("/c")
                    .split("\n\n")
                    .filter(|table| table.starts_with("[target.") || table.starts_with("[env]"))
                    .collect::<Vec<_>>()
                    .join("\n");
                proptest::prop_assert_eq!(read(&tables), Ok(settings));
            }
        }

        /// Verifies: REQ-DEP-2, decision 0301. Technique: property, over
        /// every configuration of the repository's sections, each there or
        /// not, with comments and empty lines between. Oracle:
        /// specification -- read where it names the processor for both
        /// compilers, giving both; refused otherwise, naming the first
        /// compiler told none.
        #[test]
        fn every_configuration_of_the_repository_s_sections_is_read_where_it_names_the_processor(
            held in proptest::collection::vec(proptest::bool::ANY, 3),
            between in proptest::sample::select(lines()[OURS_LINES - 2..OURS_LINES].to_vec()),
        ) {
            let all = lines();
            let text: Vec<&str> = SECTIONS
                .iter()
                .zip(&held)
                .filter(|(_, held)| **held)
                .flat_map(|(section, _)| {
                    [all[section[0]].as_str(), &between, all[section[1]].as_str(), &between]
                })
                .collect();
            let read = read(&text.join("\n"));
            match (held[0], held[1]) {
                (true, true) => {
                    let settings = read.map_err(|refused| atomos_error::said(&refused));
                    proptest::prop_assert!(settings.is_ok(), "{text:?}: {settings:?}");
                    let settings = settings.unwrap_or_default();
                    proptest::prop_assert_eq!(
                        settings.rustflags,
                        ["-C".to_owned(), on_the_baseline("target-cpu=BASELINE")]
                    );
                    proptest::prop_assert_eq!(settings.cflags, Some(on_the_baseline("-march=BASELINE")));
                }
                (rustc, _) => proptest::prop_assert_eq!(
                    read,
                    Err(if rustc {
                        Malformed::NoProcessor {
                            compiler: "C, in [env] CFLAGS_x86_64_unknown_linux_gnu",
                            flag: "-march=",
                            baseline: BASELINE.word(),
                        }
                    } else {
                        Malformed::NoProcessor {
                            compiler: "rustc, in [target.x86_64-unknown-linux-gnu] rustflags",
                            flag: "-C target-cpu=",
                            baseline: BASELINE.word(),
                        }
                    }),
                    "{:?}",
                    text
                ),
            }
        }

        /// Verifies: REQ-DEP-2, decision 0200. Technique: property, over
        /// configurations drawn line by line from [`LINES`]. Oracle: the
        /// build's reading is the deps stage's and more -- what the build
        /// reads, the deps stage reads alike, and what the deps stage
        /// refuses, the build refuses too -- by that line, or by one before
        /// it that names another processor than the baseline.
        #[test]
        fn the_build_s_reading_is_the_deps_stage_s_and_more(
            drawn in proptest::collection::vec(proptest::sample::select(lines()), 0..8)
        ) {
            let text = drawn.join("\n");
            match (read(&text), keys(&text)) {
                (Ok(built), read_by_keys) => proptest::prop_assert_eq!(read_by_keys, Ok(built)),
                (Err(built), Err(refused)) => proptest::prop_assert!(
                    built == refused || matches!(built, Malformed::NotTheBaseline { .. }),
                    "{text:?}: {built:?} for {refused:?}"
                ),
                (Err(_), Ok(_)) => {}
            }
        }

        /// Verifies: REQ-DEP-2. Technique: property, over any text. Oracle:
        /// the reader answers or refuses, never panics, and a refusal names
        /// a line the text has, or the compiler it names no processor for.
        #[test]
        fn any_text_is_read_or_refused_by_a_line_it_has(text in "(?s).{0,200}") {
            if let Err(refused) = read(&text) {
                let line = match &refused {
                    Malformed::Unpassed { line, .. }
                    | Malformed::Flag { line, .. }
                    | Malformed::NotTheBaseline { line, .. }
                    | Malformed::Unlike { line, .. }
                    | Malformed::Unlinked { line, .. }
                    | Malformed::Twice(line) => Some(*line),
                    Malformed::NoProcessor { .. } => None,
                };
                proptest::prop_assert!(
                    line.is_none_or(|line| (1..=text.lines().count()).contains(&line)),
                    "{text:?}: {}",
                    atomos_error::said(&refused)
                );
            }
        }
    }
}

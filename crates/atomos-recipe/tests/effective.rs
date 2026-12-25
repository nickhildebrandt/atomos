// SPDX-License-Identifier: Apache-2.0

//! The effective switches against the records real builds wrote: each
//! build system's own record of what it took, made on a build VM by the
//! commands the recipe's plan runs (docs/build/recipes.md, "The effective
//! switches"), held to what the line's recipes and two fixture projects
//! ask. The records are the oracle: each is what its upstream wrote, kept
//! as it was written.

use atomos_recipe::checks::{Log, ran};
use atomos_recipe::effective::{Format, Refused, held};
use atomos_recipe::line;
use atomos_recipe::symbols;
use atomos_recipe::system::Build;

/// The crate's directory.
const HERE: &str = env!("CARGO_MANIFEST_DIR");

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
    line::recipes()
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

/// Each switch of `refused`, as its difference says it.
fn differences(refused: Result<atomos_recipe::effective::Effective, Refused>) -> Vec<String> {
    match refused {
        Err(Refused::Differs(differ)) => differ.iter().map(ToString::to_string).collect(),
        other => panic!("refused for its switches: {other:?}"),
    }
}

/// Requirement: OpenSSL's build took every switch its recipe asks -- what
/// it leaves out and what it keeps on purpose: TLS 1.0 and 1.1 (decision
/// 0261), MD4, DES and the legacy provider (D-20261223-0556-2), RC4
/// (D-20261223-0640) -- and the record says so (brief recipeeffective,
/// test 5; archreview-r37 R37-5). Technique: integration over the record
/// `perl configdata.pm --options` printed after `Configure` ran with the
/// plan's switches, OpenSSL 3.5.10 on a build VM. Oracle: the upstream
/// record itself.
#[test]
fn openssl_s_record_holds_every_switch_its_recipe_asks() {
    let build = line_build("openssl");
    let effective = held(&build, &record("openssl-options")).expect("taken as asked");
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
        differences(held(&build, &dropped)),
        ["enable-rc4: requested enabled, effective absent from OpenSSL's configdata.pm --options"]
    );
}

/// Requirement: util-linux's libraries' build took every switch its
/// recipe asks, each read back from the conditional, definition or
/// summary line it decides; the two options whose default is decided by
/// the build host (`check`: btrfs, libeconf) are switches (brief
/// recipeeffective, item 2 and test 5), and a switch the build ignored
/// fails (the coordinator, 2026-12-24). Technique: integration over the
/// whole `config.log` of `./configure` run with the plan's arguments and
/// environment, util-linux 2.42.4 on a build VM (atomos-build5,
/// 2026-12-24, Clang 19). Oracle: the upstream record itself.
#[test]
fn util_linux_s_config_log_holds_every_switch_its_recipe_asks() {
    let build = line_build("util-linux-libraries");
    let effective = held(&build, &record("config.log")).expect("taken as asked");
    for (entry, value) in [
        ("conditional BUILD_LIBMOUNT", "true"),
        ("conditional HAVE_BTRFS", "false"),
        ("conditional HAVE_ECONF", "false"),
        ("conditional BUILD_LIBLASTLOG2", "false"),
        ("conditional BUILD_MOUNT", "false"),
        ("conditional HAVE_CRYPTSETUP", "false"),
        ("conditional USE_LIBMOUNT_UDEV_SUPPORT", "false"),
        ("define USE_LIBMOUNT_MOUNTFD_SUPPORT", "1"),
        ("define HAVE_WIDECHAR", "1"),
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
    assert_eq!(effective.entries.get("define ENABLE_NLS"), None);
    // The build VM's host has linux/btrfs.h: left to `check`, it would have
    // built btrfs into libmount (the run's evidence). Taken so, the
    // recipe's switch refuses it.
    let decided_by_the_host =
        record("config.log").replace("HAVE_BTRFS_TRUE='#'", "HAVE_BTRFS_TRUE=''");
    assert_eq!(
        differences(held(&build, &decided_by_the_host)),
        ["--without-btrfs: requested false, effective true"]
    );
    // libcryptsetup found and taken into libmount's verity hook is refused
    // by its switch.
    let with_cryptsetup =
        record("config.log").replace("HAVE_CRYPTSETUP_TRUE='#'", "HAVE_CRYPTSETUP_TRUE=''");
    assert_eq!(
        differences(held(&build, &with_cryptsetup)),
        ["--without-cryptsetup: requested false, effective true"]
    );
    // A host without the mount API's headers would build libmount without
    // it, and the switch refuses that.
    let without_the_api =
        record("config.log").replace("#define USE_LIBMOUNT_MOUNTFD_SUPPORT 1\n", "");
    assert_eq!(
        differences(held(&build, &without_the_api)),
        ["--enable-libmount-mountfd-support: requested 1, effective not defined"]
    );
    // --without-python ignored: configure run without it on the same VM
    // found the host's Python and said so in its summary ("Python:
    // /usr/bin/python3"), which no conditional or definition records.
    let python = record("config.log").replace(
        "        Python:                    \n",
        "        Python:                    /usr/bin/python3\n",
    );
    assert_eq!(
        differences(held(&build, &python)),
        ["--without-python: requested no, effective yes"]
    );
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

/// Requirement: glibc's one configure took every switch its recipe asks,
/// each held by the definition or the output variable it names, with the
/// text config.log records of it -- and a switch the build ignored fails
/// (the review of gnupart, finding 5). Technique: integration over the
/// whole `config.log` of pass 7's configure with the plan's arguments, at
/// 21db70be on a build VM (atomos-build12, 2026-12-25), and one breaker
/// per kind of symbol. Oracle: the upstream record itself.
#[test]
fn glibc_s_config_log_holds_every_switch_its_recipe_asks() {
    let glibc = line::toolchain_recipes()
        .expect("the toolchain's recipes")
        .into_iter()
        .find(|recipe| recipe.name.as_str() == "glibc")
        .expect("glibc");
    let effective = held(&glibc.build, &record("glibc-config.log")).expect("taken as asked");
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
        ("output sysheaders", "/sysroot/usr/include"),
        ("output BUILD_CC", "clang"),
    ] {
        assert_eq!(
            effective.entries.get(entry).map(String::as_str),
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
        differences(held(&glibc.build, &weaker)),
        ["--enable-stack-protector=strong: requested 3, effective 2"]
    );
    let with_nscd = record("glibc-config.log").replace("use_nscd='no'", "use_nscd='yes'");
    assert_eq!(
        differences(held(&glibc.build, &with_nscd)),
        ["--disable-nscd: requested no, effective yes"]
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
/// the BPF framework that makes the walls hold, archreview-r29; `AppArmor`,
/// Q-576; resolved for multicast DNS alone, Q-574; PID 1's metrics,
/// D-20261223-1738) and what it leaves out -- and no option of the build is
/// the build host's: every option its record leaves `auto` is a meson
/// feature, which `-Dauto_features=disabled` disables; every run-check of
/// its configuration ran its program, and none reads the build host's
/// `/etc` (brief systemdrecipe, item 1;
/// archreview-r30 and r38 addenda). Technique: integration over the
/// records the plan's own `meson setup` wrote, systemd v263 on a build VM
/// (atomos-build11, 2026-12-24, Clang 19, meson 1.7.0); error guessing --
/// the record of a build that dropped polkit. Oracle: the upstream records
/// themselves, and meson's documented `auto_features`.
#[test]
fn systemd_s_record_holds_every_switch_and_no_option_is_the_build_host_s() {
    let build = line_build("systemd");
    let text = record("systemd/intro-buildoptions.json");
    let effective = held(&build, &text).expect("taken as asked");
    for (option, value) in [
        ("auto_features", "disabled"),
        ("polkit", "enabled"),
        ("bpf-framework", "enabled"),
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
    // Every option left `auto` is a feature -- its choices meson's three --
    // which the plan's `auto_features` disables: none is the host's.
    let options: Vec<serde_json::Value> = serde_json::from_str(&text).expect("the record");
    let feature = serde_json::json!(["enabled", "disabled", "auto"]);
    let left: Vec<&str> = options
        .iter()
        .filter(|option| option["value"] == "auto")
        .filter(|option| option["choices"] != feature)
        .filter_map(|option| option["name"].as_str())
        .collect();
    assert_eq!(left, Vec::<&str>::new());
    // A build that dropped polkit is refused.
    let dropped = text.replacen(
        "\"name\": \"polkit\",\n    \"value\": \"enabled\"",
        "\"name\": \"polkit\",\n    \"value\": \"disabled\"",
        1,
    );
    assert_ne!(dropped, text, "the record names polkit as meson writes it");
    assert_eq!(
        differences(held(&build, &dropped)),
        ["-Dpolkit=enabled: requested enabled, effective disabled"]
    );
    // Every run-check of its configuration ran its program.
    let log = record("systemd/meson-log.txt");
    ran(Log::Meson, &log).expect("every run-check ran");
    // No command of its configuration reads the build host's /etc: an
    // option left at its default there (the system-account range read
    // /etc/login.defs) would make the build the host's.
    let host: Vec<&str> = log
        .lines()
        .filter(|line| line.starts_with("Running command:") && line.contains(" /etc/"))
        .collect();
    assert_eq!(host, Vec::<&str>::new());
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
/// and goes on, the host deciding).
#[test]
fn a_meson_record_holds_the_switches_and_no_auto_feature_is_the_host_s() {
    let reason = "      verified_in: [meson.options:1]\n      reason: {row: M24.2}\n";
    let asked = build(&format!(
        "meson:\n  switches:\n    - enable: present\n{reason}    - set: strict\n      value: \
         \"true\"\n{reason}    - set: level\n      value: high\n{reason}    - set: count\n      \
         value: \"7\"\n{reason}    - set: names\n      value: x,y\n{reason}"
    ));
    let effective = held(&asked, &record("intro-buildoptions.json")).expect("taken as asked");
    assert_eq!(
        effective.entries.get("auto_features").map(String::as_str),
        Some("disabled")
    );
    assert_eq!(
        effective.entries.get("absent").map(String::as_str),
        Some("auto")
    );
    let enabled = build(&format!(
        "meson:\n  switches:\n    - enable: absent\n{reason}"
    ));
    assert_eq!(
        differences(held(&enabled, &record("intro-buildoptions.json"))),
        ["-Dabsent=enabled: requested enabled, effective auto"]
    );
}

/// Requirement: a `CMake` build's cache holds every switch with its value,
/// a variable the project never declared is no option of it, and an option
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
/// as built: OFF").
#[test]
fn a_cmake_cache_holds_the_switches_the_project_declares() {
    let reason = "      verified_in: [CMakeLists.txt:6]\n      reason: {row: M24.2}\n";
    let asked = build(&format!(
        "cmake:\n  switches:\n    - enable: EFFECTIVE_SHARED\n{reason}    - set: \
         EFFECTIVE_LEVEL\n      value: high\n{reason}"
    ));
    held(&asked, &record("CMakeCache.txt")).expect("taken as asked");
    let undeclared = build(&format!(
        "cmake:\n  switches:\n    - enable: EFFECTIVE_UNDECLARED\n{reason}"
    ));
    assert_eq!(
        differences(held(&undeclared, &record("CMakeCache.txt"))),
        ["-DEFFECTIVE_UNDECLARED=ON: requested ON, effective absent from CMake's CMakeCache.txt"]
    );
    let dependent = build(&format!(
        "cmake:\n  switches:\n    - enable: EFFECTIVE_DEPENDENT\n{reason}"
    ));
    assert_eq!(
        differences(held(&dependent, &record("CMakeCache.txt"))),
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
    let effective = held(&build, &record("cargo-tree")).expect("taken as asked");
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
        differences(held(&without_defaults.build, &record("cargo-tree"))),
        ["--no-default-features: requested not enabled, effective enabled"]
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
    let effective = held(&build, &record("go-build-information")).expect("taken as asked");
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
        differences(held(&with_selinux.build, &record("go-build-information"))),
        ["selinux: requested enabled, effective not enabled"]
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
    let effective = held(&build, &record).expect("taken as asked");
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
        differences(held(&build, &moved)),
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
        differences(held(&build, &forked)),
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
        "kernel:\n  switches:\n    - enable: DEBUG_INFO_BTF\n{reason}    - disable: MODULES\n{reason}"
    ));
    assert_eq!(
        differences(held(&kernel, &record("effective.config"))),
        [
            "CONFIG_DEBUG_INFO_BTF=y: requested CONFIG_DEBUG_INFO_BTF=y, effective # \
          CONFIG_DEBUG_INFO_BTF is not set"
        ]
    );
    let taken = build(&format!(
        "kernel:\n  switches:\n    - disable: MODULES\n{reason}"
    ));
    let effective = held(&taken, &record("effective.config")).expect("taken as asked");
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
        hex::encode(atomos_recipe::value::Sha256::of(text.as_bytes()).bytes()),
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
            "read_go_build_information",
            "go-build-information",
            Format::Go,
        ),
    ] {
        let text = record(file);
        format
            .read(&text)
            .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)));
        let seed = corpus.join(target).join(file);
        if atomos_testkit::golden::Mode::asked().blesses() {
            std::fs::create_dir_all(corpus.join(target)).expect("the corpus");
            std::fs::write(&seed, &text).expect("written");
        }
        let kept = std::fs::read_to_string(&seed)
            .unwrap_or_else(|_| panic!("{}: ATOMOS_BLESS=1 writes it", seed.display()));
        assert!(kept == text, "{} is not its fixture", seed.display());
    }
    // The symbols of a Go program, which the strings its link sets are
    // held to.
    let text = record("go-symbols");
    symbols::read(&text)
        .unwrap_or_else(|error| panic!("go-symbols: {}", atomos_error::said(&error)));
    let seed = corpus.join("read_go_symbols/go-symbols");
    if std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1") {
        std::fs::create_dir_all(corpus.join("read_go_symbols")).expect("the corpus");
        std::fs::write(&seed, &text).expect("written");
    }
    let kept = std::fs::read_to_string(&seed)
        .unwrap_or_else(|_| panic!("{}: ATOMOS_BLESS=1 writes it", seed.display()));
    assert!(kept == text, "{} is not its fixture", seed.display());
    // The run-checks' log of meson, which no record target reads.
    let text = record("runcheck/meson-log.txt");
    Log::Meson
        .read(&text)
        .unwrap_or_else(|error| panic!("meson-log.txt: {}", atomos_error::said(&error)));
    let seed = corpus.join("read_meson_log/meson-log.txt");
    if atomos_testkit::golden::Mode::asked().blesses() {
        std::fs::create_dir_all(corpus.join("read_meson_log")).expect("the corpus");
        std::fs::write(&seed, &text).expect("written");
    }
    let kept = std::fs::read_to_string(&seed)
        .unwrap_or_else(|_| panic!("{}: ATOMOS_BLESS=1 writes it", seed.display()));
    assert!(kept == text, "{} is not its fixture", seed.display());
}

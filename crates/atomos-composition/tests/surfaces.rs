// SPDX-License-Identifier: Apache-2.0

//! The directories the kernel is set by at boot, read as their readers
//! read them (roadmap M3.164): each reader's grammar, line by line, against
//! its manual and its source; which files take effect and in which order;
//! what takes effect of a key set twice; the realisers' own files read back
//! as what was declared; and the claims judged as decision 0276 says.

#[path = "common/instance.rs"]
mod instance;
#[path = "common/valid.rs"]
mod valid;

use atomos_composition::realise::{Body as Written, Nothing, Patch};
use atomos_composition::realisers::Realisers;
use atomos_composition::resource::{KernelModule, Setting, Sysctl};
use atomos_composition::surfaces::{
    self, Assignment, BLOCKED, Body, Command, Found, IN_ITS_PLACE, LOADED, Said,
};
use atomos_composition::{Claim, Liveness, Outcome, Party, Resource, judge};
use atomos_objects::{Aspect, Core, KernelDirectory, Line, ModuleName, Object, SysctlKey};
use proptest::prelude::{Just, Strategy, prop, prop_assert_eq, prop_oneof, proptest};

use instance::instance;
use valid::valid;

/// The key `text` spells.
fn sysctl_key(text: &str) -> SysctlKey {
    valid(SysctlKey::read, text)
}

/// The module `text` names.
fn module_name(text: &str) -> ModuleName {
    valid(ModuleName::read, text)
}

/// What the file at `path` of `directory` says, or a panic naming why not.
fn lines_said(directory: KernelDirectory, path: &str, text: &str) -> Vec<Said> {
    surfaces::read(directory, path, text.as_bytes())
        .unwrap_or_else(|unread| panic!("{path}: {}", atomos_error::said(&unread)))
}

/// Verifies: REQ-RESOURCE-68. Technique: partition -- an empty line, the
/// two comments, an assignment with and without blanks, a key in the
/// path's spelling, a glob, a failure ignored, a key kept out of every
/// glob. Oracle: sysctl.d(5) and systemd 263's `parse_file`.
#[test]
fn a_sysctl_d_file_is_read_as_systemd_sysctl_reads_it() {
    let read = surfaces::sysctl(
        "\n# a comment\n; another\n  kernel.sysrq=0  \nnet/ipv4/conf/eth0.1/forwarding = 1\n\
         net.ipv4.conf.*.rp_filter = 0\n- fs.suid_dumpable = 2\n-net.ipv4.conf.lo.rp_filter\n\
         kernel.domainname =\n",
    )
    .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)));
    let assignment = |number, text: &str, value: Option<&str>, failure_ignored| Assignment {
        number,
        key: sysctl_key(text),
        value: value.map(str::to_owned),
        failure_ignored,
    };
    assert_eq!(
        read,
        vec![
            assignment(4, "kernel.sysrq", Some("0"), false),
            assignment(5, "net.ipv4.conf.eth0/1.forwarding", Some("1"), false),
            assignment(6, "net.ipv4.conf.*.rp_filter", Some("0"), false),
            assignment(7, "fs.suid_dumpable", Some("2"), true),
            assignment(8, "net.ipv4.conf.lo.rp_filter", None, true),
            assignment(9, "kernel.domainname", Some(""), false),
        ]
    );
}

/// Verifies: REQ-RESOURCE-68. Technique: partition -- lines a carriage
/// return or a NUL ends, in `sysctl.d` and `modules-load.d`. Oracle:
/// systemd 263's `read_line_full`, which both readers read a line with.
#[test]
fn a_carriage_return_or_a_nul_ends_a_line_of_systemd_s() {
    let read = surfaces::sysctl("kernel.sysrq = 0\rfs.suid_dumpable = 0\0vm.swappiness=1\r\n")
        .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)));
    assert_eq!(
        read.into_iter()
            .map(|assignment| (assignment.number, assignment.value))
            .collect::<Vec<_>>(),
        vec![
            (1, Some("0".to_owned())),
            (2, Some("0".to_owned())),
            (3, Some("1".to_owned()))
        ]
    );
    assert_eq!(
        surfaces::modules_load("zfs\rspl\0")
            .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread))),
        vec![(1, module_name("zfs")), (2, module_name("spl"))]
    );
}

/// Verifies: REQ-RESOURCE-68. Technique: partition -- the lines
/// `systemd-sysctl` passes over, and keys atomos cannot spell. Oracle:
/// sysctl.d(5) ("Line is not an assignment") and [`SysctlKey`]'s grammar.
#[test]
fn a_sysctl_d_line_nobody_can_say_the_meaning_of_is_refused_naming_it() {
    for (text, number, misspelt) in [
        ("kernel.sysrq\n", 1, false),
        ("# fine\nkernel.sysrq 0\n", 2, false),
        ("net.ipv4.conf.eth?.rp_filter = 1\n", 1, true),
        ("= 1\n", 1, true),
        ("-\n", 1, true),
    ] {
        let unread = surfaces::sysctl(text).expect_err(text);
        assert_eq!(unread.number, number, "{text}");
        assert!(text.contains(&unread.line), "{text}: {}", unread.line);
        assert_eq!(unread.spelling.is_some(), misspelt, "{text}");
    }
}

/// Verifies: REQ-RESOURCE-68. Technique: partition -- a name, a name with
/// `-`, blanks, the two comments, an empty line; a name nobody spells.
/// Oracle: modules-load.d(5) and systemd 263's `apply_file`; the kernel's
/// own spelling of a module's name (`-` read as `_`).
#[test]
fn a_modules_load_d_file_names_one_module_a_line() {
    assert_eq!(
        surfaces::modules_load("# zfs\n\n zfs \n;x\nnf-conntrack\n")
            .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread))),
        vec![(3, module_name("zfs")), (5, module_name("nf_conntrack"))]
    );
    let unread = surfaces::modules_load("zfs\nzfs spl\n").expect_err("two words");
    assert_eq!((unread.number, unread.line.as_str()), (2, "zfs spl"));
    assert_eq!(
        unread.spelling.map(|error| error.what),
        Some("kernel module name")
    );
}

/// Verifies: REQ-RESOURCE-68. Technique: partition -- each of kmod's
/// commands, a joined line, a comment. Oracle: modprobe.d(5) and kmod
/// 34's `kmod_config_parse`.
#[test]
fn a_modprobe_d_file_is_read_as_kmod_reads_it() {
    let read = surfaces::modprobe(
        "# options\nalias pci:v00008086d* e1000e\nblacklist pcspkr\n\
         options bonding  max_bonds=0 \\\n  miimon=100\ninstall dccp /bin/false\n\
         remove zfs /sbin/zfs-unload --all\nsoftdep vfat pre: ccm post: nls_utf8\n\
         weakdep i915 drm_buddy ttm\n",
    )
    .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)));
    let commands: Vec<(usize, Command)> = read
        .into_iter()
        .map(|line| (line.number, line.command))
        .collect();
    assert_eq!(commands.len(), 7);
    assert_eq!(
        commands[0],
        (
            2,
            Command::Alias {
                name: "pci:v00008086d*".to_owned(),
                module: module_name("e1000e"),
            }
        )
    );
    assert_eq!(commands[1], (3, Command::Blacklist(module_name("pcspkr"))));
    assert_eq!(
        commands[2],
        (
            4,
            Command::Options {
                module: module_name("bonding"),
                options: "max_bonds=0   miimon=100".to_owned(),
            }
        )
    );
    assert_eq!(
        commands[3],
        (
            6,
            Command::Install {
                module: module_name("dccp"),
                command: "/bin/false".to_owned(),
            }
        )
    );
    assert_eq!(
        commands[4],
        (
            7,
            Command::Remove {
                module: module_name("zfs"),
                command: "/sbin/zfs-unload --all".to_owned(),
            }
        )
    );
    match &commands[5] {
        (8, Command::Softdep { module, placement }) => {
            assert_eq!(module, "vfat");
            assert_eq!(placement.pre, vec!["ccm".to_owned()]);
            assert_eq!(placement.post, vec!["nls_utf8".to_owned()]);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        commands[6],
        (
            9,
            Command::Weakdep {
                module: "i915".to_owned(),
                names: vec!["drm_buddy".to_owned(), "ttm".to_owned()],
            }
        )
    );
}

/// Verifies: REQ-RESOURCE-68. Technique: partition -- each line kmod
/// passes over as bad, and a module's name nobody spells. Oracle: kmod
/// 34's `kmod_config_parse` ("ignoring bad line"; `include` and `config`
/// "not parsed anymore"; `underscores` refusing a set that does not close).
#[test]
fn a_modprobe_d_line_kmod_passes_over_is_refused_naming_it() {
    for text in [
        "  # a comment that does not start its line",
        "options zfs",
        "install zfs",
        "alias pci:v[0-9 e1000e",
        "alias pci:v0] e1000e",
        "softdep vfat",
        "weakdep i915  ",
        "softdep vf]at pre: ccm",
        "alias pci:*",
        "alias",
        "softdep",
        "weakdep",
        "blacklist",
        "options",
        "install",
        "remove",
        "include /etc/other.conf",
        "config x",
        "frobnicate zfs",
        "options zf*s x=1",
    ] {
        let unread = surfaces::modprobe(text).expect_err(text);
        assert_eq!((unread.number, unread.line.as_str()), (1, text));
        assert_eq!(unread.spelling.is_some(), text.contains("zf*s"), "{text}");
    }
}

/// Verifies: REQ-RESOURCE-68. Technique: partition -- blanks before a
/// command, a line of blanks alone, an `install` whose command is blanks
/// alone, an `alias` with a `-` in its pattern. Oracle: kmod 34's
/// `kmod_config_parse` (its words taken by `strtok_r`, which passes over
/// the blanks before the first; the rest after the module taken whole,
/// blanks and all, and run through `/bin/sh -c`, which runs nothing) and
/// `underscores` (each `-` outside a set an `_`).
#[test]
fn blanks_before_a_command_are_passed_over_as_kmod_passes_them() {
    let read = surfaces::modprobe(
        "  \toptions zfs zfs_arc_max=1\n \t\ninstall zfs   \nalias crypto-crc[a-]* crc32c\n",
    )
    .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)));
    let commands: Vec<(usize, Command)> = read
        .into_iter()
        .map(|line| (line.number, line.command))
        .collect();
    assert_eq!(
        commands,
        vec![
            (
                1,
                Command::Options {
                    module: module_name("zfs"),
                    options: "zfs_arc_max=1".to_owned(),
                }
            ),
            (
                3,
                Command::Install {
                    module: module_name("zfs"),
                    command: String::new(),
                }
            ),
            (
                4,
                Command::Alias {
                    name: "crypto_crc[a-]*".to_owned(),
                    module: module_name("crc32c"),
                }
            ),
        ]
    );
    assert_eq!(
        lines_said(
            KernelDirectory::Modprobe,
            "/etc/modprobe.d/x.conf",
            "install zfs   \ninstall spl true\n",
        )
        .into_iter()
        .map(|said| said.value)
        .collect::<Vec<_>>(),
        vec![Some(BLOCKED.to_owned()), Some(BLOCKED.to_owned())]
    );
}

/// Verifies: REQ-RESOURCE-68. Technique: boundary -- a text that is no
/// UTF-8 on its third line. Oracle: the readers read text alone.
#[test]
fn a_file_that_is_no_text_is_refused_at_its_line() {
    let unread = surfaces::read(
        KernelDirectory::Sysctl,
        "/etc/sysctl.d/x.conf",
        b"a=1\nb=2\n\xff",
    )
    .expect_err("no UTF-8");
    assert_eq!(unread.number, 3);
}

/// The files of the image `tree` holds as a reader looks for them.
fn found<'a>(tree: &'a [(&'a str, Option<&'a str>)]) -> Vec<Found<'a>> {
    tree.iter()
        .map(|(path, text)| Found {
            path,
            body: text.map_or(Body::Masked, |text| Body::Text(text.as_bytes())),
        })
        .collect()
}

/// Verifies: REQ-RESOURCE-69. Technique: partition -- one name in `/etc`
/// and `/usr/lib`, a masked name, a file that is no `.conf`, a hidden one,
/// a file below a subdirectory, a file outside every searched directory or
/// in none, names in each directory interleaved; kmod's `.alias` files.
/// Oracle: sysctl.d(5), "Configuration Directories and Precedence"; kmod
/// 34's `conf_files_filter_out`.
#[test]
fn the_first_directory_s_file_of_a_name_is_applied_and_every_name_in_byte_order() {
    let tree = [
        ("/usr/lib/sysctl.d/50-default.conf", Some("a")),
        ("/etc/sysctl.d/50-default.conf", Some("b")),
        ("/usr/lib/sysctl.d/99-late.conf", Some("c")),
        ("/etc/sysctl.d/30-masked.conf", None),
        ("/usr/lib/sysctl.d/30-masked.conf", Some("d")),
        ("/usr/lib/sysctl.d/README", Some("e")),
        ("/usr/lib/sysctl.d/sub/10-deep.conf", Some("f")),
        ("/srv/sysctl.d/10-elsewhere.conf", Some("g")),
        ("usr/local/lib/sysctl.d/60-local.conf", Some("h")),
        ("/etc/sysctl.d/90-atomos.conf", Some("i")),
        ("/lib/sysctl.d/90-atomos.conf", Some("j")),
        ("/lib/sysctl.d/A-upper.conf", Some("k")),
        ("10-nowhere.conf", Some("l")),
        ("/etc/sysctl.d/.hidden.conf", Some("m")),
        ("/etc/sysctl.d/10-kmod.alias", Some("n")),
    ];
    let applied: Vec<(&str, &[u8])> = surfaces::applied(KernelDirectory::Sysctl, found(&tree));
    assert_eq!(
        applied,
        vec![
            ("/etc/sysctl.d/50-default.conf", b"b".as_slice()),
            ("usr/local/lib/sysctl.d/60-local.conf", b"h".as_slice()),
            ("/etc/sysctl.d/90-atomos.conf", b"i".as_slice()),
            ("/usr/lib/sysctl.d/99-late.conf", b"c".as_slice()),
            ("/lib/sysctl.d/A-upper.conf", b"k".as_slice()),
        ]
    );
    // Another directory's reader finds none of them.
    assert_eq!(
        surfaces::applied(KernelDirectory::Modprobe, found(&tree)),
        Vec::new()
    );
    // kmod reads a file of aliases too, and passes over a hidden one.
    let kmod = [
        ("/usr/lib/modprobe.d/aliases.alias", Some("a")),
        ("/etc/modprobe.d/.x.alias", Some("b")),
        ("/etc/modprobe.d/zfs.conf", Some("c")),
        ("/etc/modprobe.d/zfs.conf~", Some("d")),
    ];
    assert_eq!(
        surfaces::applied(KernelDirectory::Modprobe, found(&kmod)),
        vec![
            ("/usr/lib/modprobe.d/aliases.alias", b"a".as_slice()),
            ("/etc/modprobe.d/zfs.conf", b"c".as_slice()),
        ]
    );
}

/// Verifies: REQ-RESOURCE-69. Technique: partition -- a key set in three
/// files, the last of equal value to the first; a key set twice in one
/// file; a glob and a key it includes; a module loaded in two files.
/// Oracle: sysctl.d(5) (a later assignment of a key replaces an earlier
/// one) and modules-load.d(5) (every name loaded).
#[test]
fn of_a_key_s_assignments_only_the_last_applied_takes_effect() {
    let mut lines = lines_said(
        KernelDirectory::Sysctl,
        "/usr/lib/sysctl.d/10-a.conf",
        "kernel.sysrq = 1\nnet.ipv4.conf.*.rp_filter = 2\n",
    );
    lines.extend(lines_said(
        KernelDirectory::Sysctl,
        "/etc/sysctl.d/50-b.conf",
        "kernel.sysrq = 0\nkernel.sysrq = 4\nnet.ipv4.conf.all.rp_filter = 0\n",
    ));
    lines.extend(lines_said(
        KernelDirectory::Sysctl,
        "/etc/sysctl.d/90-c.conf",
        "kernel.sysrq = 1\n",
    ));
    let last: Vec<(String, usize)> = surfaces::last_words(lines)
        .into_iter()
        .map(|said| (said.path, said.number))
        .collect();
    assert_eq!(
        last,
        vec![
            ("/usr/lib/sysctl.d/10-a.conf".to_owned(), 2),
            ("/etc/sysctl.d/50-b.conf".to_owned(), 3),
            ("/etc/sysctl.d/90-c.conf".to_owned(), 1),
        ]
    );
    let mut modules = lines_said(KernelDirectory::ModulesLoad, "/a.conf", "zfs\n");
    modules.extend(lines_said(KernelDirectory::ModulesLoad, "/b.conf", "zfs\n"));
    assert_eq!(surfaces::last_words(modules.clone()), modules);
}

/// Verifies: REQ-RESOURCE-68. Technique: partition -- each line that
/// claims and each that does not. Oracle: the module's table of claims
/// (modprobe.d(5): `install` runs its command in the module's place,
/// `alias` loads the module on request; systemd 263's
/// `module_load_and_warn`: `blacklist` keeps the module from loading at
/// boot).
#[test]
fn each_line_claims_its_object_with_its_value_and_liveness() {
    let lines = lines_said(
        KernelDirectory::Modprobe,
        "/usr/lib/modprobe.d/x.conf",
        "install dccp /bin/false\ninstall sctp /usr/bin/true\n\
         install zfs /sbin/modprobe --ignore-install zfs\nalias char-major-10-* tun\n\
         options zfs zfs_arc_max=1\nblacklist pcspkr\nremove zfs /bin/true\n\
         softdep vfat pre: ccm\nweakdep i915 ttm\n",
    );
    let presence = |name| Object::KernelModule {
        name: module_name(name),
        aspect: Aspect::Presence,
    };
    let got: Vec<(Object, Option<String>, Liveness)> = lines
        .into_iter()
        .map(|said| {
            assert_eq!(said.rank, None, "a module's line is no order's");
            (said.object, said.value, said.liveness)
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (
                presence("dccp"),
                Some(BLOCKED.to_owned()),
                Liveness::Activatable
            ),
            (
                presence("sctp"),
                Some(BLOCKED.to_owned()),
                Liveness::Activatable
            ),
            (
                presence("zfs"),
                Some("install /sbin/modprobe --ignore-install zfs".to_owned()),
                Liveness::Activatable
            ),
            (
                presence("tun"),
                Some(LOADED.to_owned()),
                Liveness::Activatable
            ),
            (
                Object::KernelModule {
                    name: module_name("zfs"),
                    aspect: Aspect::Options,
                },
                Some("zfs_arc_max=1".to_owned()),
                Liveness::AtBoot
            ),
            (
                presence("pcspkr"),
                Some(BLOCKED.to_owned()),
                Liveness::AtBoot
            ),
        ]
    );
    let parameters = lines_said(
        KernelDirectory::Sysctl,
        "/etc/sysctl.d/90-atomos.conf",
        "kernel.sysrq = 0\n-net.ipv4.conf.lo.rp_filter\n",
    );
    assert_eq!(parameters[0].rank.as_deref(), Some("90-atomos.conf"));
    assert_eq!(parameters[0].liveness, Liveness::AtBoot);
    // Each claims as it says: valued where it sets a value, ranked where
    // its file is an order's.
    let claimed: Vec<(Option<String>, Option<String>)> = parameters
        .iter()
        .chain(&lines_said(
            KernelDirectory::ModulesLoad,
            "/etc/modules-load.d/zfs.conf",
            "zfs\n",
        ))
        .map(|said| {
            let claimed = said.claimed((), Party::Person);
            assert_eq!(claimed.claim, Claim::Exclusive(said.object.clone()));
            (claimed.value, claimed.rank)
        })
        .collect();
    assert_eq!(
        claimed,
        vec![
            (Some("0".to_owned()), Some("90-atomos.conf".to_owned())),
            (None, Some("90-atomos.conf".to_owned())),
            (Some(LOADED.to_owned()), None),
        ]
    );
}

/// Verifies: REQ-RESOURCE-68. Technique: partition -- an alias of a loaded
/// module's own name, a pattern that covers it, one with `-` for `_`, one
/// that covers none, a pattern that covers every name, a line of another
/// command; an alias of a name to itself in one file beside a pattern
/// over it in another; a text that is no UTF-8. Oracle: libkmod's `kmod_module_new_from_lookup` (the
/// configuration's aliases looked up before the modules, every module they
/// lead to loaded), `fnmatch(3)` and kmod's `alias_normalize`.
#[test]
fn an_alias_that_covers_a_loaded_module_s_name_loads_another_in_its_place() {
    let loaded: std::collections::BTreeSet<ModuleName> =
        [module_name("zfs"), module_name("nf_conntrack")].into();
    let presence = |name| Object::KernelModule {
        name: module_name(name),
        aspect: Aspect::Presence,
    };
    let diverted = |text: &[u8]| {
        surfaces::diverted("/usr/lib/modprobe.d/x.conf", text, &loaded)
            .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)))
            .into_iter()
            .map(|said| {
                assert_eq!(said.liveness, Liveness::AtBoot);
                (said.number, said.object, said.value)
            })
            .collect::<Vec<_>>()
    };
    let instead = |module: &str| Some(format!("{module} {IN_ITS_PLACE}"));
    assert_eq!(
        diverted(
            b"alias zfs spl\nalias nf-conn* nf_tables\nalias z?x spl\nalias * dummy\n\
              options zfs zfs_arc_max=1\n"
        ),
        vec![
            (1, presence("zfs"), instead("spl")),
            (2, presence("nf_conntrack"), instead("nf_tables")),
            (4, presence("nf_conntrack"), instead("dummy")),
            (4, presence("zfs"), instead("dummy")),
        ]
    );
    // zfs led to itself in one file loads beside what another file's
    // pattern leads it to.
    let kept = surfaces::led_to_themselves(b"alias zfs zfs\nalias z?x spl\n", &loaded)
        .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)));
    assert_eq!(kept, [module_name("zfs")].into());
    let rest: std::collections::BTreeSet<ModuleName> = loaded.difference(&kept).cloned().collect();
    assert_eq!(
        surfaces::diverted("/usr/lib/modprobe.d/y.conf", b"alias z* spl\n", &rest)
            .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread))),
        Vec::new(),
        "zfs loads beside spl"
    );
    assert!(surfaces::led_to_themselves(b"\xff", &loaded).is_err());
    assert!(surfaces::diverted("/x.conf", b"\xff", &loaded).is_err());
}

/// The findings over `files` -- each a path, its holder's party and its
/// text of `sysctl.d` --, applied in the order of their names: atomos's
/// every line, which is what it declares, and the person's that takes
/// effect, each held by its file.
fn sysctl_findings(files: &[(&str, Party, &str)]) -> Vec<atomos_composition::Finding<String>> {
    let found: Vec<Found<'_>> = files
        .iter()
        .map(|(path, _, text)| Found {
            path,
            body: Body::Text(text.as_bytes()),
        })
        .collect();
    let lines: Vec<Said> = surfaces::applied(KernelDirectory::Sysctl, found)
        .into_iter()
        .flat_map(|(path, text)| {
            surfaces::read(KernelDirectory::Sysctl, path, text)
                .unwrap_or_else(|unread| panic!("{path}: {}", atomos_error::said(&unread)))
        })
        .collect();
    let effective = surfaces::last_words(lines.clone());
    let party = |said: &Said| {
        files
            .iter()
            .find(|(path, _, _)| *path == said.path)
            .map_or(Party::Atomos, |(_, party, _)| *party)
    };
    let claims: Vec<_> = lines
        .iter()
        .filter(|said| party(said) == Party::Atomos || effective.contains(said))
        .map(|said| said.claimed(said.path.clone(), party(said)))
        .collect();
    judge(&claims, &Core::atomos())
}

/// Verifies: REQ-RESOURCE-69. Technique: partition -- the research's
/// measured case (corekeeper's `fs.suid_dumpable = 2` in a file that sorts
/// after atomos's), the same file sorting before, and an equal value.
/// Oracle: the conflictdetect lab's S2 (a later file's value is the
/// effective one), decision 0276 point 2 (judged on the effective value;
/// an equal value shared).
#[test]
fn a_later_file_s_value_displaces_atomos_s_and_an_equal_one_is_shared() {
    let atomos = (
        "/etc/sysctl.d/90-atomos.conf",
        Party::Atomos,
        "fs.suid_dumpable = 0\n",
    );
    let findings = sysctl_findings(&[
        atomos,
        (
            "/usr/lib/sysctl.d/corekeeper.conf",
            Party::Person,
            "fs.suid_dumpable = 2\n",
        ),
    ]);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].outcome, Outcome::Displacement);
    assert_eq!(findings[0].subject, "/etc/sysctl.d/90-atomos.conf");
    assert_eq!(findings[0].subject_party, Party::Atomos);
    // Before atomos's, its line is replaced and claims nothing.
    assert_eq!(
        sysctl_findings(&[
            atomos,
            (
                "/usr/lib/sysctl.d/10-corekeeper.conf",
                Party::Person,
                "fs.suid_dumpable = 2\n"
            ),
        ]),
        Vec::new()
    );
    assert_eq!(
        sysctl_findings(&[
            atomos,
            (
                "/usr/lib/sysctl.d/corekeeper.conf",
                Party::Person,
                "fs.suid_dumpable = 0\n"
            ),
        ]),
        Vec::new()
    );
}

/// The realisation of `resources` of `kind` for the instance `name`.
fn realisation(
    kind: atomos_composition::ResourceKind,
    name: &str,
    resources: &[Resource],
) -> Patch {
    Realisers::built()
        .realise_set(&instance(name), kind, resources, &mut Nothing)
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)))
        .patch
}

/// A kernel parameter's key: a few components of letters, a glob among
/// them now and then.
fn keys() -> impl Strategy<Value = SysctlKey> {
    prop::collection::vec(
        prop_oneof![4 => "[a-z][a-z_]{0,6}", 1 => Just("*".to_owned())],
        2..4,
    )
    .prop_map(|components| sysctl_key(&components.join(".")))
}

/// A value: a word or a few, as the kernel's parameters take them.
fn parameter_values() -> impl Strategy<Value = Line> {
    "[0-9a-z|/]{1,5}( [0-9]{1,3}){0,3}".prop_map(|text| valid(Line::read, &text))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-RESOURCE-68. Technique: property -- a round trip
    /// through the realisers. Oracle: invariant (what the realisers write
    /// for the parameters an instance declares reads back as exactly those
    /// parameters, each at every boot and ranked by the file's name;
    /// decision 0275, a realisation is what was declared).
    #[test]
    fn the_parameters_the_realisers_write_read_back_as_declared(
        declared in prop::collection::btree_map(keys(), parameter_values(), 1..8),
    ) {
        let resources: Vec<Resource> = declared
            .iter()
            .map(|(key, value)| Resource::Sysctl(Sysctl { key: key.clone(), value: value.clone() }))
            .collect();
        let patch = realisation(atomos_composition::ResourceKind::Sysctl, "90-atomos", &resources);
        let mut read = Vec::new();
        for (path, entry) in patch.entries() {
            let Written::File(bytes) = &entry.body else { panic!("{path}: no file") };
            read.extend(surfaces::read(KernelDirectory::Sysctl, path.text(), bytes)
                .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread))));
        }
        let got: Vec<(Object, Option<String>, Option<String>)> = read
            .into_iter()
            .map(|said| (said.object, said.value, said.rank))
            .collect();
        let wanted: Vec<(Object, Option<String>, Option<String>)> = declared
            .into_iter()
            .map(|(key, value)| {
                (Object::Sysctl(key), Some(value.text().to_owned()), Some("90-atomos.conf".to_owned()))
            })
            .collect();
        prop_assert_eq!(got, wanted);
    }

    /// Verifies: REQ-RESOURCE-68. Technique: property -- a round trip
    /// through the realisers. Oracle: invariant (the modules an instance
    /// loads and the options it gives read back as declared; decision
    /// 0275).
    #[test]
    fn the_modules_settings_the_realisers_write_read_back_as_declared(
        loaded in prop::collection::btree_set("[a-z][a-z0-9_]{0,8}", 0..4),
        options in prop::collection::btree_map("[a-z][a-z0-9_]{0,8}", "[a-z]{1,6}=[0-9]{1,3}", 0..4),
    ) {
        let resources: Vec<Resource> = loaded
            .iter()
            .map(|name| Resource::KernelModule(KernelModule { name: module_name(name), setting: Setting::Load }))
            .chain(options.iter().map(|(name, options)| {
                Resource::KernelModule(KernelModule {
                    name: module_name(name),
                    setting: Setting::Options(valid(Line::read, options)),
                })
            }))
            .collect();
        let patch = realisation(atomos_composition::ResourceKind::KernelModule, "atomos-x", &resources);
        let mut got = Vec::new();
        for (path, entry) in patch.entries() {
            let Written::File(bytes) = &entry.body else { panic!("{path}: no file") };
            let directory = KernelDirectory::holding(path.text())
                .unwrap_or_else(|| panic!("{path}: in no directory"));
            got.extend(surfaces::read(directory, path.text(), bytes)
                .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)))
                .into_iter()
                .map(|said| (said.object, said.value)));
        }
        got.sort();
        let mut wanted: Vec<(Object, Option<String>)> = loaded
            .iter()
            .map(|name| {
                (Object::KernelModule { name: module_name(name), aspect: Aspect::Presence }, Some(LOADED.to_owned()))
            })
            .chain(options.iter().map(|(name, options)| {
                (Object::KernelModule { name: module_name(name), aspect: Aspect::Options }, Some(options.clone()))
            }))
            .collect();
        wanted.sort();
        prop_assert_eq!(got, wanted);
    }

    /// Verifies: REQ-RESOURCE-69. Technique: metamorphic -- the files handed
    /// in any order. Oracle: invariant (what a reader applies depends on
    /// the tree, not on the order it was listed in).
    #[test]
    fn what_is_applied_is_independent_of_the_order_found(
        files in prop::collection::btree_map(
            (prop::sample::select(KernelDirectory::Sysctl.searched().to_vec()), "[0-9a-c]{1,2}\\.conf"),
            prop::option::of("[a-z]{1,3}"),
            0..10,
        ),
        seed in 0_u64..1000,
    ) {
        let tree: Vec<(String, Option<String>)> = files
            .into_iter()
            .map(|((directory, name), text)| (format!("{directory}/{name}"), text))
            .collect();
        let listed: Vec<(&str, Option<&str>)> =
            tree.iter().map(|(path, text)| (path.as_str(), text.as_deref())).collect();
        let mut shuffled = listed.clone();
        let length = shuffled.len().max(1);
        shuffled.rotate_left(usize::try_from(seed).unwrap_or(0) % length);
        shuffled.reverse();
        prop_assert_eq!(
            surfaces::applied(KernelDirectory::Sysctl, found(&listed)),
            surfaces::applied(KernelDirectory::Sysctl, found(&shuffled))
        );
    }
}

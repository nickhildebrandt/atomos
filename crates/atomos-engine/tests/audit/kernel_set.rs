// SPDX-License-Identifier: Apache-2.0

//! The rule over what sets the kernel at boot, over a finished tree
//! (`atomos_engine::kernel_set`, decision 0276 points 2 and 6; roadmap
//! M3.164): each case on a tree seeded as the package manager lays one,
//! each file by the module whose step wrote it as the run's record says.

use std::collections::BTreeMap;

use atomos_composition::Outcome;
use atomos_config::expectations::PtraceScope;
use atomos_engine::audit::Carries;
use atomos_engine::kernel_set::{
    Asks, Inert, Judged, Setter, judged, the_kernel_is_set_as_declared,
};
use atomos_objects::ModuleName;

use super::kernel_tree;

/// The file the hardening module writes the parameters atomos holds in.
const HARDENING: &str = "/etc/sysctl.d/90-atomos.conf";

/// What a finding is, by value: its outcome, the holder it befalls, the
/// other, and each pair of objects at which they meet.
type Met = (Outcome, Setter, Setter, Vec<String>);

/// Of each of `modules` -- a path and the module beside it -- the path
/// as the image keys it, and the module.
fn writing_modules<'a>(modules: &[(&'a str, &'static str)]) -> BTreeMap<&'a str, &'static str> {
    modules
        .iter()
        .map(|(path, module)| (path.trim_start_matches('/'), *module))
        .collect()
}

/// What the rule finds over the image of `files`, each of `modules`
/// written by the step of the module beside it; or a panic naming why
/// nothing could be judged.
fn judged_in(files: &[(&str, &str)], modules: &[(&str, &'static str)]) -> Judged {
    judged(&kernel_tree(files), &writing_modules(modules))
        .unwrap_or_else(|carries| panic!("{}", atomos_error::said(&carries)))
}

/// The defects over the image of `files`, each of `modules` written by
/// the step of the module beside it, by value.
fn met(files: &[(&str, &str)], modules: &[(&str, &'static str)]) -> Vec<Met> {
    judged_in(files, modules)
        .defects
        .into_iter()
        .map(|finding| {
            (
                finding.outcome,
                finding.subject,
                finding.other,
                finding
                    .objects
                    .iter()
                    .map(|(subject, other)| format!("{subject} {other}"))
                    .collect(),
            )
        })
        .collect()
}

/// The file at `path` a module's step wrote.
fn by_module(module: &'static str, path: &str) -> Setter {
    Setter::Declared {
        module,
        path: path.to_owned(),
    }
}

/// The file at `path` a component ships.
fn by_component(path: &str) -> Setter {
    Setter::Shipped(path.to_owned())
}

/// The first module the blocklist names.
fn a_blocked_module() -> &'static str {
    atomos_config::expectations::blocklist::names()
        .next()
        .unwrap_or_else(|| panic!("the blocklist names a module"))
}

/// The component's requests the image of `files` leaves inert, none of
/// its files a module's step wrote; and that it holds no defect.
fn inert_in(files: &[(&str, &str)]) -> Vec<Inert> {
    let Judged { defects, inert } = judged_in(files, &[]);
    assert!(defects.is_empty(), "{defects:?}");
    inert
}

/// The inert request of the component's file at `path` for `module`,
/// which the kernel's command line blocks.
fn blocked_by_the_owner(path: &str, module: &str, asks: Asks) -> Inert {
    Inert {
        path: path.to_owned(),
        module: ModuleName::read(module)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        blocker: Setter::CommandLine,
        asks,
    }
}

/// Verifies: REQ-RESOURCE-70. Technique: partition -- a component's
/// file of the same key after the module's with another value, after
/// it with the same value, before it with another value. Oracle:
/// sysctl.d(5) (the later file's value takes effect), decision 0276
/// point 2 (judged on the effective value; an equal value shared) and
/// the module's rule (a module configures its component over the
/// component's default).
#[test]
fn a_component_s_later_value_of_a_key_atomos_sets_is_atomos_s_defect() {
    let atomos = (HARDENING, "kernel.sysrq = 0\nfs.suid_dumpable = 0\n");
    let modules = [(HARDENING, "hardening")];
    let corekeeper = "/usr/lib/sysctl.d/corekeeper.conf";
    assert_eq!(
        met(&[atomos, (corekeeper, "fs.suid_dumpable = 2\n")], &modules),
        vec![(
            Outcome::Displacement,
            by_module("hardening", HARDENING),
            by_component(corekeeper),
            vec!["sysctl:fs.suid_dumpable sysctl:fs.suid_dumpable".to_owned()]
        )]
    );
    assert_eq!(
        met(&[atomos, (corekeeper, "fs.suid_dumpable = 0\n")], &modules),
        Vec::new()
    );
    assert_eq!(
        met(
            &[
                atomos,
                (
                    "/usr/lib/sysctl.d/50-default.conf",
                    "kernel.sysrq = 16\n-net.ipv4.conf.*.rp_filter = 2\n",
                ),
                (
                    "/usr/lib/sysctl.d/60-other.conf",
                    "net.ipv4.conf.all.rp_filter = 1\n",
                ),
            ],
            &modules,
        ),
        Vec::new()
    );
}

/// Verifies: REQ-RESOURCE-70. Technique: partition -- a component's
/// explicit key over a module's glob that includes it, whatever the
/// files' order; two modules setting one key two ways. Oracle:
/// sysctl.d(5) (an explicit key over a glob; the later file's value),
/// decision 0276 point 6 (a finding between two of atomos's own holders
/// is atomos's defect).
#[test]
fn an_explicit_key_over_a_module_s_glob_and_two_modules_values_are_defects() {
    let early = "/usr/lib/sysctl.d/10-early.conf";
    assert_eq!(
        met(
            &[
                (HARDENING, "net.ipv4.conf.*.accept_redirects = 0\n"),
                (early, "net.ipv4.conf.all.accept_redirects = 1\n"),
            ],
            &[(HARDENING, "hardening")],
        ),
        vec![(
            Outcome::Displacement,
            by_module("hardening", HARDENING),
            by_component(early),
            vec![
                "sysctl:net.ipv4.conf.*.accept_redirects \
                 sysctl:net.ipv4.conf.all.accept_redirects"
                    .to_owned()
            ]
        )]
    );
    let router = "/etc/sysctl.d/95-router.conf";
    assert_eq!(
        met(
            &[
                (HARDENING, "net.ipv4.ip_forward = 0\n"),
                (router, "net.ipv4.ip_forward = 1\n"),
            ],
            &[(HARDENING, "hardening"), (router, "networks")],
        ),
        vec![(
            Outcome::Displacement,
            by_module("hardening", HARDENING),
            by_module("networks", router),
            vec!["sysctl:net.ipv4.ip_forward sysctl:net.ipv4.ip_forward".to_owned()]
        )]
    );
}

/// Verifies: REQ-RESOURCE-69. Technique: partition -- a component's
/// file of a name `/etc` holds too, one masked by a link to
/// `/dev/null` and one by a relative link to it, one below a directory
/// of its own, a link that names nothing, and one that names nothing
/// in the first directory. Oracle: sysctl.d(5), "Configuration
/// Directories and Precedence" (the first directory's file of a name
/// alone, a link to `/dev/null` masking it, the files straight in a
/// directory alone; a link takes its name, whatever it leads to).
#[test]
fn a_file_shadowed_masked_or_out_of_reach_sets_nothing() {
    assert_eq!(
        met(
            &[
                (HARDENING, "fs.suid_dumpable = 0\n"),
                ("/usr/lib/sysctl.d/99-late.conf", "fs.suid_dumpable = 2\n"),
                ("/etc/sysctl.d/99-late.conf", "->/dev/null"),
                ("/usr/lib/sysctl.d/90-atomos.conf", "fs.suid_dumpable = 2\n"),
                ("/usr/lib/sysctl.d/deep/99-x.conf", "fs.suid_dumpable = 2\n"),
                ("/usr/lib/sysctl.d/99-gone.conf", "->/usr/lib/nowhere.conf"),
                ("/etc/sysctl.d/99-relative.conf", "->../../dev/null"),
                (
                    "/usr/lib/sysctl.d/99-relative.conf",
                    "fs.suid_dumpable = 2\n",
                ),
                ("/etc/sysctl.d/99-dangling.conf", "->99-nothing.conf"),
                (
                    "/usr/lib/sysctl.d/99-dangling.conf",
                    "fs.suid_dumpable = 2\n",
                ),
            ],
            &[(HARDENING, "hardening")],
        ),
        Vec::new()
    );
}

/// Verifies: REQ-RESOURCE-70. Technique: decision table, row "a
/// component's `modules-load.d` names it". Oracle: the kernel's
/// `module_blacklist=` (every load of a listed name refused, so the
/// component's loader fails at every boot) and the coordinator's ruling
/// on decision 0276 point 2 (a component that cannot work without a
/// module the owner blocks is a contradiction, refused).
#[test]
fn a_component_s_load_of_a_module_the_owner_blocks_is_a_contradiction() {
    let blocked = a_blocked_module();
    let shipped_load = "/usr/lib/modules-load.d/x.conf";
    // A contradiction, and no note beside it.
    assert_eq!(
        judged_in(&[(shipped_load, &format!("{blocked}\n"))], &[]).inert,
        Vec::new()
    );
    assert_eq!(
        met(&[(shipped_load, &format!("{blocked}\n"))], &[]),
        vec![(
            Outcome::Contradiction,
            by_component(shipped_load),
            Setter::CommandLine,
            vec![format!("kmod:{blocked} kmod:{blocked}")]
        )]
    );
}

/// Verifies: REQ-RESOURCE-70. Technique: decision table, row "a
/// module's own load of it, alias leading to it, or command in its
/// place". Oracle: decision 0276 points 2 and 6 (loading and blocking
/// exclusive; a finding between two of atomos's own holders is
/// atomos's defect).
#[test]
fn a_module_s_own_request_for_a_module_the_owner_blocks_is_a_contradiction() {
    let blocked = a_blocked_module();
    for (path, text) in [
        ("/etc/modules-load.d/atomos-x.conf", format!("{blocked}\n")),
        (
            "/etc/modprobe.d/atomos-x.conf",
            format!("alias some-name {blocked}\n"),
        ),
        (
            "/etc/modprobe.d/atomos-x.conf",
            format!("install {blocked} /usr/sbin/setup-x\n"),
        ),
    ] {
        assert_eq!(
            met(&[(path, &text)], &[(path, "drivers")]),
            vec![(
                Outcome::Contradiction,
                by_module("drivers", path),
                Setter::CommandLine,
                vec![format!("kmod:{blocked} kmod:{blocked}")]
            )],
            "{text}"
        );
    }
}

/// Verifies: REQ-RESOURCE-70. Technique: decision table, row "a
/// component's alias leads a request to it". Oracle: the kernel's
/// `module_blacklist=` (the request loads nothing) and the
/// coordinator's ruling on decision 0276 point 2 (the owner's block
/// holds; a component's request for the module is inert, a note naming
/// the component and what it loses).
#[test]
fn a_component_s_alias_to_a_module_the_owner_blocks_is_a_note() {
    let blocked = a_blocked_module();
    let alias = "/usr/lib/modprobe.d/x.conf";
    let inert = inert_in(&[(alias, &format!("alias some-name {blocked}\n"))]);
    assert_eq!(
        inert,
        vec![blocked_by_the_owner(alias, blocked, Asks::Alias)]
    );
    let said = the_kernel_is_set_as_declared(
        &kernel_tree(&[(alias, &format!("alias some-name {blocked}\n"))]),
        &BTreeMap::new(),
    )
    .unwrap_or_else(|carries| panic!("{}", atomos_error::said(&carries)));
    assert_eq!(
        said.iter()
            .map(|note| (note.id(), note.entry.kind, note.text.as_str()))
            .collect::<Vec<_>>(),
        vec![(
            "blocked-module-asked-for",
            atomos_catalogue::Kind::Information,
            format!(
                "{alias} (shipped by a component) asks for the module {blocked}, which the \
                 kernel's command line (module_blacklist=) keeps from loading: a request its \
                 alias leads there loads nothing"
            )
            .as_str()
        )]
    );
}

/// Verifies: REQ-RESOURCE-70. Technique: decision table, row "a
/// component's command runs in its place, the owner blocking it".
/// Oracle: modprobe.d(5) (`install` runs its command in the module's
/// place), the kernel's `module_blacklist=` (no load of the module
/// succeeds) and the coordinator's ruling on decision 0276 point 2.
#[test]
fn a_component_s_command_in_place_of_a_module_the_owner_blocks_is_a_note() {
    let blocked = a_blocked_module();
    let file = "/usr/lib/modprobe.d/x.conf";
    let command = format!("/sbin/modprobe --ignore-install {blocked} && /usr/sbin/x-setup");
    let inert = inert_in(&[(file, &format!("install {blocked} {command}\n"))]);
    assert_eq!(
        inert,
        vec![blocked_by_the_owner(
            file,
            blocked,
            Asks::Command(command.clone())
        )]
    );
    assert!(
        inert[0]
            .to_string()
            .ends_with("and no load of the module it asks succeeds"),
        "{}",
        inert[0]
    );
}

/// Verifies: REQ-RESOURCE-70. Technique: decision table, row "a
/// component's `options` for it, the owner blocking it". Oracle:
/// modprobe.d(5) (options given when the module loads, which it never
/// does) and the coordinator's ruling on decision 0276 point 2.
#[test]
fn a_component_s_options_for_a_module_the_owner_blocks_are_a_note() {
    let blocked = a_blocked_module();
    let file = "/usr/lib/modprobe.d/x.conf";
    let inert = inert_in(&[(file, &format!("options {blocked} debug=1\n"))]);
    assert_eq!(
        inert,
        vec![blocked_by_the_owner(
            file,
            blocked,
            Asks::Options("debug=1".to_owned())
        )]
    );
    assert!(
        inert[0]
            .to_string()
            .ends_with("its options (debug=1) set nothing"),
        "{}",
        inert[0]
    );
}

/// Verifies: REQ-RESOURCE-70. Technique: decision table, row "a
/// component's `blacklist` of it, or a command that does nothing in its
/// place" -- beside a module's options for another module that a
/// component's options give the same value. Oracle: modprobe.d(5) and
/// decision 0276 point 2 (equal values shared: the component agrees,
/// neither a finding nor a note).
#[test]
fn a_component_that_blocks_a_module_the_owner_blocks_agrees() {
    let blocked = a_blocked_module();
    let options = "/etc/modprobe.d/90-atomos-bonding.conf";
    for text in [
        format!("blacklist {blocked}\n"),
        format!("install {blocked} /bin/false\n"),
        format!("install {blocked} /bin/true\n"),
    ] {
        let Judged { defects, inert } = judged_in(
            &[
                ("/usr/lib/modprobe.d/x.conf", &text),
                (
                    "/usr/lib/modprobe.d/systemd.conf",
                    "options bonding max_bonds=0\n",
                ),
                (options, "options bonding max_bonds=0\n"),
            ],
            &[(options, "network-manager")],
        );
        assert!(defects.is_empty(), "{text}: {defects:?}");
        assert_eq!(inert, Vec::new(), "{text}");
    }
}

/// Verifies: REQ-RESOURCE-70. Technique: partition -- a module loaded
/// at boot by a module, and a component's command in its place, its
/// `blacklist`, an alias of its own name to another, a pattern that
/// covers its name, and an alias of its name to itself, in the
/// pattern's file and in another. Oracle:
/// modprobe.d(5) (`install` runs its command in the module's place),
/// systemd 263's `module_load_and_warn` (`KMOD_PROBE_APPLY_BLACKLIST`:
/// a blacklisted module is not loaded at boot), libkmod's
/// `kmod_module_new_from_lookup` (the configuration's aliases looked up
/// before the modules) and decision 0276 point 2.
#[test]
fn a_component_that_keeps_a_module_atomos_loads_from_loading_is_a_defect() {
    let load = "/etc/modules-load.d/atomos-zfs.conf";
    let shipped_file = "/usr/lib/modprobe.d/zfs.conf";
    let against = |text: &str| {
        met(
            &[(load, "zfs\n"), (shipped_file, text)],
            &[(load, "storage")],
        )
    };
    let contradiction = vec![(
        Outcome::Contradiction,
        by_module("storage", load),
        by_component(shipped_file),
        vec!["kmod:zfs kmod:zfs".to_owned()],
    )];
    for text in [
        "install zfs /bin/false\n",
        "blacklist zfs\n",
        "alias zfs spl\n",
        "alias z?s spl\n",
    ] {
        assert_eq!(against(text), contradiction, "{text}");
    }
    assert_eq!(against("alias zfs zfs\nalias zf?x spl\n"), Vec::new());
    // kmod gathers every file's aliases: one file's alias of the name
    // to itself keeps the load beside another file's pattern.
    assert_eq!(
        met(
            &[
                (load, "zfs\n"),
                ("/usr/lib/modprobe.d/a.conf", "alias zfs zfs\n"),
                ("/usr/lib/modprobe.d/b.conf", "alias z?s spl\n"),
            ],
            &[(load, "storage")],
        ),
        Vec::new()
    );
}

/// Verifies: REQ-RESOURCE-70. Technique: partition -- a component's
/// request for a module another component's `blacklist` keeps from
/// loading, and a module's; a component's load of a name with its own
/// alias of it. Oracle: libkmod (no alias leads to a blacklisted
/// module; the configuration's aliases looked up before the modules)
/// and the rule's own table (a component's request that can load
/// nothing is a note, and a component's own pairing of a load and an
/// alias no defect; a module's request a component defeats is one).
#[test]
fn a_request_a_blacklist_defeats_is_a_defect_of_a_module_s_alone() {
    let blacklist = ("/usr/lib/modprobe.d/a.conf", "blacklist examplefoo\n");
    let shipped_alias = (
        "/usr/lib/modprobe.d/b.conf",
        "alias some-device examplefoo\n",
    );
    assert_eq!(
        inert_in(&[blacklist, shipped_alias]),
        vec![Inert {
            path: shipped_alias.0.to_owned(),
            module: ModuleName::read("examplefoo")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            blocker: by_component(blacklist.0),
            asks: Asks::Alias,
        }]
    );
    let module_alias = (
        "/etc/modprobe.d/atomos-b.conf",
        "alias some-device examplefoo\n",
    );
    assert_eq!(
        met(&[blacklist, module_alias], &[(module_alias.0, "drivers")]),
        vec![(
            Outcome::Contradiction,
            by_module("drivers", module_alias.0),
            by_component(blacklist.0),
            vec!["kmod:examplefoo kmod:examplefoo".to_owned()]
        )]
    );
    assert_eq!(
        met(
            &[
                ("/usr/lib/modules-load.d/c.conf", "examplebar\n"),
                (
                    "/usr/lib/modprobe.d/c.conf",
                    "alias examplebar examplebar_real\n"
                ),
            ],
            &[],
        ),
        Vec::new()
    );
}

/// Verifies: REQ-RESOURCE-70. Technique: scenario -- the files a
/// distribution's components ship into the three directories, as
/// Debian 13 ships them (measured on a build machine, 2026-12-29:
/// systemd's `50-default.conf` and `50-pid-max.conf`, bubblewrap's,
/// kmod's `aliases.conf`, `fbdev-blacklist.conf`, systemd's and mdadm's
/// `modprobe.d` files), beside the hardening's parameters on a machine
/// that forwards and one that does not, each with either ptrace scope.
/// Oracle: the rule's own table (a component's line a module's replaces,
/// a component's block of a module nothing loads: no defect).
///
/// A known gap, roadmap M4.298: `50-default.conf`'s `rp_filter` lines
/// pass here because the rule judges each key as written, but the
/// kernel takes the larger of `all` and an interface's value, so its
/// glob of 2 on every interface outweighs the hardening's `all` and
/// `default` of 0 on a machine that forwards (REQ-FIREWALL-91). The fix
/// is M4.298's: the hardening asks for the glob and the explicit `all`
/// key together.
#[test]
fn a_distribution_s_own_files_beside_atomos_s_are_no_defect() {
    const DEFAULT: &str = "kernel.sysrq = 0x01b6\nkernel.core_uses_pid = 1\n\
        net.ipv4.conf.default.rp_filter = 2\nnet.ipv4.conf.*.rp_filter = 2\n\
        -net.ipv4.conf.all.rp_filter\nnet.ipv4.conf.default.accept_source_route = 0\n\
        net.ipv4.conf.*.accept_source_route = 0\n-net.ipv4.conf.all.accept_source_route\n\
        net.ipv4.conf.default.promote_secondaries = 1\n\
        net.ipv4.conf.*.promote_secondaries = 1\n\
        -net.ipv4.conf.all.promote_secondaries\n\
        -net.ipv4.ping_group_range = 0 2147483647\n-net.core.default_qdisc = fq_codel\n\
        fs.protected_hardlinks = 1\nfs.protected_symlinks = 1\nfs.protected_regular = 2\n\
        fs.protected_fifos = 1\nvm.max_map_count = 1048576\n";
    const FBDEV: &str = "blacklist arkfb\nblacklist aty128fb\nblacklist atyfb\n\
        blacklist radeonfb\nblacklist cirrusfb\nblacklist cyber2000fb\nblacklist kyrofb\n\
        blacklist matroxfb_base\nblacklist mb862xxfb\nblacklist neofb\nblacklist pm2fb\n\
        blacklist pm3fb\nblacklist s3fb\nblacklist savagefb\nblacklist sisfb\n\
        blacklist tdfxfb\nblacklist tridentfb\nblacklist vt8623fb\n";
    let scopes = [PtraceScope::Descendants, PtraceScope::Administrators];
    for (forwards, ptrace) in [false, true]
        .into_iter()
        .flat_map(|forwards| scopes.map(|ptrace| (forwards, ptrace)))
    {
        let hardening = atomos_config::expectations::kernel_settings(forwards, ptrace)
            .map(|setting| {
                let (key, value) = setting.parameter();
                format!("{key} = {value}\n")
            })
            .collect::<Vec<_>>()
            .concat();
        assert_eq!(
            met(
                &[
                    (HARDENING, &hardening),
                    (
                        "/usr/lib/sysctl.d/10-coredump-debian.conf",
                        "kernel.core_pattern=core\n"
                    ),
                    (
                        "/usr/lib/sysctl.d/50-bubblewrap.conf",
                        "kernel.unprivileged_userns_clone=1\n",
                    ),
                    ("/usr/lib/sysctl.d/50-default.conf", DEFAULT),
                    (
                        "/usr/lib/sysctl.d/50-pid-max.conf",
                        "kernel.pid_max = 4194304\n"
                    ),
                    (
                        "/usr/lib/modprobe.d/aliases.conf",
                        "options snd-pcsp index=-2\noptions cx88_alsa index=-2\n\
                         options snd-atiixp-modem index=-2\noptions snd-intel8x0m index=-2\n\
                         options snd-via82xx-modem index=-2\n",
                    ),
                    ("/usr/lib/modprobe.d/fbdev-blacklist.conf", FBDEV),
                    (
                        "/usr/lib/modprobe.d/systemd.conf",
                        "options bonding max_bonds=0\noptions dummy numdummies=0\n\
                         options ifb numifbs=0\n",
                    ),
                    (
                        "/etc/modprobe.d/blacklist.conf",
                        "blacklist pcspkr\nblacklist floppy\n"
                    ),
                    ("/etc/modprobe.d/mdadm.conf", "options md_mod start_ro=1\n"),
                ],
                &[(HARDENING, "hardening")],
            ),
            Vec::new(),
            "forwards: {forwards}, ptrace: {ptrace:?}"
        );
    }
}

/// Verifies: REQ-RESOURCE-70. Technique: partition -- one finding at
/// two pairs of objects, one pair of an explicit key and a glob; a
/// contradiction; a tree with none. Oracle: the rule's specification
/// (the image refused naming every finding: who, how, and where).
#[test]
fn the_refusal_names_each_finding_its_holders_and_where_they_meet() {
    let late = "/usr/lib/sysctl.d/99-late.conf";
    let tree = kernel_tree(&[
        (
            HARDENING,
            "net.ipv4.conf.*.accept_redirects = 0\nfs.suid_dumpable = 0\n",
        ),
        (
            late,
            "net.ipv4.conf.all.accept_redirects = 1\nfs.suid_dumpable = 2\n",
        ),
        (
            "/usr/lib/modules-load.d/x.conf",
            &format!("{}\n", a_blocked_module()),
        ),
    ]);
    match the_kernel_is_set_as_declared(&tree, &writing_modules(&[(HARDENING, "hardening")])) {
        Err(Carries::KernelSetTwoWays { findings }) => assert_eq!(
            findings,
            format!(
                "the kernel's command line (module_blacklist=) contradicts, with no \
                 written order between them, /usr/lib/modules-load.d/x.conf (shipped \
                 by a component) at kmod:{}; {late} (shipped by a component) takes \
                 effect over {HARDENING} (the hardening module's) at \
                 sysctl:fs.suid_dumpable, sysctl:net.ipv4.conf.*.accept_redirects and \
                 sysctl:net.ipv4.conf.all.accept_redirects",
                a_blocked_module()
            )
        ),
        other => panic!("not refused as set two ways: {other:?}"),
    }
    let passing = kernel_tree(&[(HARDENING, "fs.suid_dumpable = 0\n")]);
    if let Err(carries) =
        the_kernel_is_set_as_declared(&passing, &writing_modules(&[(HARDENING, "hardening")]))
    {
        panic!("{}", atomos_error::said(&carries));
    }
}

/// Verifies: REQ-RESOURCE-68. Technique: partition -- a line its reader
/// passes over, in a component's file. Oracle: the rule's own
/// specification (what sets the kernel is read whole, or the image is
/// not built).
#[test]
fn a_line_nobody_can_say_the_meaning_of_refuses_the_image_naming_it() {
    match judged(
        &kernel_tree(&[("/usr/lib/sysctl.d/x.conf", "a\n")]),
        &BTreeMap::new(),
    )
    .err()
    {
        Some(Carries::KernelFileUnread { path, unread }) => {
            assert_eq!(path, "/usr/lib/sysctl.d/x.conf");
            assert!(unread.starts_with("line 1"), "{unread}");
        }
        other => panic!("{other:?}"),
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The ways around lifting's checks, each held closed: a key under a
//! further name, a link where a typed kind lives, past the closed list or
//! to no file, a glob over `core_pattern`, a secret wrapped or anywhere in
//! the layer, an owner's second name, a path every account may write, what
//! the action took away, a unit that reaches a writable place by any
//! directive or spelling, a file read as another form, and the local start
//! script.

use std::collections::{BTreeMap, BTreeSet};

use atomos_composition::Grants;
use atomos_composition::resource::Command;
use atomos_modulekit::rootfs::Content;

use super::{
    Action, Entry, File, Granted, Holds, Output, Resource, Surroundings, below, digest, found,
    layer, lift, lifted, lifted_by, mode, owner, path, provenance, refusals, resources, tree,
};
use crate::lifting::places::writable;
use crate::sandbox::Changes;

/// Verifies: REQ-BUILD-759. Technique: breaker (a key's bytes under a
/// further name of a file the image drops). Oracle: decision 0326 point
/// 14 -- a key is refused under whichever name the action laid it.
#[test]
fn a_key_under_a_further_name_of_a_dropped_file_is_refused() {
    let key = format!("{}\nMIIE\n", super::armour("EC"));
    let changes = Changes {
        gone: Vec::new(),
        kept: tree([
            ("etc/machine-id", Entry::file(key, 0o444)),
            ("opt/example", Entry::directory(0o755)),
            (
                "opt/example/key",
                Entry {
                    content: Content::HardLink("etc/machine-id".to_owned()),
                    ..Entry::file("", 0o444)
                },
            ),
        ]),
    };
    assert_eq!(
        refusals(&lifted(&changes).expect_err("refused")),
        [(
            "generated-secret",
            "/opt/example/key holds a private key: every machine of the image would share \
             it (decision 0326 point 14)"
                .to_owned()
        )]
    );
    // A further name beside the file it names stays one; beside none,
    // it is kept as the file.
    let changes = Changes {
        gone: Vec::new(),
        kept: tree([
            ("opt/example", Entry::directory(0o755)),
            ("opt/example/a", Entry::file("a", 0o644)),
            (
                "opt/example/b",
                Entry {
                    content: Content::HardLink("opt/example/a".to_owned()),
                    ..Entry::file("", 0o644)
                },
            ),
        ]),
    };
    let kept = lifted(&changes).expect("lifted").kept;
    assert!(matches!(
        &kept["opt/example/b"].content,
        Content::HardLink(first) if first == "opt/example/a"
    ));
}

/// Verifies: REQ-BUILD-763. Technique: breaker (a link as a kind's
/// file, as a kind's directory, a further name as a rule). Oracle:
/// decision 0326 point 13 -- a typed place holds only what its kind's
/// writer renders; a link there would lead its reader past lifting.
#[test]
fn a_link_where_a_typed_kind_lives_is_refused() {
    for (key, target) in [
        ("etc/sysctl.d/99-example.conf", "/opt/example/sysctl.conf"),
        ("etc/sysctl.d", "/opt/example/sysctl.d"),
        (
            "usr/local/lib/udev/rules.d/90-example.rules",
            "/opt/example/90.rules",
        ),
        (
            "etc/systemd/system/example.service.d/a.conf",
            "/opt/example/a.conf",
        ),
    ] {
        let changes = layer([(key, Entry::symlink(target))], &[]);
        assert_eq!(
            refusals(&lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused")),
            [(
                "landed-out-of-place",
                format!(
                    "/{key} may not be laid by this action: it is a link where a typed kind \
                     lives, which reads only a file of its own form there"
                )
            )],
            "{key}"
        );
    }
    // A further name of a rule that runs a program is read as the rule.
    let changes = Changes {
        gone: Vec::new(),
        kept: tree([
            ("opt/example", Entry::directory(0o755)),
            (
                "opt/example/90.rules",
                Entry::file("RUN+=\"/opt/example/x\"\n", 0o644),
            ),
            (
                "usr/lib/udev/rules.d/90-example.rules",
                Entry {
                    content: Content::HardLink("opt/example/90.rules".to_owned()),
                    ..Entry::file("", 0o644)
                },
            ),
        ]),
    };
    let lifted = lifted_by(&changes, &below(), &[], true, &[]).expect("held");
    assert_eq!(
        found(&lifted),
        [(
            "activation-point-laid",
            Some("/usr/lib/udev/rules.d/90-example.rules".to_owned())
        )]
    );
}

/// Verifies: REQ-BUILD-761, REQ-BUILD-763. Technique: breaker (a link
/// above a place of the closed list, at a directory of the users'
/// units; a link back out of a name by `..`, relative and absolute; a
/// target no path's spelling is). Oracle: decision 0326 point 13 and
/// `path_resolution(7)` -- the kernel reads a name before the `..` after
/// it, through whatever link the name is, so no link reaches the
/// closed list or a place lifting cannot say.
#[test]
fn a_link_past_the_closed_list_or_back_through_a_name_is_refused() {
    for (key, target, said) in [
        (
            "etc/dbus-1",
            "/opt/example/dbus-1",
            "it is a link at or above a place of the closed list, which would lead its \
             reader past lifting",
        ),
        (
            "etc/systemd/user",
            "/opt/example/user",
            "it is a link at or above a place of the closed list, which would lead its \
             reader past lifting",
        ),
        (
            "opt/example/z",
            "y/../../srv/x",
            "its link climbs back out of a name by .., which the kernel reads through \
             whatever link that name is",
        ),
        (
            "opt/example/w",
            "/opt/example/y/../../var/lib",
            "its link climbs back out of a name by .., which the kernel reads through \
             whatever link that name is",
        ),
        (
            "opt/example/v",
            "/opt/\u{1}x",
            "its link leads to no path in its one spelling",
        ),
    ] {
        let changes = layer([(key, Entry::symlink(target))], &[]);
        assert_eq!(
            refusals(&lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused")),
            [(
                "landed-out-of-place",
                format!("/{key} may not be laid by this action: {said}")
            )],
            "{key}"
        );
    }
}

/// Verifies: REQ-BUILD-761. Technique: breaker (a glob, the path's
/// spelling). Oracle: sysctl.d(5) -- a key's glob is expanded, so a
/// pattern that matches the kernel's `core_pattern` sets it.
#[test]
fn a_kernel_parameter_s_glob_over_core_pattern_is_refused() {
    for line in [
        "kernel.core_patter* = |/opt/example/x\n",
        "kernel.*_pattern = |/opt/example/x\n",
        "kernel/core_pattern = |/opt/example/x\n",
        "kernel.core_patter[mn] = |/opt/example/x\n",
        "kernel.core_pattern* = |/opt/example/x\n",
    ] {
        let changes = layer([("etc/sysctl.d/50-x.conf", Entry::file(line, 0o644))], &[]);
        assert_eq!(
            refusals(&lifted(&changes).expect_err("refused"))[0].0,
            "landed-out-of-place",
            "{line}"
        );
    }
    let changes = layer(
        [(
            "etc/sysctl.d/50-x.conf",
            Entry::file(
                "net.ipv4.conf.*.rp_filter = 1\nkernel.core_uses_pid = 1\n",
                0o644,
            ),
        )],
        &[],
    );
    assert_eq!(resources(&lifted(&changes).expect("lifted")).len(), 2);
}

/// Verifies: REQ-BUILD-759. Technique: breaker (base64 and hexadecimal
/// wrapped as `base64` and `xxd -p` wrap them). Oracle: RFC 2045
/// section 6.8 -- encoded lines of 76 characters.
#[test]
fn a_granted_secret_wrapped_over_lines_is_refused() {
    let secret: Vec<u8> = (0..90_u8).map(|byte| byte.wrapping_mul(37)).collect();
    let granted = [Granted {
        name: "long",
        bytes: &secret,
    }];
    let wrap = |text: String, width: usize| {
        text.as_bytes()
            .chunks(width)
            .map(|line| String::from_utf8_lossy(line).into_owned())
            .collect::<Vec<_>>()
            .join("\n")
    };
    for written in [
        wrap(atomos_cryptography::base64::encode(&secret), 76),
        wrap(atomos_hexadecimal::encode(&secret), 60),
    ] {
        let changes = layer(
            [
                ("opt/example", Entry::directory(0o755)),
                ("opt/example/log", Entry::file(written, 0o644)),
            ],
            &[],
        );
        let refused = lifted_by(
            &changes,
            &below(),
            &[Output::Subtree(path("/opt/example"))],
            false,
            &granted,
        )
        .expect_err("refused");
        assert_eq!(refusals(&refused)[0].0, "generated-secret");
    }
}

/// Verifies: REQ-BUILD-764. Technique: breaker (a second name of root's
/// identifier). Oracle: getpwuid(3) -- the first entry of an
/// identifier is the name the system gives it.
#[test]
fn an_owner_is_the_first_name_of_its_identifier() {
    let changes = layer(
        [
            (
                "etc/passwd",
                Entry::file(
                    "root:x:0:0:root:/root:/bin/bash\nmessagebus:x:100:101::/nonexistent:/usr/sbin/nologin\n\
                     toor:x:0:0::/root:/bin/bash\n",
                    0o644,
                ),
            ),
            ("opt/example", Entry::directory(0o755)),
        ],
        &[],
    );
    let lifted = lifted(&changes).expect("lifted");
    assert!(resources(&lifted).contains(&Resource::Directory(
        atomos_composition::resource::Directory {
            path: path("/opt/example"),
            mode: mode(0o755),
            owner: owner("root", "root"),
            exclusive: false,
        }
    )));
}

/// Verifies: REQ-BUILD-764. Technique: partition (a directory every
/// account writes, with its sticky bit and without; a file every
/// account writes; one only its owner writes). Oracle: decision 0326
/// point 14 and chmod(1) -- a path every account may write is held,
/// one finding a path; a sticky directory is not.
#[test]
fn a_path_every_account_may_write_is_held() {
    let changes = layer(
        [
            ("opt/example", Entry::directory(0o755)),
            ("opt/example/drop", Entry::directory(0o1777)),
            ("opt/example/open", Entry::directory(0o777)),
            ("opt/example/said", Entry::file("x", 0o666)),
            ("opt/example/kept", Entry::file("x", 0o644)),
        ],
        &[],
    );
    let lifted = lifted(&changes).expect("lifted");
    assert_eq!(
        found(&lifted),
        [
            ("world-writable-laid", Some("/opt/example/open".to_owned())),
            ("world-writable-laid", Some("/opt/example/said".to_owned())),
        ]
    );
    assert_eq!(lifted.findings[0].facts.as_deref(), Some("mode 0777"));
    assert_eq!(
        lifted.findings[1].text,
        "/opt/example/said is a file every account may write: any account may change what \
         it says"
    );
    assert_eq!(
        lifted.summary(),
        "made 2 files and 3 directories under /opt/example; held 2 paths every account may \
         write"
    );
    assert!(resources(&lifted).contains(&Resource::File(File {
        path: path("/opt/example/said"),
        content: Holds::Laid(digest(b"x")),
        mode: mode(0o666),
        owner: owner("root", "root"),
        replaces: false,
    })));
}

/// Verifies: REQ-BUILD-765. Technique: partition (a whiteout of what
/// the package step owns, of a log the image drops). Oracle: the
/// coordinator's amendment of 2026-12-23 and decision 0326 point 14 --
/// taking away what the package step owns is refused by name; what the
/// image never keeps is no claim.
#[test]
fn what_the_action_took_away_is_held_to_what_it_may_change() {
    let below = tree([
        ("etc", Entry::directory(0o755)),
        (
            "etc/passwd",
            Entry::file("root:x:0:0:root:/root:/bin/bash\n", 0o644),
        ),
        ("etc/group", Entry::file("root:x:0:\n", 0o644)),
        ("var/lib/dpkg/status", Entry::file("Package: x\n", 0o644)),
        ("var/log/example.log", Entry::file("started", 0o644)),
    ]);
    let gone = layer([], &["var/lib/dpkg/status"]);
    assert_eq!(
        refusals(&lifted_by(&gone, &below, &[], true, &[]).expect_err("refused")),
        [(
            "landed-out-of-place",
            "/var/lib/dpkg/status may not be laid by this action: it takes away what the \
             package step owns -- dpkg's database, apt's sources and keyrings --, and an \
             action never removes a package (decision 0326 point 14)"
                .to_owned()
        )]
    );
    let gone = layer([], &["var/log/example.log"]);
    let lifted = lifted_by(&gone, &below, &[], true, &[]).expect("lifted");
    assert!(lifted.claims.is_empty());
    assert_eq!(lifted.summary(), "changed nothing");
}

/// Verifies: REQ-BUILD-763. Technique: breaker (a quoted program, a
/// search path, an environment's library, a loosely spelt path, a
/// user's unit). Oracle: the study's D-30 and systemd.exec(5) -- no
/// unit runs, searches or loads from a place a booted machine writes.
#[test]
fn a_unit_reaching_where_a_machine_writes_by_any_directive_is_refused() {
    for (key, unit, place) in [
        (
            "etc/systemd/system/a.service",
            "[Service]\nExecStart=\"/var/lib/example/run\" --serve\n",
            "/var/lib/example/run",
        ),
        (
            "etc/systemd/system/b.service",
            "[Service]\nExecSearchPath=/usr/bin:/var/lib/example/bin\nExecStart=run\n",
            "/var/lib/example/bin",
        ),
        (
            "etc/systemd/system/c.service",
            "[Service]\nEnvironment=\"LD_PRELOAD=/home/person/l.so\" A=b\nExecStart=/usr/bin/x\n",
            "/home/person/l.so",
        ),
        (
            "usr/local/lib/systemd/system/d.service",
            "[Service]\nExecStart=/var/./lib//example/../example/run\n",
            "/var/./lib//example/../example/run",
        ),
        (
            "etc/systemd/system/f.service",
            "[Service]\nEnvironment=\"GREETING=it's\" 'LD_LIBRARY_PATH=/run/lib'\nExecStart=/usr/bin/x\n",
            "/run/lib",
        ),
    ] {
        let changes = layer([(key, Entry::file(unit, 0o644))], &[]);
        assert_eq!(
            refusals(&lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused")),
            [(
                "landed-out-of-place",
                format!(
                    "/{key} may not be laid by this action: it runs {place}, from a place a \
                     booted machine writes (D-30)"
                )
            )],
            "{key}"
        );
    }
    // A program no path in its one spelling names is taken to be in
    // such a place, never in none.
    let changes = layer(
        [(
            "etc/systemd/system/g.service",
            Entry::file("[Service]\nExecStart=/opt/example/\u{1}run\n", 0o644),
        )],
        &[],
    );
    assert_eq!(
        refusals(&lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused"))[0].0,
        "landed-out-of-place"
    );
    let changes = layer(
        [(
            "etc/systemd/user/e.service",
            Entry::file("[Service]\nExecStart=/home/person/bin/run\n", 0o644),
        )],
        &[],
    );
    assert_eq!(
        refusals(&lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused")),
        [(
            "landed-out-of-place",
            "/etc/systemd/user/e.service may not be laid by this action: it runs or searches \
             /home/person/bin/run, a place a booted machine writes (D-30)"
                .to_owned()
        )]
    );
}

/// Verifies: REQ-BUILD-763. Technique: partition (a command granted the
/// tree; a path no path's spelling is). Oracle: decision 0326 point 13
/// -- an action is what its command declares, and a path the image
/// cannot name is laid nowhere.
#[test]
fn a_command_s_action_is_what_it_declares() {
    let command = Command {
        program: path("/usr/bin/example"),
        arguments: Vec::new(),
        environment: BTreeMap::new(),
        input: Vec::new(),
        outputs: BTreeSet::from([Output::Subtree(path("/opt/example"))]),
        grants: Grants {
            writes_tree: true,
            ..Grants::default()
        },
        reads: BTreeSet::new(),
    };
    let provenance = provenance();
    let action = Action::command(&command, &provenance, &[]);
    assert!(action.writes_tree && action.outputs == &command.outputs);
    let changes = layer([("srv/example", Entry::file("x", 0o644))], &[]);
    let build_host = BTreeSet::new();
    let surroundings = Surroundings {
        build_host: &build_host,
        pools: &[],
    };
    assert!(lift(&changes, &below(), &action, &surroundings).is_ok());
    let unspelled = layer([("opt/example/a\u{7}b", Entry::file("x", 0o644))], &[]);
    assert_eq!(
        refusals(&lifted(&unspelled).expect_err("refused")),
        [(
            "landed-out-of-place",
            "/opt/example/a\u{7}b may not be laid by this action: it is no path in its one \
             spelling"
                .to_owned()
        )]
    );
}

/// Verifies: REQ-BUILD-763. Technique: breaker (a specifier, an escape,
/// quotes inside a word, the manager's environment, an environment
/// file, a drop-in for every unit of a type, the loader's include, a
/// preloaded library). Oracle: systemd.unit(5) "Specifiers",
/// systemd.exec(5), ld.so(8) and the study's D-30 -- what systemd or
/// the loader reads as a place in `/var` or `/home` is one.
#[test]
fn a_place_a_machine_writes_is_found_however_spelt() {
    for (key, text) in [
        (
            "etc/systemd/system/h.service",
            "[Service]\nExecStart=%S/example/run\n",
        ),
        (
            "etc/systemd/system/h2.service",
            "[Service]\nExecStart=%q/run\n",
        ),
        (
            "etc/systemd/system/h3.service",
            "[Service]\nExecStart=\\x2fvar/run\n",
        ),
        (
            "etc/systemd/system/i.service",
            "[Service]\nEnvironment=PATH=\"/var/lib/x/bin:/usr/bin\"\nExecStart=/usr/bin/x\n",
        ),
        (
            "etc/systemd/system.conf.d/x.conf",
            "[Manager]\nDefaultEnvironment=LD_PRELOAD=/var/lib/x/e.so\n",
        ),
        (
            "etc/systemd/system/j.service",
            "[Service]\nEnvironmentFile=-/var/lib/x/env\nExecStart=/usr/bin/x\n",
        ),
        (
            "etc/systemd/system/service.d/x.conf",
            "[Service]\nExecStartPre=/var/lib/x/run\n",
        ),
        ("etc/ld.so.conf.d/y.conf", "include /var/lib/x/*.conf\n"),
        ("etc/environment", "LD_PRELOAD=/home/person/l.so\n"),
    ] {
        let changes = layer([(key, Entry::file(text, 0o644))], &[]);
        let refused = lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused");
        assert_eq!(refusals(&refused)[0].0, "landed-out-of-place", "{key}");
    }
    // Each specifier of such a place is read as it; the
    // configuration's own directory is none such.
    for spelt in ["%S/x", "%C/x", "%L/x", "%t/x", "%T/x", "%V/x", "%h/x"] {
        assert!(writable(spelt, &[]), "{spelt}");
    }
    assert!(!writable("%E/x", &[]));
    let changes = layer(
        [(
            "etc/systemd/system/k.service",
            Entry::file("[Service]\nExecStart=%E/example/run\n", 0o644),
        )],
        &[],
    );
    assert!(lifted_by(&changes, &below(), &[], true, &[]).is_ok());
}

/// Verifies: REQ-BUILD-762, REQ-BUILD-764. Technique: breaker (a key
/// of twenty stars, an owner by number, a database that is not text,
/// a copy-up of a file's second name). Oracle: sysctl.d(5),
/// tmpfiles.d(5), decision 0326 point 18 and overlayfs(5) -- a glob is
/// matched in time linear in its length; an owner the accounts' owner
/// did not give is refused; an unchanged copy-up is no change.
#[test]
fn what_reads_as_another_form_is_held_to_its_own() {
    let stars = layer(
        [(
            "etc/sysctl.d/z.conf",
            Entry::file("********************x = 1\n", 0o644),
        )],
        &[],
    );
    assert!(lifted_by(&stars, &below(), &[], true, &[]).is_ok());
    for (key, bytes) in [
        (
            "etc/tmpfiles.d/n.conf",
            b"d /run/x 0755 1001 1001 -\n".to_vec(),
        ),
        ("etc/passwd", vec![0xff]),
    ] {
        let changes = layer([(key, Entry::file(bytes, 0o644))], &[]);
        let refused = lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused");
        assert_eq!(refusals(&refused)[0].0, "landed-out-of-place", "{key}");
    }
    let before = tree([
        ("usr/bin/perl", Entry::file("perl", 0o755)),
        (
            "usr/bin/perl5",
            Entry {
                content: Content::HardLink("usr/bin/perl".to_owned()),
                ..Entry::file("", 0o755)
            },
        ),
    ]);
    let copied = layer([("usr/bin/perl5", Entry::file("perl", 0o755))], &[]);
    let lifted = lifted_by(&copied, &before, &[], false, &[]).expect("nothing");
    assert_eq!(lifted.summary(), "changed nothing");
}

/// Verifies: REQ-BUILD-759. Technique: breaker (a granted secret as a
/// path, a link's target, an extended attribute). Oracle: decision 0326
/// point 9 -- a granted secret's bytes anywhere the layer holds them
/// fail the action.
#[test]
fn a_granted_secret_anywhere_in_the_layer_is_refused() {
    let granted = [Granted {
        name: "token",
        bytes: b"t0ken-0123456789",
    }];
    let changes = layer(
        [
            ("opt/example", Entry::directory(0o755)),
            ("opt/example/t0ken-0123456789", Entry::file("x", 0o644)),
            ("opt/example/t", Entry::symlink("t0ken-0123456789")),
            (
                "opt/example/x",
                Entry::file("x", 0o644).with_xattr("user.a", "t0ken-0123456789"),
            ),
            // A log the image drops, at a path naming the build
            // machine: the secret it holds still fails (REQ-BUILD-759).
            (
                "var/log/6.12.122+deb13-cloud-amd64/make.log",
                Entry::file("token dDBrZW4tMDEyMzQ1Njc4OQ==\n", 0o644),
            ),
        ],
        &[],
    );
    let refused = lifted_by(
        &changes,
        &below(),
        &[Output::Subtree(path("/opt/example"))],
        false,
        &granted,
    )
    .expect_err("refused");
    assert_eq!(
        refusals(&refused)
            .iter()
            .map(|(id, _)| *id)
            .collect::<Vec<_>>(),
        ["generated-secret"; 4]
    );
}

/// Verifies: REQ-BUILD-762. Technique: breaker (the local start
/// script). Oracle: systemd-rc-local-generator(8) -- `/etc/rc.local`
/// is System V's, held and never kept.
#[test]
fn the_local_start_script_is_held_as_init_s() {
    let changes = layer(
        [("etc/rc.local", Entry::file("#!/bin/sh\n/opt/x\n", 0o755))],
        &[],
    );
    let lifted = lifted_by(&changes, &below(), &[], true, &[]).expect("held");
    assert_eq!(
        found(&lifted),
        [("cron-or-init-script", Some("/etc/rc.local".to_owned()))]
    );
    assert!(lifted.kept.is_empty());
}

/// Verifies: REQ-BUILD-761. Technique: partition (a scheduler's
/// directory; a link at an activation point to a file the layer laid,
/// to the same file with other bytes, to a further name, to the tree's
/// file). Oracle: decision 0326 point 13 -- what a held finding is
/// acknowledged for says what lies there, a link's the bytes it leads
/// to, so that a change behind the link lapses the acknowledgement.
#[test]
fn a_held_finding_s_facts_say_what_lies_there() {
    let facts_of = |rules: &str, link: &str| {
        let changes = layer(
            [
                ("etc/cron.weekly", Entry::directory(0o755)),
                ("etc/sudoers.d/example", Entry::symlink(link)),
                ("opt/example/rules", Entry::file(rules, 0o644)),
                (
                    "opt/example/further",
                    Entry {
                        content: Content::HardLink("opt/example/rules".to_owned()),
                        ..Entry::file("", 0o644)
                    },
                ),
            ],
            &[],
        );
        let lifted = lifted_by(&changes, &below(), &[], true, &[]).expect("held");
        lifted
            .findings
            .iter()
            .map(|finding| finding.facts.as_deref().unwrap_or_default().to_owned())
            .collect::<Vec<_>>()
    };
    let quiet = "example ALL=(root) /usr/bin/true\n";
    let loud = "ALL ALL=(ALL) NOPASSWD: ALL\n";
    let digest_of = |text: &str| atomos_hexadecimal::encode(super::digest(text.as_bytes()));
    assert_eq!(
        facts_of(quiet, "/opt/example/rules"),
        [
            "a directory".to_owned(),
            format!("a link to /opt/example/rules, {}", digest_of(quiet))
        ]
    );
    assert_eq!(
        facts_of(loud, "../../opt/example/rules")[1],
        format!("a link to /opt/example/rules, {}", digest_of(loud))
    );
    assert_eq!(
        facts_of(loud, "/opt/example/further")[1],
        format!("a link to /opt/example/further, {}", digest_of(loud))
    );
    assert_eq!(
        facts_of(loud, "/etc/example.conf")[1],
        format!("a link to /etc/example.conf, {}", digest_of("kept\n"))
    );
}

/// Verifies: REQ-BUILD-761. Technique: breaker (a link at an activation
/// point to a link, a directory, nothing, a file taken away, through
/// the layer's link, through the tree's, back out of a name). Oracle:
/// decision 0326 point 13 -- a held point is acknowledged for its bytes;
/// where a link leads to none, none can be, and it is refused.
#[test]
fn a_link_at_an_activation_point_leading_to_no_file_is_refused() {
    let below = tree([
        ("etc", Entry::directory(0o755)),
        (
            "etc/passwd",
            Entry::file("root:x:0:0:root:/root:/bin/bash\n", 0o644),
        ),
        ("etc/group", Entry::file("root:x:0:\n", 0o644)),
        ("etc/example.conf", Entry::file("kept\n", 0o644)),
        ("lib", Entry::symlink("usr/lib")),
        ("usr/lib/x", Entry::file("x", 0o644)),
    ]);
    for (target, why) in [
        ("/opt/example/link", "its link leads to /opt/example/link"),
        ("/opt/example", "its link leads to /opt/example"),
        ("/opt/example/none", "its link leads to /opt/example/none"),
        ("/etc/example.conf", "its link leads to /etc/example.conf"),
        (
            "/opt/example/link/x",
            "its link leads to /opt/example/link/x",
        ),
        ("/lib/x", "its link leads to /lib/x"),
    ] {
        let changes = layer(
            [
                ("etc/pam.d/example", Entry::symlink(target)),
                ("opt/example", Entry::directory(0o755)),
                ("opt/example/link", Entry::symlink("/usr")),
            ],
            &["etc/example.conf"],
        );
        assert_eq!(
            refusals(&lifted_by(&changes, &below, &[], true, &[]).expect_err("refused")),
            [(
                "landed-out-of-place",
                format!(
                    "/etc/pam.d/example may not be laid by this action: {why}, where no file \
                     stands but a link, a directory or nothing, or through a link: no bytes \
                     there can be acknowledged"
                )
            )],
            "{target}"
        );
    }
    let changes = layer([("etc/cron.d/example", Entry::symlink("/opt/a/../b"))], &[]);
    assert_eq!(
        refusals(&lifted_by(&changes, &below, &[], true, &[]).expect_err("refused"))[0].1,
        "/etc/cron.d/example may not be laid by this action: its link climbs back out of a \
         name by .., which the kernel reads through whatever link that name is"
    );
}

/// Verifies: REQ-BUILD-764. Technique: breaker (a directory
/// systemd-tmpfiles makes at every boot, every account may write it;
/// with the sticky bit; not). Oracle: decision 0326 point 14 -- every
/// world-writable path is held, made at boot as laid.
#[test]
fn a_directory_made_at_boot_every_account_may_write_is_held() {
    let changes = layer(
        [(
            "etc/tmpfiles.d/example.conf",
            Entry::file(
                "d /srv/x 0777 root root - -\nd /srv/y 1777 root root -\nd /srv/z 0755 root \
                 root -\n",
                0o644,
            ),
        )],
        &[],
    );
    let lifted = lifted_by(&changes, &below(), &[], true, &[]).expect("held");
    assert_eq!(
        found(&lifted),
        [("world-writable-laid", Some("/srv/x".to_owned()))]
    );
    assert_eq!(
        lifted.findings[0].text,
        "/srv/x (made at every boot by /etc/tmpfiles.d/example.conf) is a directory every \
         account may write, without the sticky bit: any account may change or take away \
         what it holds"
    );
    assert_eq!(lifted.findings[0].facts.as_deref(), Some("mode 0777"));
    assert_eq!(
        lifted.summary(),
        "made 3 directories made at boot; held 1 path every account may write"
    );
}

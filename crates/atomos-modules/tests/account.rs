// SPDX-License-Identifier: Apache-2.0

//! Creating an account by writing the files `useradd` writes.
//!
//! Everything here reads the four files back the way `getent` would — by
//! fields, from the format — rather than asking the module what it wrote. The
//! claim is not "the module appended a line"; it is that a system reading
//! `/etc/passwd`, `/etc/group` and `/etc/shadow` finds an account, in a group
//! of its own, that nothing can log into with a password.

use std::collections::BTreeMap;

use atomos_modulekit::Rootfs;
use atomos_modulekit::rootfs::{Content, Entry, Owner};
use atomos_modules::account::{self, Account, Ids};

/// A base image's four files, roughly as Debian ships them.
///
/// Short, and deliberately not empty: an account module that only works on a
/// blank image is one that works nowhere, and the interesting cases —
/// an id that is taken, a group that is joined, a name that is already there —
/// all need something to be there first.
fn debian() -> Rootfs {
    let files = [
        (
            "etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\n\
             daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
             _apt:x:42:65534::/nonexistent:/usr/sbin/nologin\n\
             nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
            0o644,
            Owner::ROOT,
        ),
        (
            "etc/group",
            "root:x:0:\nadm:x:4:\nsudo:x:27:\nshadow:x:42:\nnogroup:x:65534:\n",
            0o644,
            Owner::ROOT,
        ),
        (
            "etc/shadow",
            "root:*:20714:0:99999:7:::\ndaemon:*:20714:0:99999:7:::\n",
            0o640,
            Owner::user(0, 42),
        ),
        (
            "etc/gshadow",
            "root:*::\nadm:*::\n",
            0o640,
            Owner::user(0, 42),
        ),
    ];

    let entries: BTreeMap<String, Entry> = files
        .into_iter()
        .map(|(path, contents, mode, owner)| {
            (path.to_owned(), Entry::file(contents, mode).owned_by(owner))
        })
        .collect();
    Rootfs::seeded(entries)
}

/// One line of a colon-separated file, by the name in its first field.
fn line(rootfs: &Rootfs, path: &str, name: &str) -> Vec<String> {
    let contents = String::from_utf8(
        rootfs
            .read(path)
            .unwrap_or_else(|| panic!("{path} is not in the image"))
            .to_vec(),
    )
    .expect("a text file");
    contents
        .lines()
        .find(|line| line.split(':').next() == Some(name))
        .unwrap_or_else(|| panic!("{path} has no entry for {name}:\n{contents}"))
        .split(':')
        .map(str::to_owned)
        .collect()
}

fn install(rootfs: &mut Rootfs, account: &Account) -> Ids {
    account::install(rootfs, account).unwrap_or_else(|error| panic!("{error}"))
}

// --- what an account is ------------------------------------------------

#[test]
fn an_account_is_in_passwd_with_a_group_of_its_own() {
    let mut rootfs = debian();
    let ids = install(&mut rootfs, &Account::person("ada"));

    let passwd = line(&rootfs, "/etc/passwd", "ada");
    assert_eq!(passwd[0], "ada");
    assert_eq!(
        passwd[1], "x",
        "the password is in the shadow file or nowhere"
    );
    assert_eq!(passwd[2], ids.uid.to_string());
    assert_eq!(passwd[3], ids.gid.to_string());
    assert_eq!(passwd[5], "/home/ada");
    assert_eq!(passwd[6], "/bin/bash");

    // A group of its own: a shared primary group makes every file a person
    // creates readable by people who were never mentioned.
    let group = line(&rootfs, "/etc/group", "ada");
    assert_eq!(group[2], ids.gid.to_string());
    assert_eq!(group[3], "", "its own group has no other members");
}

#[test]
fn a_person_gets_the_first_id_a_person_can_have() {
    // Deliberately 1000 and not 1001: the base image's ids are all outside the
    // range people get, so the first person is the first id in it (§13 — the
    // same configuration has to produce the same ids).
    let mut rootfs = debian();
    assert_eq!(
        install(&mut rootfs, &Account::person("ada")),
        Ids {
            uid: 1000,
            gid: 1000
        }
    );
    assert_eq!(
        install(&mut rootfs, &Account::person("grace")),
        Ids {
            uid: 1001,
            gid: 1001
        },
        "the second person is the next one, and the first one's id is not reused"
    );
}

#[test]
fn a_service_account_is_in_the_range_the_system_keeps_for_them() {
    // And has no way in at all: no home, and a shell that refuses.
    let mut rootfs = debian();
    let ids = install(&mut rootfs, &Account::service("atomos-dyndns"));
    assert!(
        (100..1000).contains(&ids.uid),
        "a service id is a system id: {ids:?}"
    );

    let passwd = line(&rootfs, "/etc/passwd", "atomos-dyndns");
    assert_eq!(passwd[5], "/nonexistent");
    assert_eq!(passwd[6], "/usr/sbin/nologin");
    assert!(
        !rootfs.exists("/nonexistent"),
        "the home that does not exist is not created, which is the point of it"
    );
}

#[test]
fn nothing_can_log_in_with_a_password_because_there_is_none_to_have() {
    // The one claim that matters more than the others. `!` is not a hash any
    // password produces, so `passwd -S` says L and every tool agrees.
    let mut rootfs = debian();
    install(&mut rootfs, &Account::person("ada"));

    let shadow = line(&rootfs, "/etc/shadow", "ada");
    assert_eq!(shadow[1], "!");
    assert_eq!(
        shadow[2], "",
        "an account with no password has nothing to age"
    );

    let gshadow = line(&rootfs, "/etc/gshadow", "ada");
    assert_eq!(gshadow[1], "!");
}

#[test]
fn the_password_file_keeps_the_mode_and_owner_the_image_gave_it() {
    // The one place where writing a file the way we think it should be written
    // would be exactly wrong: /etc/shadow is 0640 and root:shadow, and a
    // module that rewrote it with a mode of its own would hand it to
    // everybody.
    let mut rootfs = debian();
    install(&mut rootfs, &Account::person("ada"));

    for path in ["/etc/shadow", "/etc/gshadow"] {
        let entry = rootfs.entry(path).expect("still there");
        assert_eq!(
            (entry.mode, entry.owner),
            (0o640, Owner::user(0, 42)),
            "{path}"
        );
    }
    for path in ["/etc/passwd", "/etc/group"] {
        let entry = rootfs.entry(path).expect("still there");
        assert_eq!((entry.mode, entry.owner), (0o644, Owner::ROOT), "{path}");
    }
}

#[test]
fn what_was_in_the_files_is_still_in_them() {
    // Appending, not rewriting: an account module that replaced /etc/passwd
    // would take the base image's own accounts with it, and the first thing to
    // fail would be something unrelated.
    let mut rootfs = debian();
    install(&mut rootfs, &Account::person("ada"));

    assert_eq!(line(&rootfs, "/etc/passwd", "root")[6], "/bin/bash");
    assert_eq!(line(&rootfs, "/etc/passwd", "nobody")[2], "65534");
    assert_eq!(line(&rootfs, "/etc/shadow", "daemon")[1], "*");
    assert_eq!(line(&rootfs, "/etc/group", "sudo")[2], "27");
}

// --- the home directory ------------------------------------------------

#[test]
fn a_home_directory_belongs_to_the_account_and_nobody_else_can_read_it() {
    let mut rootfs = debian();
    let ids = install(&mut rootfs, &Account::person("ada"));

    let home = rootfs.entry("/home/ada").expect("a home");
    assert_eq!(home.content, Content::Directory);
    assert_eq!(home.mode, 0o700);
    assert_eq!(home.owner, Owner::from(ids));
    assert_eq!(
        rootfs.entry("/home").expect("the parent").owner,
        Owner::ROOT,
        "/home itself is root's; only what is in it belongs to a person"
    );
}

#[test]
fn keys_land_where_openssh_looks_at_the_permissions_it_insists_on() {
    // Getting these wrong is a failure at the first login rather than at the
    // build, which is the worst place for it.
    let mut rootfs = debian();
    let ids = install(
        &mut rootfs,
        &Account::person("ada").with_keys(["ssh-ed25519 AAAAC3Nz ada@laptop".to_owned()]),
    );

    let ssh = rootfs.entry("/home/ada/.ssh").expect("the directory");
    assert_eq!((ssh.mode, ssh.owner), (0o700, Owner::from(ids)));

    let keys = rootfs
        .entry("/home/ada/.ssh/authorized_keys")
        .expect("the keys");
    assert_eq!((keys.mode, keys.owner), (0o600, Owner::from(ids)));
    assert_eq!(
        rootfs.read("/home/ada/.ssh/authorized_keys").expect("read"),
        b"ssh-ed25519 AAAAC3Nz ada@laptop\n"
    );
}

#[test]
fn several_keys_are_several_lines_and_no_keys_is_no_file() {
    let mut rootfs = debian();
    install(
        &mut rootfs,
        &Account::person("ada").with_keys([
            "ssh-ed25519 AAAA one".to_owned(),
            "ssh-ed25519 BBBB two".to_owned(),
        ]),
    );
    install(&mut rootfs, &Account::person("grace"));

    assert_eq!(
        rootfs.read("/home/ada/.ssh/authorized_keys").expect("read"),
        b"ssh-ed25519 AAAA one\nssh-ed25519 BBBB two\n"
    );
    assert!(
        !rootfs.exists("/home/grace/.ssh"),
        "an account with no keys gets no .ssh, rather than an empty one"
    );
}

#[test]
fn an_account_can_have_its_home_somewhere_else() {
    // The rich face: a module whose service keeps state in one place asks for
    // it there, and gets the same permissions either way.
    let mut rootfs = debian();
    let ids = install(
        &mut rootfs,
        &Account::service("atomos-agent").at_home("/var/lib/atomos-agent"),
    );

    let home = rootfs.entry("/var/lib/atomos-agent").expect("a home");
    assert_eq!((home.mode, home.owner), (0o700, Owner::from(ids)));
    assert_eq!(
        line(&rootfs, "/etc/passwd", "atomos-agent")[5],
        "/var/lib/atomos-agent"
    );
}

// --- groups ------------------------------------------------------------

#[test]
fn joining_a_group_adds_the_account_to_the_group_that_is_there() {
    let mut rootfs = debian();
    install(
        &mut rootfs,
        &Account::person("ada").in_groups(["sudo".to_owned(), "adm".to_owned()]),
    );

    assert_eq!(line(&rootfs, "/etc/group", "sudo")[3], "ada");
    assert_eq!(line(&rootfs, "/etc/group", "adm")[3], "ada");
    assert_eq!(
        line(&rootfs, "/etc/group", "sudo")[2],
        "27",
        "the group keeps its id"
    );
}

#[test]
fn a_second_member_joins_the_first_rather_than_replacing_them() {
    let mut rootfs = debian();
    install(
        &mut rootfs,
        &Account::person("ada").in_groups(["sudo".to_owned()]),
    );
    install(
        &mut rootfs,
        &Account::person("grace").in_groups(["sudo".to_owned()]),
    );

    assert_eq!(line(&rootfs, "/etc/group", "sudo")[3], "ada,grace");
}

// --- what is refused ---------------------------------------------------

#[test]
fn an_account_the_image_already_has_is_refused_by_name() {
    // Two accounts of one name are the same account only by coincidence.
    let mut rootfs = debian();
    let error = account::install(&mut rootfs, &Account::person("daemon"))
        .expect_err("the base image has daemon");

    let rendered = error.to_string();
    assert!(rendered.contains("daemon"), "{rendered}");
    assert!(rendered.contains("already"), "{rendered}");
}

#[test]
fn a_group_that_is_not_in_the_image_is_a_spelling_mistake_and_says_so() {
    // A group nothing created would otherwise be silently ignored: the account
    // would exist, the membership would not, and nothing would say why.
    let mut rootfs = debian();
    let error = account::install(
        &mut rootfs,
        &Account::person("ada").in_groups(["wheel".to_owned()]),
    )
    .expect_err("there is no wheel group on a Debian system");

    let rendered = error.to_string();
    assert!(rendered.contains("wheel"), "{rendered}");
    assert!(
        !rootfs.exists("/home/ada"),
        "and nothing was created before it was refused"
    );
}

#[test]
fn a_range_with_nothing_left_in_it_says_which_range_and_how_far() {
    // Service ids are 100 to 999, which is a range a machine can genuinely
    // run out of -- a few hundred services and every one of them wanting an
    // account of its own.
    let mut full = String::new();
    for id in 100..1000 {
        use std::fmt::Write as _;
        let _ = writeln!(full, "svc{id}:x:{id}:{id}::/nonexistent:/usr/sbin/nologin");
    }
    let mut rootfs = Rootfs::seeded([("etc/passwd".to_owned(), Entry::file(full, 0o644))].into());

    let error = account::install(&mut rootfs, &Account::service("one-more"))
        .expect_err("there is no id left to give");
    let rendered = error.to_string();
    assert!(rendered.contains("100"), "{rendered}");
    assert!(rendered.contains("999"), "{rendered}");
}

#[test]
fn a_group_id_that_is_taken_is_not_handed_out_twice() {
    // The account's group gets the account's number where it can, because that
    // is what makes a listing readable -- but never where something else has
    // it already.
    let mut rootfs = debian();
    rootfs
        .write("/etc/group", b"root:x:0:\nexisting:x:1000:\n", 0o644)
        .expect("a group file");

    let ids = install(&mut rootfs, &Account::person("ada"));
    assert_eq!(ids.uid, 1000, "the user id is the first one free");
    assert_eq!(
        ids.gid, 1001,
        "and the group id is not 1000, which is taken"
    );
}

#[test]
fn a_file_that_does_not_end_in_a_newline_still_gets_its_line() {
    // A last line without a newline is a file somebody edited by hand, and an
    // account appended to it would otherwise land on the end of somebody
    // else's.
    let mut rootfs = Rootfs::seeded(
        [(
            "etc/passwd".to_owned(),
            Entry::file("root:x:0:0:root:/root:/bin/bash", 0o644),
        )]
        .into(),
    );

    install(&mut rootfs, &Account::person("ada"));
    assert_eq!(line(&rootfs, "/etc/passwd", "root")[6], "/bin/bash");
    assert_eq!(line(&rootfs, "/etc/passwd", "ada")[5], "/home/ada");
}

#[test]
fn a_tree_that_refuses_the_write_says_which_file() {
    // /etc as a symbolic link is what a base image would have to ship for an
    // account to be written somewhere else, and it is refused rather than
    // followed.
    let mut rootfs = Rootfs::new();
    rootfs.link("/etc", "usr/etc").expect("a link");

    let error =
        account::install(&mut rootfs, &Account::person("ada")).expect_err("nothing can be written");
    assert!(error.to_string().contains("/etc/group"), "{error}");
}

#[test]
fn the_base_module_says_so_if_a_step_ever_reaches_it() {
    // Nothing produces one: the users block asks for accounts, and that module
    // calls this one (§5a).
    use atomos_modulekit::{Module as _, Step};

    let mut rootfs = debian();
    let Err(error) =
        account::AccountModule.run(&Step::new("account", "create somebody"), &mut rootfs)
    else {
        panic!("a step for a module with no steps should be refused");
    };
    assert!(error.to_string().contains("contributes none"), "{error}");
    assert!(error.to_string().contains("account::install"), "{error}");
}

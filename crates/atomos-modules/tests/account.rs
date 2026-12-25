// SPDX-License-Identifier: Apache-2.0

//! Creating an account by writing the files `useradd` writes.
//!
//! Everything here reads the four files back the way `getent` would — by
//! fields, from the format — rather than asking the module what it wrote. The
//! claim is not "the module appended a line"; it is that a system reading
//! `/etc/passwd`, `/etc/group` and `/etc/shadow` finds an account, in a group
//! of its own, that nothing can log into with a password.

mod common;

use atomos_accounts::{Malformed, passwd};
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
use atomos_modules::account::{self, Account, Ids};

use common::files::{line, text};

fn install(rootfs: &mut Rootfs, account: &Account) -> Ids {
    account::install(rootfs, account)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

// --- what an account is ------------------------------------------------

#[test]
fn an_account_is_in_passwd_with_a_group_of_its_own() {
    let mut rootfs = common::image();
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
fn an_account_s_user_id_is_read_back_by_its_name_and_a_stranger_has_none() {
    let mut rootfs = common::image();
    let ids = install(&mut rootfs, &Account::person("ada"));
    assert_eq!(account::uid(&rootfs, "ada"), Some(ids.uid));
    assert_eq!(account::uid(&rootfs, "grace"), None);
}

/// Verifies: REQ-PERM-9. Technique: metamorphic. Oracle: relation (each name's ids the
/// same in either order of making).
#[test]
fn a_person_gets_the_id_their_name_leads_to_whoever_came_first() {
    // Not the lowest free one (Q-125): that moved everybody after an account
    // that was removed, and a pool holds its files' owners as numbers.
    let (ada, grace) = (
        Ids {
            uid: 36_398,
            gid: 36_398,
        },
        Ids {
            uid: 47_091,
            gid: 47_091,
        },
    );
    let mut rootfs = common::image();
    assert_eq!(install(&mut rootfs, &Account::person("ada")), ada);
    assert_eq!(install(&mut rootfs, &Account::person("grace")), grace);
    let mut other_way = common::image();
    assert_eq!(install(&mut other_way, &Account::person("grace")), grace);
    assert_eq!(install(&mut other_way, &Account::person("ada")), ada);
}

/// Verifies: REQ-PERM-9. Technique: partition. Oracle: specification.
#[test]
fn an_id_the_image_already_gives_is_passed_for_the_next_free_one() {
    // An account a package made may hold the number a name leads to; the
    // account gets the next one, and the build says so from the tree.
    let mut rootfs = common::image();
    rootfs
        .write(
            "/etc/passwd",
            b"root:x:0:0:root:/root:/bin/bash\nholder:x:36398:36398::/:/bin/sh\n",
            0o644,
        )
        .expect("a passwd file");
    let ids = install(&mut rootfs, &Account::person("ada"));
    assert_eq!((ids.uid, ids.gid), (36_399, 36_399));
    // And one whose entry writes its id (`uid`) is given that one.
    let moved = install(&mut rootfs, &Account::person("grace").wanting(50_000));
    assert_eq!(moved.uid, 50_000);
}

/// Verifies: REQ-PERM-6, REQ-PERM-10. Technique: partition. Oracle: specification.
#[test]
fn an_account_numbered_by_its_name_has_that_number_or_no_image_and_no_other_takes_it() {
    // Decision 0295: the journal's retention takes the steerer's records of
    // the clock by its account's number, in older boots' journals too.
    // svc709's name leads to 469 among services, as the steerer's does:
    // made first, it is given the next free number, and the steerer its own.
    let steerer = Account::service(&atomos_config::accounts::TIME_STEERER);
    let mut rootfs = common::image();
    assert_eq!(
        install(&mut rootfs, &Account::declared_service("svc709")).uid,
        470
    );
    assert_eq!(install(&mut rootfs, &steerer).uid, 469);
    // A number something else holds already -- a package's account -- is
    // no other number for it: the build is refused, saying why.
    let mut held = common::image();
    held.write(
        "/etc/passwd",
        b"root:x:0:0:root:/root:/bin/bash\nholder:x:469:469::/:/bin/sh\n",
        0o644,
    )
    .expect("a passwd file");
    let Err(error) = account::install(&mut held, &steerer) else {
        panic!("the steerer's account made off its number");
    };
    let said = atomos_error::said(&error);
    assert!(
        said.contains(
            "atomos-time-steer is to have the number its name leads to, 469, which holder has: \
             a reader judges its lines in older boots' journals by that number (decision 0295)"
        ),
        "{said}"
    );
    // Nor is it given another number than its name leads to, though asked
    // to be ([`Account::wanting`]): one beside it is refused too.
    let Err(error) = account::install(&mut common::image(), &steerer.wanting(470)) else {
        panic!("the steerer's account made at another number");
    };
    let said = atomos_error::said(&error);
    assert!(
        said.contains(
            "atomos-time-steer is to have the number its name leads to, 469, and was to be given \
             470: a reader judges its lines in older boots' journals by that number (decision \
             0295)"
        ),
        "{said}"
    );
}

#[test]
fn a_service_account_is_in_the_range_the_system_keeps_for_them() {
    // And has no way in at all: no home, and a shell that refuses.
    let mut rootfs = common::image();
    let ids = install(&mut rootfs, &Account::declared_service("atomos-dyndns"));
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

/// Verifies: REQ-PERM-6. Technique: partition. Oracle: specification.
#[test]
fn a_service_user_is_the_same_six_things_every_time() {
    // §12b names them, and a pattern nobody checks is a habit. What this asserts
    // is that asking for a service user is one call rather than six properties
    // somebody assembles -- our own on-target programs are the first customers,
    // and an account bounded the same way every time is what makes "it reaches
    // one secret and one socket" checkable.
    let mut rootfs = common::image();
    let ids = install(&mut rootfs, &Account::declared_service("atomos-dyndns"));

    let passwd = line(&rootfs, "/etc/passwd", "atomos-dyndns");
    let group = line(&rootfs, "/etc/group", "atomos-dyndns");
    let shadow = line(&rootfs, "/etc/shadow", "atomos-dyndns");

    // One: a system account.
    assert!((100..1000).contains(&ids.uid), "{ids:?}");
    // Two: a group of the same name, and only it in there.
    assert_eq!(group[2], ids.gid.to_string());
    assert_eq!(passwd[3], ids.gid.to_string());
    assert_eq!(group[3], "", "nobody else is in it: {group:?}");
    // Three: no password, and none possible.
    assert_eq!(shadow[1], "!");
    // Four: no login shell.
    assert_eq!(passwd[6], "/usr/sbin/nologin");
    // Five: no home directory.
    assert_eq!(passwd[5], "/nonexistent");
    assert!(!rootfs.exists("/nonexistent"));
    // Six: nothing that would let anybody in -- no file of keys for it,
    // where sshd looks, nor anywhere else.
    assert!(!rootfs.exists("/etc/atomos/ssh/atomos-dyndns"));
    assert!(
        !rootfs
            .entries()
            .keys()
            .any(|path| path.contains("atomos-dyndns")
                && (path.contains("authorized_keys") || path.starts_with("etc/atomos/ssh"))),
        "a service user with a key on it is a way in nobody declared"
    );
}

/// Verifies: REQ-PERM-7, REQ-LOGIN-131. Technique: partition. Oracle: specification.
#[test]
fn nothing_can_log_in_with_a_password_because_there_is_none_to_have() {
    // The one claim that matters more than the others. `!` is not a hash any
    // password produces, so every tool that reads the file calls it locked.
    let mut rootfs = common::image();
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
    let mut rootfs = common::image();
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
    // would take the root's own accounts with it, and the first thing to
    // fail would be something unrelated.
    let mut rootfs = common::image();
    install(&mut rootfs, &Account::person("ada"));

    assert_eq!(line(&rootfs, "/etc/passwd", "root")[6], "/bin/bash");
    assert_eq!(line(&rootfs, "/etc/passwd", "nobody")[2], "65534");
    assert_eq!(line(&rootfs, "/etc/shadow", "daemon")[1], "*");
    assert_eq!(line(&rootfs, "/etc/group", "sudo")[2], "27");
}

// --- the home directory ------------------------------------------------

/// Verifies: REQ-PERM-8. Technique: partition. Oracle: specification.
#[test]
fn a_home_directory_belongs_to_the_account_and_nobody_else_can_read_it() {
    let mut rootfs = common::image();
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

/// Verifies: REQ-PERM-30, REQ-LOGIN-92. Technique: partition. Oracle: specification.
#[test]
fn keys_land_in_root_s_file_for_the_account_which_sshd_reads_as_it() {
    // Root's, 0640 and the account's own group's, under /etc: OpenSSH reads
    // it as the account, which may read it and never change it, no other
    // account reads it, and nothing lands in the home, which a filesystem
    // mounted over it would hide. A mode wrong is a failure at the first
    // login rather than at the build, the worst place for it.
    let mut rootfs = common::image();
    let ids = install(&mut rootfs, &Account::person("ada"));
    account::authorise(
        &mut rootfs,
        "ada",
        &["ssh-ed25519 AAAAC3Nz ada@laptop".to_owned()],
    )
    .expect("the keys go in");

    let keys = rootfs.entry("/etc/atomos/ssh/ada").expect("the keys");
    assert_eq!((keys.mode, keys.owner), (0o640, Owner::user(0, ids.gid)));
    assert_eq!(
        rootfs.read("/etc/atomos/ssh/ada").expect("read"),
        b"ssh-ed25519 AAAAC3Nz ada@laptop\n"
    );
    // Root's and written by root alone, as sshd's StrictModes asks of every
    // directory on the way to the file.
    let directory = rootfs.entry("/etc/atomos/ssh").expect("its directory");
    assert_eq!(
        (directory.content.clone(), directory.owner, directory.mode),
        (Content::Directory, Owner::ROOT, 0o755)
    );
    assert!(
        !rootfs.exists("/home/ada/.ssh"),
        "nothing of the keys is in the home"
    );
}

#[test]
fn several_keys_are_several_lines_and_no_keys_is_no_file() {
    let mut rootfs = common::image();
    install(&mut rootfs, &Account::person("ada"));
    account::authorise(
        &mut rootfs,
        "ada",
        &[
            "ssh-ed25519 AAAA one".to_owned(),
            "  ssh-ed25519 BBBB two  ".to_owned(),
        ],
    )
    .expect("the keys go in");
    install(&mut rootfs, &Account::person("grace"));

    assert_eq!(
        rootfs.read("/etc/atomos/ssh/ada").expect("read"),
        b"ssh-ed25519 AAAA one\nssh-ed25519 BBBB two\n"
    );
    assert!(
        !rootfs.exists("/etc/atomos/ssh/grace"),
        "an account with no keys gets no file, rather than an empty one"
    );
}

#[test]
fn keys_for_an_account_that_is_not_there_are_refused() {
    let mut rootfs = common::image();
    let Err(error) = account::authorise(&mut rootfs, "nobody-here", &["k".to_owned()]) else {
        panic!("keys for an account nobody created");
    };
    assert!(
        error.to_string().contains("no such account"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        !rootfs.exists("/etc/atomos/ssh/nobody-here"),
        "nothing written"
    );
}

#[test]
fn a_home_or_keys_the_tree_refuses_say_which_path() {
    // A file where the home goes: a home is not made over it.
    let mut rootfs = common::image();
    rootfs
        .write("/home/ada", b"somebody's file", 0o644)
        .expect("a file");
    let error = account::install(&mut rootfs, &Account::person("ada")).expect_err("no home");
    assert!(
        error.to_string().contains("making /home/ada"),
        "{}",
        atomos_error::said(&error)
    );

    // A link where the keys go: not followed.
    let mut rootfs = common::image();
    install(&mut rootfs, &Account::person("ada"));
    rootfs
        .link("/etc/atomos/ssh/ada", "/root/keys")
        .expect("a link");
    let error = account::authorise(&mut rootfs, "ada", &["k".to_owned()]).expect_err("no keys");
    assert!(
        error.to_string().contains("writing /etc/atomos/ssh/ada"),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-PERM-8. Technique: partition. Oracle: specification.
#[test]
fn an_account_can_have_its_home_somewhere_else() {
    // The rich face: a module whose service keeps state in one place asks for
    // it there, and gets the same permissions either way.
    let mut rootfs = common::image();
    let ids = install(
        &mut rootfs,
        &Account::declared_service("atomos-keyring").at_home("/var/lib/atomos-keyring"),
    );

    let home = rootfs.entry("/var/lib/atomos-keyring").expect("a home");
    assert_eq!((home.mode, home.owner), (0o700, Owner::from(ids)));
    assert_eq!(
        line(&rootfs, "/etc/passwd", "atomos-keyring")[5],
        "/var/lib/atomos-keyring"
    );
}

// --- groups ------------------------------------------------------------

#[test]
fn joining_a_group_adds_the_account_to_the_group_that_is_there() {
    let mut rootfs = common::image();
    install(
        &mut rootfs,
        &Account::person("ada").in_groups(["sudo".to_owned(), "adm".to_owned()]),
    );

    assert_eq!(line(&rootfs, "/etc/group", "sudo")[3], "ada");
    assert_eq!(line(&rootfs, "/etc/group", "adm")[3], "ada");
    // And the other half of the group says the same, as `grpck` asks -- in a
    // file that keeps the root's mode and owner.
    assert_eq!(line(&rootfs, "/etc/gshadow", "adm")[3], "ada");
    let gshadow = rootfs.entry("/etc/gshadow").expect("there");
    assert_eq!(
        (gshadow.mode, gshadow.owner),
        (0o640, atomos_modulekit::rootfs::Owner::user(0, 42))
    );
    assert_eq!(
        line(&rootfs, "/etc/group", "sudo")[2],
        "27",
        "the group keeps its id"
    );
}

/// Verifies: REQ-PERM-28. Technique: partition. Oracle: specification.
#[test]
fn an_account_logged_in_at_by_keys_takes_a_program_atomos_writes_as_its_shell_and_no_other() {
    // CONTRIBUTING "The account pattern": the one case of a shell, the
    // git-shell pattern -- a program directly below /usr/lib/atomos/, the
    // account otherwise the six things every service account is.
    let mut rootfs = common::image();
    install(
        &mut rootfs,
        &Account::service(&atomos_config::accounts::BACKUP_ENDPOINT)
            .restricted_to("/usr/lib/atomos/send-a-backup"),
    );
    let passwd = line(&rootfs, "/etc/passwd", "atomos-backup");
    assert_eq!(passwd[6], "/usr/lib/atomos/send-a-backup");
    assert_eq!(passwd[5], "/nonexistent");
    assert_eq!(line(&rootfs, "/etc/shadow", "atomos-backup")[1], "!");
    for elsewhere in [
        "/bin/sh",
        "/usr/lib/atomos/",
        "/usr/lib/atomos/sub/send-a-backup",
        "/usr/lib/atomosx/send-a-backup",
    ] {
        let mut rootfs = common::image();
        let refused = account::install(
            &mut rootfs,
            &Account::service(&atomos_config::accounts::BACKUP_ENDPOINT).restricted_to(elsewhere),
        )
        .expect_err(elsewhere);
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("an account's one program is a program atomos writes, directly below /usr/lib/atomos/"),
            "{elsewhere}: {said}"
        );
        assert!(
            !text(&rootfs, "/etc/passwd").contains("atomos-backup"),
            "{elsewhere}: refused before anything is written"
        );
    }
}

#[test]
fn a_second_member_joins_the_first_rather_than_replacing_them() {
    let mut rootfs = common::image();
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

#[test]
fn both_halves_of_a_group_join_an_account_to_one_member_list() {
    // group(5) and gshadow(5) write a member list alike; an empty name
    // between two commas is no member in either, so both say one thing.
    let mut rootfs = common::image();
    let group = format!("{}staff:x:50:a,,b\n", text(&rootfs, "/etc/group"));
    let gshadow = format!("{}staff:!::a,,b\n", text(&rootfs, "/etc/gshadow"));
    rootfs
        .write("/etc/group", group.as_bytes(), 0o644)
        .expect("a group file");
    rootfs
        .write("/etc/gshadow", gshadow.as_bytes(), 0o640)
        .expect("a gshadow file");
    install(
        &mut rootfs,
        &Account::person("ada").in_groups(["staff".to_owned()]),
    );

    assert_eq!(line(&rootfs, "/etc/group", "staff")[3], "a,b,ada");
    assert_eq!(line(&rootfs, "/etc/gshadow", "staff")[3], "a,b,ada");
}

// --- what is refused ---------------------------------------------------

#[test]
fn an_account_the_image_already_has_is_refused_by_name() {
    // Two accounts of one name are the same account only by coincidence.
    let mut rootfs = common::image();
    let error =
        account::install(&mut rootfs, &Account::person("daemon")).expect_err("the root has daemon");

    let rendered = error.to_string();
    assert!(rendered.contains("daemon"), "{rendered}");
    assert!(rendered.contains("already"), "{rendered}");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_file_with_a_line_that_is_no_entry_is_refused_and_left_as_it_was() {
    // A line cut short that begins with the name would hide the account the
    // module looks for, and a second `ada` would be appended after it.
    let passwd = "root:x:0:0:root:/root:/bin/bash\nada:x:1000\n";
    let mut rootfs = Rootfs::seeded(
        [
            ("etc/passwd".to_owned(), Entry::file(passwd, 0o644)),
            ("etc/group".to_owned(), Entry::file("root:x:0:\n", 0o644)),
        ]
        .into(),
    )
    .expect("a tree the image can hold");

    let error =
        account::install(&mut rootfs, &Account::person("ada")).expect_err("a line cut short");
    let Error::Accounts { file, source, .. } = &error else {
        panic!("{}", atomos_error::said(&error));
    };
    assert_eq!(*file, "/etc/passwd");
    assert_eq!(
        **source,
        Malformed {
            line: 2,
            source: atomos_accounts::Error::Passwd(passwd::Error::Fields(3)),
        }
    );
    let said = atomos_error::said(&error);
    for part in [
        "/etc/passwd",
        "line 2",
        "passwd(5)",
        "has 3",
        "correct or remove the line: its line 2",
    ] {
        assert!(said.contains(part), "{part} in {said}");
    }
    assert_eq!(text(&rootfs, "/etc/passwd"), passwd, "nothing was added");

    // A group file alike.
    let mut rootfs = Rootfs::seeded(
        [
            (
                "etc/passwd".to_owned(),
                Entry::file("root:x:0:0:root:/root:/bin/bash\n", 0o644),
            ),
            (
                "etc/group".to_owned(),
                Entry::file("root:x:0:\n# a comment\n", 0o644),
            ),
        ]
        .into(),
    )
    .expect("a tree the image can hold");
    let error = account::install(&mut rootfs, &Account::person("ada")).expect_err("a comment");
    assert!(
        matches!(&error, Error::Accounts { file: "/etc/group", source, .. } if source.line == 2),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_name_the_image_has_as_a_group_is_refused_too() {
    // The account's own group takes its name: `adm` would be a second `adm`
    // in /etc/group, and a tool believes whichever line it reads first.
    let mut rootfs = common::image();
    let error = account::install(&mut rootfs, &Account::person("adm"))
        .expect_err("the root has a group adm");
    let rendered = error.to_string();
    assert!(rendered.contains("group called \"adm\""), "{rendered}");
    assert_eq!(
        line(&rootfs, "/etc/group", "adm")[2],
        "4",
        "the one that was there"
    );
    assert!(!rootfs.exists("/home/adm"), "and nothing else was made");
}

/// Verifies: REQ-PERM-5. Technique: partition. Oracle: specification.
#[test]
fn a_group_that_is_not_in_the_image_is_a_spelling_mistake_and_says_so() {
    // A group nothing created would otherwise be silently ignored: the account
    // would exist, the membership would not, and nothing would say why.
    let mut rootfs = common::image();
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

/// Verifies: REQ-PERM-5. Technique: partition. Oracle: specification.
#[test]
fn a_group_a_package_creates_names_the_package_when_it_did_not_come() {
    // The check step lets `docker` through, because docker.io creates it
    // (Q-090); only the image says whether docker.io was installed.
    let mut rootfs = common::image();
    let error = account::install(
        &mut rootfs,
        &Account::person("ada").in_groups(["docker".to_owned()]),
    )
    .expect_err("nothing installed docker.io");
    let rendered = error.to_string();
    assert!(
        rendered.contains("`docker.io` creates it when it is installed"),
        "{rendered}"
    );
}

/// Verifies: REQ-PERM-10. Technique: boundary. Oracle: specification (the range 100 to
/// 999, named).
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_range_with_nothing_left_in_it_says_which_range_and_how_far() {
    // Service ids are 100 to 999, which is a range a machine can genuinely
    // run out of -- a few hundred services and every one of them wanting an
    // account of its own.
    let mut full = String::new();
    for id in 100..1000 {
        use std::fmt::Write as _;
        let _ = writeln!(full, "svc{id}:x:{id}:{id}::/nonexistent:/usr/sbin/nologin");
    }
    let mut rootfs = Rootfs::seeded([("etc/passwd".to_owned(), Entry::file(full, 0o644))].into())
        .expect("a tree the image can hold");

    let error = account::install(&mut rootfs, &Account::declared_service("one-more"))
        .expect_err("there is no id left to give");
    let rendered = error.to_string();
    assert!(rendered.contains("100"), "{rendered}");
    assert!(rendered.contains("999"), "{rendered}");
}

/// Verifies: REQ-PERM-10. Technique: boundary. Oracle: specification (the range 100 to
/// 999, named).
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_group_range_with_nothing_left_in_it_is_said_though_a_user_id_is_free() {
    // The user's id is free, but every service group id is taken: the
    // account's group has none to get, and the refusal names the groups.
    let mut groups = String::new();
    for id in 100..1000 {
        use std::fmt::Write as _;
        let _ = writeln!(groups, "svc{id}:x:{id}:");
    }
    let mut rootfs = Rootfs::seeded(
        [
            (
                "etc/passwd".to_owned(),
                Entry::file("root:x:0:0:root:/root:/bin/sh\n".to_owned(), 0o644),
            ),
            ("etc/group".to_owned(), Entry::file(groups, 0o644)),
        ]
        .into(),
    )
    .expect("a tree the image can hold");

    let error = account::install(&mut rootfs, &Account::declared_service("one-more"))
        .expect_err("there is no group id left to give");
    let rendered = error.to_string();
    assert!(
        rendered.contains("every group id from 100 to 999 is taken, so there is none to give"),
        "{rendered}"
    );
    // A group alone, a device's, finds the same range full, and says so
    // alike.
    let error = account::install_group(&mut rootfs, "atomos-gpio")
        .expect_err("there is no group id left to give");
    let rendered = error.to_string();
    assert!(
        rendered.contains("every group id from 100 to 999 is taken, so there is none to give"),
        "{rendered}"
    );
}

/// Verifies: REQ-PERM-9. Technique: partition. Oracle: specification.
#[test]
fn a_group_id_that_is_taken_is_not_handed_out_twice() {
    // The account's group gets the account's number where it can, because that
    // is what makes a listing readable -- but never where something else has
    // it already.
    let mut rootfs = common::image();
    rootfs
        .write("/etc/group", b"root:x:0:\nexisting:x:36398:\n", 0o644)
        .expect("a group file");

    let ids = install(&mut rootfs, &Account::person("ada"));
    assert_eq!(ids.uid, 36_398, "the user id is the one the name leads to");
    assert_eq!(
        ids.gid, 36_399,
        "and the group id is not 36398, which is taken"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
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
    )
    .expect("a tree the image can hold");

    install(&mut rootfs, &Account::person("ada"));
    assert_eq!(line(&rootfs, "/etc/passwd", "root")[6], "/bin/bash");
    assert_eq!(line(&rootfs, "/etc/passwd", "ada")[5], "/home/ada");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_tree_that_refuses_the_write_says_which_file() {
    // /etc as a symbolic link is what a package would have to ship for an
    // account to be written somewhere else, and it is refused rather than
    // followed.
    let mut rootfs = Rootfs::new();
    rootfs
        .undergo(&[], vec![("etc".to_owned(), Entry::symlink("usr/etc"))])
        .expect("laid as a package lays it");

    let error =
        account::install(&mut rootfs, &Account::person("ada")).expect_err("nothing can be written");
    assert!(
        error.to_string().contains("/etc/group"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn the_base_module_has_no_legacy_part() {
    // Nothing produces a step of its own: the users block asks for accounts,
    // and that module calls this one through `account::install` (§5a). It has
    // no legacy part, so a step naming it reaches no module: the build
    // refuses it.
    use atomos_modulekit::module::Module as _;

    assert!(account::AccountModule.legacy().is_none());
}

// --- over the base laid from the recipes (REQ-PERM-1 as amended 2026-12-24)

/// The sysusers.d(5) files systemd v263's build installed, as its recipe
/// builds it (`tests/fixtures/systemd`).
const SYSTEMD_SYSUSERS: [(&str, &str); 3] = [
    (
        "/usr/lib/sysusers.d/basic.conf",
        include_str!("fixtures/systemd/sysusers.d/basic.conf"),
    ),
    (
        "/usr/lib/sysusers.d/systemd-journal.conf",
        include_str!("fixtures/systemd/sysusers.d/systemd-journal.conf"),
    ),
    (
        "/usr/lib/sysusers.d/systemd-resolve.conf",
        include_str!("fixtures/systemd/sysusers.d/systemd-resolve.conf"),
    ),
];

/// Layer zero laid from the line's systemd recipe: what its build
/// installed, each declared output as declared -- its sysusers.d(5) files
/// those of the real build, every other file holding its path, a directory
/// installed whole holding one file -- and each path it leaves out.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn systemd_base() -> Rootfs {
    let systemd = atomos_base_line::recipes()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .into_iter()
        .find(|recipe| recipe.name.as_str() == "systemd")
        .expect("the line's systemd recipe");
    let mut destination = Rootfs::payload();
    for output in systemd.outputs.all() {
        let path = output.path.to_string();
        match &output.kind {
            atomos_recipe::outputs::Kind::File { .. } => {
                let content = SYSTEMD_SYSUSERS
                    .iter()
                    .find(|(file, _)| *file == path)
                    .map_or_else(
                        || path.as_bytes().to_vec(),
                        |(_, text)| text.as_bytes().to_vec(),
                    );
                destination
                    .put(&path, Entry::file(content, 0o644))
                    .expect("a file");
            }
            atomos_recipe::outputs::Kind::Link { target } => {
                destination.link(&path, target.as_str()).expect("a link");
            }
            atomos_recipe::outputs::Kind::Directory => {
                destination
                    .put(&path, Entry::directory(0o755))
                    .expect("a directory");
                destination
                    .put(&format!("{path}/one"), Entry::file(b"one".to_vec(), 0o644))
                    .expect("a file");
            }
        }
    }
    for left in &systemd.outputs.left_out {
        let path = left.path.to_string();
        destination
            .put(&path, Entry::file(path.as_bytes().to_vec(), 0o644))
            .expect("a file left out");
    }
    let mut rootfs = Rootfs::new();
    atomos_engine::base::lay(
        &mut rootfs,
        &[atomos_engine::base::Built {
            recipe: &systemd,
            destination: &destination,
        }],
        1_766_000_000,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    rootfs
}

/// Requirement: REQ-PERM-1 as amended 2026-12-24 -- an account layer zero
/// laid from the sysusers declarations is taken by name and id: the account
/// module never rewrites or drops it, gives no new account its name or id,
/// and joins it only by adding members. Technique: state transition over
/// the base laid from the line's systemd recipe (the groups base-passwd has
/// no id for -- wheel, empower, clock, input, kvm, render, sgx -- and 65534,
/// which is `nobody` there and `nogroup` in base-passwd). Oracle: the base's
/// lines, read back field by field, before and after.
#[test]
fn an_account_layer_zero_laid_is_taken_by_name_and_id_and_never_rewritten() {
    let mut rootfs = systemd_base();
    let before = |path: &str| text(&rootfs, path);
    let (passwd, group, shadow, gshadow) = (
        before("/etc/passwd"),
        before("/etc/group"),
        before("/etc/shadow"),
        before("/etc/gshadow"),
    );
    for (name, gid) in [
        ("wheel", "11"),
        ("empower", "14"),
        ("clock", "16"),
        ("input", "17"),
        ("kvm", "18"),
        ("render", "19"),
        ("sgx", "23"),
        ("nobody", "65534"),
    ] {
        assert_eq!(line(&rootfs, "/etc/group", name)[2], gid, "{name}");
    }

    let ada = install(
        &mut rootfs,
        &Account::person("ada").in_groups(["kvm".to_owned(), "render".to_owned()]),
    );
    // A service that wants users' id: the user id is free, the group id is
    // users', so its own group takes the next.
    let svc = atomos_config::accounts::Own {
        name: "svc",
        module: "test",
    };
    let service = install(&mut rootfs, &Account::service(&svc).wanting(100));
    assert_eq!(service.uid, 100);
    assert_ne!(service.gid, 100);

    // Every line the base laid is there, in its place, as it was -- but the
    // members the account joined.
    let after_group = text(&rootfs, "/etc/group");
    for (before, after) in group.lines().zip(after_group.lines()) {
        let (Ok(before), Ok(after)) = (
            atomos_accounts::group::read(before),
            atomos_accounts::group::read(after),
        ) else {
            panic!("a line of the base's group is no entry");
        };
        assert_eq!((before.name, before.gid), (after.name, after.gid));
        let joined = if ["kvm", "render"].contains(&before.name) {
            "ada"
        } else {
            ""
        };
        assert_eq!(after.member_list, joined, "{}", before.name);
    }
    assert!(text(&rootfs, "/etc/passwd").starts_with(&passwd));
    assert!(text(&rootfs, "/etc/shadow").starts_with(&shadow));
    let after_gshadow = text(&rootfs, "/etc/gshadow");
    for (before, after) in gshadow.lines().zip(after_gshadow.lines()) {
        let name = before.split(':').next().unwrap_or_default();
        let expected = if ["kvm", "render"].contains(&name) {
            format!("{before}ada")
        } else {
            before.to_owned()
        };
        assert_eq!(after, expected);
    }
    assert_eq!(line(&rootfs, "/etc/passwd", "ada")[2], ada.uid.to_string());
    // The shadow files keep the mode layer zero gave them: root's alone.
    assert_eq!(rootfs.entry("/etc/shadow").map(|entry| entry.mode), Some(0));
    assert_eq!(
        rootfs.entry("/etc/gshadow").map(|entry| entry.mode),
        Some(0)
    );

    // An account of a laid name is refused, never merged into or replaced.
    for name in ["kvm", "nobody", "root"] {
        let refused = account::install(
            &mut rootfs,
            &Account::service(&atomos_config::accounts::Own {
                name,
                module: "test",
            }),
        )
        .expect_err("a laid name");
        assert!(
            atomos_error::said(&refused).contains("already has"),
            "{name}: {}",
            atomos_error::said(&refused)
        );
    }
    assert_eq!(line(&rootfs, "/etc/group", "kvm")[2], "18");
}

#[test]
fn an_account_of_atomos_s_own_is_made_from_its_entry_and_a_family_s_from_a_member_s_name() {
    let mut rootfs = common::image();
    install(
        &mut rootfs,
        &Account::service(&atomos_config::accounts::FEEDS_FETCHER),
    );
    let received = Account::of_family(
        &atomos_config::accounts::BACKUP_RECEIVERS,
        "atomos-receive-2",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    install(&mut rootfs, &received);
    assert_eq!(
        line(&rootfs, "/etc/passwd", "atomos-feeds")[6],
        "/usr/sbin/nologin"
    );
    assert_eq!(
        line(&rootfs, "/etc/passwd", "atomos-receive-2")[6],
        "/usr/sbin/nologin"
    );
    for not in ["atomos-receive-x", "atomos-receive", "nick"] {
        let Err(error) = Account::of_family(&atomos_config::accounts::BACKUP_RECEIVERS, not) else {
            panic!("{not} is no member of the family");
        };
        assert_eq!(
            error.to_string(),
            format!(
                "account: {not:?} is no account of the family \"atomos-receive-\", its name and a \
                 number from one"
            ),
        );
    }
}

#[test]
fn every_account_atomos_makes_names_a_module_of_the_registry() {
    let registry =
        atomos_modules::registry().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for own in atomos_config::accounts::ATOMOS
        .iter()
        .chain(atomos_config::accounts::ATOMOS_FAMILIES)
    {
        assert!(
            registry
                .get(atomos_modulekit::module::ModuleId::new(own.module))
                .is_some(),
            "{} names the module {:?}, which the registry does not hold",
            own.name,
            own.module
        );
    }
    // A project's own services' accounts and groups are the services
    // module's, by the name the build holds the image to them by.
    assert_eq!(
        atomos_modulekit::module::ModuleId::new(atomos_config::accounts::SERVICES_MODULE),
        atomos_modules::services::ID
    );
}

// --- a group alone -----------------------------------------------------

/// Requirement Q-193 (a device's group atomos gives it): a group alone is
/// in `/etc/group` and `/etc/gshadow`, locked, its id from its name in the
/// services' range, and no account of its name is made. Technique:
/// partition -- a new name, a name a group has, a name an account has;
/// oracle: group(5), gshadow(5).
#[test]
fn a_group_alone_is_made_with_no_account_and_read_back_by_its_name() {
    let mut rootfs = common::image();
    let gid = account::install_group(&mut rootfs, "atomos-gpio")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let group = line(&rootfs, "/etc/group", "atomos-gpio");
    assert_eq!(group, ["atomos-gpio", "x", gid.to_string().as_str(), ""]);
    assert_eq!(
        line(&rootfs, "/etc/gshadow", "atomos-gpio"),
        ["atomos-gpio", "!", "", ""]
    );
    assert!(atomos_config::accounts::SERVICES.contains(&gid), "{gid}");
    assert_eq!(account::gid(&rootfs, "atomos-gpio"), Some(gid));
    assert_eq!(account::uid(&rootfs, "atomos-gpio"), None);
    assert_eq!(account::gid(&rootfs, "audio"), Some(29));
    assert_eq!(account::gid(&rootfs, "render"), None);
    // A second time, and the name of an account: refused, never merged.
    for taken in ["atomos-gpio", "audio"] {
        let refused = account::install_group(&mut rootfs, taken).expect_err("refused");
        assert!(
            atomos_error::said(&refused).contains("already has a group called"),
            "{taken}: {}",
            atomos_error::said(&refused)
        );
    }
    install(&mut rootfs, &Account::declared_service("sensor"));
    let refused = account::install_group(&mut rootfs, "sensor").expect_err("refused");
    assert!(
        atomos_error::said(&refused).contains("already has an account called"),
        "{}",
        atomos_error::said(&refused)
    );
}

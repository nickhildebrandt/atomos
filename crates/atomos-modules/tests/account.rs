// SPDX-License-Identifier: Apache-2.0

//! Creating an account by writing the files `useradd` writes.
//!
//! Everything here reads the four files back the way `getent` would — by
//! fields, from the format — rather than asking the module what it wrote. The
//! claim is not "the module appended a line"; it is that a system reading
//! `/etc/passwd`, `/etc/group` and `/etc/shadow` finds an account, in a group
//! of its own, that nothing can log into with a password.

mod base;

use atomos_modulekit::Build;
use atomos_modulekit::Rootfs;
use atomos_modulekit::rootfs::{Content, Entry, Owner};
use atomos_modulekit::sandbox::Refusing;
use atomos_modules::account::{self, Account, Ids};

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
    let mut rootfs = base::image();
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
    let mut rootfs = base::image();
    assert_eq!(install(&mut rootfs, &Account::person("ada")), ada);
    assert_eq!(install(&mut rootfs, &Account::person("grace")), grace);
    let mut other_way = base::image();
    assert_eq!(install(&mut other_way, &Account::person("grace")), grace);
    assert_eq!(install(&mut other_way, &Account::person("ada")), ada);
}

#[test]
fn an_id_the_image_already_gives_is_passed_for_the_next_free_one() {
    // An account a package made may hold the number a name leads to; the
    // account gets the next one, and the build says so from the tree.
    let mut rootfs = base::image();
    rootfs
        .write(
            "/etc/passwd",
            b"root:x:0:0:root:/root:/bin/bash\nholder:x:36398:36398::/:/bin/sh\n",
            0o644,
        )
        .expect("a passwd file");
    let ids = install(&mut rootfs, &Account::person("ada"));
    assert_eq!((ids.uid, ids.gid), (36_399, 36_399));
    // And one the configuration moved is given where it was moved to.
    let moved = install(&mut rootfs, &Account::person("grace").wanting(50_000));
    assert_eq!(moved.uid, 50_000);
}

#[test]
fn a_service_account_is_in_the_range_the_system_keeps_for_them() {
    // And has no way in at all: no home, and a shell that refuses.
    let mut rootfs = base::image();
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
fn a_service_user_is_the_same_six_things_every_time() {
    // §12b names them, and a pattern nobody checks is a habit. What this asserts
    // is that asking for a service user is one call rather than six properties
    // somebody assembles -- our own on-target programs are the first customers,
    // and an account bounded the same way every time is what makes "it reaches
    // one secret and one socket" checkable.
    let mut rootfs = base::image();
    let ids = install(&mut rootfs, &Account::service("atomos-dyndns"));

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
    // Six: nothing that would let anybody in.
    assert!(!rootfs.exists("/nonexistent/.ssh/authorized_keys"));
    assert!(
        !rootfs
            .entries()
            .keys()
            .any(|path| path.contains("atomos-dyndns") && path.contains("authorized_keys")),
        "a service user with a key on it is a way in nobody declared"
    );
}

#[test]
fn nothing_can_log_in_with_a_password_because_there_is_none_to_have() {
    // The one claim that matters more than the others. `!` is not a hash any
    // password produces, so `passwd -S` says L and every tool agrees.
    let mut rootfs = base::image();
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
    let mut rootfs = base::image();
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
    let mut rootfs = base::image();
    install(&mut rootfs, &Account::person("ada"));

    assert_eq!(line(&rootfs, "/etc/passwd", "root")[6], "/bin/bash");
    assert_eq!(line(&rootfs, "/etc/passwd", "nobody")[2], "65534");
    assert_eq!(line(&rootfs, "/etc/shadow", "daemon")[1], "*");
    assert_eq!(line(&rootfs, "/etc/group", "sudo")[2], "27");
}

// --- the home directory ------------------------------------------------

#[test]
fn a_home_directory_belongs_to_the_account_and_nobody_else_can_read_it() {
    let mut rootfs = base::image();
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
    let mut rootfs = base::image();
    let ids = install(&mut rootfs, &Account::person("ada"));
    account::authorize(
        &mut rootfs,
        "ada",
        &["ssh-ed25519 AAAAC3Nz ada@laptop".to_owned()],
    )
    .expect("the keys go in");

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
    let mut rootfs = base::image();
    install(&mut rootfs, &Account::person("ada"));
    account::authorize(
        &mut rootfs,
        "ada",
        &[
            "ssh-ed25519 AAAA one".to_owned(),
            "ssh-ed25519 BBBB two".to_owned(),
        ],
    )
    .expect("the keys go in");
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
fn keys_for_an_account_that_is_not_there_or_has_no_home_are_refused() {
    let mut rootfs = base::image();
    let Err(error) = account::authorize(&mut rootfs, "nobody-here", &["k".to_owned()]) else {
        panic!("keys for an account nobody created");
    };
    assert!(error.to_string().contains("no such account"), "{error}");

    install(&mut rootfs, &Account::service("svc"));
    let Err(error) = account::authorize(&mut rootfs, "svc", &["k".to_owned()]) else {
        panic!("keys for an account with no home");
    };
    assert!(error.to_string().contains("is not a directory"), "{error}");
}

#[test]
fn a_home_or_keys_the_tree_refuses_say_which_path() {
    // A file where the home goes: a home is not made over it.
    let mut rootfs = base::image();
    rootfs
        .write("/home/ada", b"somebody's file", 0o644)
        .expect("a file");
    let error = account::install(&mut rootfs, &Account::person("ada")).expect_err("no home");
    assert!(error.to_string().contains("making /home/ada"), "{error}");

    // A link where `.ssh` goes, and then where the keys go: neither followed.
    let mut rootfs = base::image();
    install(&mut rootfs, &Account::person("ada"));
    rootfs.link("/home/ada/.ssh", "/root/.ssh").expect("a link");
    let error = account::authorize(&mut rootfs, "ada", &["k".to_owned()]).expect_err("no .ssh");
    assert!(
        error.to_string().contains("making /home/ada/.ssh"),
        "{error}"
    );
    rootfs.remove("/home/ada/.ssh").expect("taken away");
    rootfs
        .link("/home/ada/.ssh/authorized_keys", "/root/keys")
        .expect("a link");
    let error = account::authorize(&mut rootfs, "ada", &["k".to_owned()]).expect_err("no keys");
    assert!(
        error
            .to_string()
            .contains("writing /home/ada/.ssh/authorized_keys"),
        "{error}"
    );
}

#[test]
fn an_account_can_have_its_home_somewhere_else() {
    // The rich face: a module whose service keeps state in one place asks for
    // it there, and gets the same permissions either way.
    let mut rootfs = base::image();
    let ids = install(
        &mut rootfs,
        &Account::service("atomos-keyring").at_home("/var/lib/atomos-keyring"),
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
    let mut rootfs = base::image();
    install(
        &mut rootfs,
        &Account::person("ada").in_groups(["sudo".to_owned(), "adm".to_owned()]),
    );

    assert_eq!(line(&rootfs, "/etc/group", "sudo")[3], "ada");
    assert_eq!(line(&rootfs, "/etc/group", "adm")[3], "ada");
    // And the other half of the group says the same, as `grpck` asks -- in a
    // file that keeps the base image's mode and owner.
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

#[test]
fn a_second_member_joins_the_first_rather_than_replacing_them() {
    let mut rootfs = base::image();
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
    let mut rootfs = base::image();
    let error = account::install(&mut rootfs, &Account::person("daemon"))
        .expect_err("the base image has daemon");

    let rendered = error.to_string();
    assert!(rendered.contains("daemon"), "{rendered}");
    assert!(rendered.contains("already"), "{rendered}");
}

#[test]
fn a_name_the_image_has_as_a_group_is_refused_too() {
    // The account's own group takes its name: `adm` would be a second `adm`
    // in /etc/group, and a tool believes whichever line it reads first.
    let mut rootfs = base::image();
    let error = account::install(&mut rootfs, &Account::person("adm"))
        .expect_err("the base image has a group adm");
    let rendered = error.to_string();
    assert!(rendered.contains("group called \"adm\""), "{rendered}");
    assert_eq!(
        line(&rootfs, "/etc/group", "adm")[2],
        "4",
        "the one that was there"
    );
    assert!(!rootfs.exists("/home/adm"), "and nothing else was made");
}

#[test]
fn a_group_that_is_not_in_the_image_is_a_spelling_mistake_and_says_so() {
    // A group nothing created would otherwise be silently ignored: the account
    // would exist, the membership would not, and nothing would say why.
    let mut rootfs = base::image();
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
fn a_group_a_package_creates_names_the_package_when_it_did_not_come() {
    // The check step lets `docker` through, because docker.io creates it
    // (Q-090); only the image says whether docker.io was installed.
    let mut rootfs = base::image();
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
    let mut rootfs = Rootfs::seeded([("etc/passwd".to_owned(), Entry::file(full, 0o644))].into())
        .expect("a tree the image can hold");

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
    let mut rootfs = base::image();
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

    let mut rootfs = base::image();
    let Err(error) = account::AccountModule.run(
        &Step::new(
            "account",
            "create somebody",
            atomos_modulekit::Limit::minutes(1),
        ),
        &mut Build {
            image: &mut rootfs,
            sources: &base::nothing_to_read(),
            sandbox: &Refusing,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
            builds: &atomos_modulekit::builds::NoBuilds,
        },
    ) else {
        panic!("a step for a module with no steps should be refused");
    };
    assert!(error.to_string().contains("contributes none"), "{error}");
    assert!(error.to_string().contains("account::install"), "{error}");
}

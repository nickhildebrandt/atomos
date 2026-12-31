// SPDX-License-Identifier: Apache-2.0

//! The tree a sandbox keeps from one run to the next (Q-117): the image at
//! every run, what comes back what changed and nothing else, a failed run
//! changing nothing, and no link in it leading what the sandbox does out
//! of it.

use std::path::{Path, PathBuf};

use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};

use super::{
    ROOM, Ran as _, directories, path_only, sandbox_in, sandbox_with, shell, with_a_shell,
};

/// Everything a program sees of the tree but `/proc`, `/sys` and `/dev`, in
/// path order -- each path's kind, mode and owner, a file's names and
/// contents, a link's target -- written to `/seen`, which it leaves out.
const LISTING: &str = "set -e
    cd /
    find . -xdev | grep -v -E '^\\./(proc|sys|dev|seen)(/|$)|^\\.$' | sort | while read -r p; do
      stat -c '%n %F %a %u %g' \"$p\"
      if [ -L \"$p\" ]; then readlink \"$p\"
      elif [ -f \"$p\" ]; then stat -c '%h' \"$p\"; md5sum < \"$p\"; fi
    done > /seen";

/// The tree kept from one run to the next is the image at every run (Q-117):
/// after programs changed it in every way a filesystem can be changed, and a
/// module changed it between two runs, what the next run's programs see is
/// what a sandbox that writes the image out whole shows them.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
pub(super) fn kept_is_the_image(work: &Path) {
    let sandbox = sandbox_in(&work.join("kept"));
    let mut tree = with_a_shell();
    let a_name_of = |file: &str| Entry {
        content: Content::HardLink(file.to_owned()),
        ..Entry::file("", 0o644)
    };
    tree.put("/usr/lib/one", Entry::file("old\n", 0o644))
        .expect("written");
    tree.put("/usr/lib/two", a_name_of("usr/lib/one"))
        .expect("linked");
    for (path, contents) in [
        ("/srv/old/deep/file", "deep"),
        ("/srv/moved/x", "x"),
        ("/srv/replaced/inner", "inner"),
    ] {
        tree.write(path, contents.as_bytes(), 0o644)
            .expect("written");
    }

    sandbox
        .run(
            &mut tree,
            &shell(
                "set -e
                 echo new >> /usr/lib/one
                 rm /etc/hostname
                 rm -rf /srv/old && mkdir /srv/old && echo fresh > /srv/old/only
                 mv /srv/moved /srv/elsewhere
                 rm -rf /srv/replaced && echo now a file > /srv/replaced
                 chmod 0600 /etc/owned-by-somebody
                 chown 42:42 /usr/bin/labelled
                 mkdir -p /var/lib/made && ln /usr/bin/restricted /var/lib/made/again
                 ln -s ../../../usr/bin/busybox /var/lib/made/link",
            ),
            (&path_only(), ROOM),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

    // As the overlay showed the programs.
    assert_eq!(tree.read("/usr/lib/one").expect("a file"), b"old\nnew\n");
    assert_eq!(
        tree.read("/usr/lib/two").expect("a file of its own now"),
        b"old\n",
        "the name nobody wrote through keeps what the file held"
    );
    assert!(!tree.exists("/etc/hostname"));
    assert!(
        !tree.exists("/srv/old/deep"),
        "the directory made again is new"
    );
    assert_eq!(tree.read("/srv/old/only").expect("a file"), b"fresh\n");
    assert!(tree.exists("/srv/elsewhere/x") && !tree.exists("/srv/moved"));
    assert_eq!(tree.read("/srv/replaced").expect("a file"), b"now a file\n");
    assert!(!tree.exists("/srv/replaced/inner"));
    let somebody = tree.entry("/etc/owned-by-somebody").expect("there");
    assert_eq!(
        (somebody.mode, somebody.owner),
        (0o600, Owner::user(42, 42))
    );
    let labelled = tree.entry("/usr/bin/labelled").expect("there");
    assert_eq!(labelled.owner, Owner::user(42, 42));
    assert_eq!(labelled.xattrs["user.atomos"], [1, 2, 3]);
    assert_eq!(
        tree.entry("/usr/bin/restricted").expect("there").mode,
        0o750
    );
    assert_eq!(
        tree.entry("/var/lib/made/again").expect("there").content,
        Content::HardLink("usr/bin/restricted".to_owned())
    );

    // Between the two runs, as modules do.
    tree.write("/etc/motd", b"from a module\n", 0o644)
        .expect("written");
    tree.remove("/srv/elsewhere").expect("removed");
    tree.put(
        "/etc/owned-by-somebody",
        Entry::file("rewritten\n", 0o640).owned_by(Owner::user(42, 42)),
    )
    .expect("written");
    tree.put("/usr/lib/three", a_name_of("usr/lib/one"))
        .expect("linked");

    sandbox
        .run(&mut tree, &shell(LISTING), (&path_only(), ROOM))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let kept = tree.read("/seen").expect("a listing").to_vec();

    let mut whole = Rootfs::seeded(tree.entries().clone()).expect("the same image");
    sandbox_in(&work.join("whole"))
        .run(&mut whole, &shell(LISTING), (&path_only(), ROOM))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let seen = String::from_utf8_lossy(&kept);
    assert_eq!(
        seen,
        String::from_utf8_lossy(whole.read("/seen").expect("a listing")),
        "what the kept tree showed, against the image written out whole"
    );
    assert!(seen.contains("./etc/motd regular file"), "{seen}");
    assert!(!seen.contains("./srv/elsewhere"), "{seen}");

    // And the kept tree goes with the sandbox, owners that only exist in a
    // namespace and all.
    drop(sandbox);
    assert_eq!(directories(&work.join("kept")), Vec::<PathBuf>::new());
}

/// What comes back is what the programs changed, not the tree: a file they
/// appended to is the step's one change, though the overlay copied the
/// directory above it up too, and a run that changes nothing changes nothing.
pub(super) fn only_what_changed(work: &Path) {
    let sandbox = sandbox_in(work);
    let mut tree = with_a_shell();
    let record = tree.recorded();
    // The first run makes somewhere to mount /proc, /sys and /dev in an image
    // that has none, as a root filesystem needs; then it has.
    sandbox
        .run(&mut tree, &shell("true"), (&path_only(), ROOM))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        record
            .take_changes(&mut tree)
            .expect("in its record's custody")
            .into_iter()
            .collect::<Vec<_>>(),
        ["dev", "proc", "sys"]
    );
    sandbox
        .run(
            &mut tree,
            &shell("echo more >> /etc/hostname && cat /usr/bin/busybox > /dev/null"),
            (&path_only(), ROOM),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        record
            .take_changes(&mut tree)
            .expect("in its record's custody")
            .into_iter()
            .collect::<Vec<_>>(),
        ["etc/hostname"]
    );
    sandbox
        .run(
            &mut tree,
            &shell("cat /etc/hostname > /dev/null"),
            (&path_only(), ROOM),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        record
            .take_changes(&mut tree)
            .expect("in its record's custody")
            .is_empty()
    );
}

/// A run that fails leaves the image as it was, and the run after it starts
/// from the image -- not from what the failed one left on disk, nor from the
/// owners it gave links. And a link the image already had, given away, is a
/// change like any other.
pub(super) fn a_failed_run_changes_nothing(work: &Path) {
    let sandbox = sandbox_in(work);
    let mut tree = with_a_shell();
    let record = tree.recorded();
    sandbox
        .run(
            &mut tree,
            &shell("echo one > /first && ln -s x /given && ln -s y /kept"),
            (&path_only(), ROOM),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    record
        .take_changes(&mut tree)
        .expect("in its record's custody");

    sandbox
        .run(
            &mut tree,
            &shell("chown -h 42:43 /given"),
            (&path_only(), ROOM),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        tree.entry("/given").map(|entry| entry.owner),
        Some(Owner::user(42, 43)),
        "a link of the image given away"
    );
    record
        .take_changes(&mut tree)
        .expect("in its record's custody");

    let failed = sandbox.run(
        &mut tree,
        &shell(
            "echo two > /second && rm /first && chown -h 0:0 /given \\
             && chown -h 42:43 /kept && exit 3",
        ),
        (&path_only(), ROOM),
    );
    assert!(failed.is_err());
    assert!(tree.changes().is_empty(), "{:?}", tree.changes());
    assert!(tree.exists("/first"));

    sandbox
        .run(
            &mut tree,
            &shell(
                "test -e /first && test ! -e /second && echo three > /third \\
                 && test \"$(stat -c %u:%g /given)\" = 42:43 \\
                 && test \"$(stat -c %u:%g /kept)\" = 0:0",
            ),
            (&path_only(), ROOM),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(tree.exists("/third"));
}

/// A directory beside the sandbox's, with a file in it that has to be there
/// afterwards, as it was: what a link out of the tree would reach.
pub(super) fn outside(work: &Path) -> PathBuf {
    let outside = work.join("outside");
    std::fs::create_dir_all(&outside).expect("a directory outside");
    // Setuid, which a chown would take away.
    atomos_testkit_programs::executable::write(outside.join("precious"), b"stays", 0o4755);
    outside
}

pub(super) fn untouched(outside: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let precious = outside.join("precious");
    assert_eq!(
        std::fs::read(&precious).expect("still there"),
        b"stays",
        "the file outside is gone"
    );
    assert_eq!(
        std::fs::metadata(&precious)
            .expect("still there")
            .permissions()
            .mode()
            & 0o7777,
        0o4755,
        "the file outside was given away"
    );
}

/// The process that reads back and folds in does not stand in the tree, so an
/// absolute link there would be the build machine's path. A program replacing
/// such a link with a directory, and a module doing the same between two runs,
/// reach nothing outside the tree.
pub(super) fn no_link_leads_out(work: &Path) {
    let outside = outside(work);
    let sandbox = sandbox_in(&work.join("sandboxes"));
    let mut tree = with_a_shell();
    tree.link("/var-run", outside.to_str().expect("text"))
        .expect("linked");
    tree.link("/elsewhere", outside.to_str().expect("text"))
        .expect("linked");
    sandbox
        .run(
            &mut tree,
            &shell("rm /var-run && mkdir /var-run && touch /var-run/new"),
            (&path_only(), ROOM),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    untouched(&outside);
    assert!(tree.exists("/var-run/new"));

    // Between two runs, as a module would: the link a directory, a file in it
    // written and taken away again.
    tree.remove("/elsewhere").expect("removed");
    tree.directory("/elsewhere", 0o755, Owner::ROOT)
        .expect("made");
    tree.write("/elsewhere/precious", b"brief", 0o644)
        .expect("written");
    tree.remove("/elsewhere/precious").expect("removed");
    sandbox
        .run(
            &mut tree,
            &shell("test -d /elsewhere"),
            (&path_only(), ROOM),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    untouched(&outside);
}

/// A program can take the package cache's bind away and leave a link in its
/// place; the cache is handed back where it is, and the link leads nowhere.
pub(super) fn the_cache_is_handed_back_where_it_is(work: &Path) {
    let outside = outside(work);
    let packages = work.join("packages");
    let script = format!(
        "umount /var/cache/atomos/packages; rm -rf /var/cache/atomos/packages && \
         ln -s {} /var/cache/atomos/packages",
        outside.display()
    );
    let ran = sandbox_with(&work.join("sandboxes"), &packages).ran(
        with_a_shell(),
        &shell(&script),
        &path_only(),
    );
    untouched(&outside);
    // Refused or not, the link reached nothing: what it says is the sandbox's.
    drop(ran);
}

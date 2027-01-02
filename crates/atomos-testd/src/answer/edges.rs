// SPDX-License-Identifier: Apache-2.0

//! The tests of the daemon's answers where what it reads cannot be judged:
//! a request a signal interrupts, an access list without its entry or not
//! in the kernel's form, a zone `date` did not say twice alike, a kept
//! machine ID that cannot be read, a keymap without characters, the
//! kernel's trees left unwalked, and a command's excluded needle -- each
//! said as the failure it is, never a pass.

#[cfg(test)]
mod tests {
    use crate::answer::tests::{STARTED_ID, a_started_machine, claim};
    use crate::answer::{Answer, about, value};

    /// Technique: state-transition. Oracle: specification.
    ///
    /// The request is sent whatever signal comes meanwhile (`sent_through`).
    ///
    /// The cases: interrupted, then sent; refused at once.
    ///
    /// Decided by: signal(7), an interrupted call is made again; any other failure is the
    /// call's answer.
    #[test]
    fn a_request_interrupted_by_a_signal_is_sent_again_and_a_refusal_is_not() {
        let mut answers = vec![
            Ok(48),
            Err(std::io::Error::from(std::io::ErrorKind::Interrupted)),
            Err(std::io::Error::from(std::io::ErrorKind::Interrupted)),
        ];
        let mut asked = 0;
        let sent = crate::answer::sent_through(|| {
            asked += 1;
            answers.pop().expect("asked no more than answered")
        });
        assert_eq!(sent.map_err(|error| error.kind()), Ok(48));
        assert_eq!(asked, 3);
        let mut asked = 0;
        let refused = crate::answer::sent_through(|| {
            asked += 1;
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        });
        assert_eq!(
            refused.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::PermissionDenied)
        );
        assert_eq!(asked, 1);
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// docs/boot/testd.md, `file-acl`: a list that does not hold the entry is a failure that
    /// says the list it is, and a path that keeps none says so.
    ///
    /// The cases: a list of entries without the one claimed, the same with it, and a path
    /// with no list asked as a claim.
    ///
    /// Decided by: the list as `entries` writes it, `getfacl`'s form, of the bytes the
    /// kernel keeps (acl(5), version 2).
    #[test]
    fn an_access_control_list_without_the_entry_says_the_list_it_is() {
        use crate::answer::{acl_judged, acl_read};
        let mut stored = 2u32.to_le_bytes().to_vec();
        for (tag, bits, id) in [
            (1u16, 7u16, u32::MAX),
            (4, 5, u32::MAX),
            (0x10, 5, u32::MAX),
            (0x20, 5, u32::MAX),
        ] {
            stored.extend(tag.to_le_bytes());
            stored.extend(bits.to_le_bytes());
            stored.extend(id.to_le_bytes());
        }
        let listed = "user::rwx,group::r-x,mask::r-x,other::r-x";
        let path = "/var/log/journal";
        let read = || acl_read(path, Ok(stored.clone()));
        assert_eq!(
            acl_judged(path, "group:4243:r-x", read()),
            Answer::Failed(format!("{path}'s access control list is {listed}"))
        );
        assert_eq!(
            acl_judged(path, "mask::r-x", read()),
            Answer::Ok(value(listed))
        );
        // A directory of the test's own keeps no list: asked as the claim,
        // it is said to have none.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-acl-")
            .tempdir()
            .expect("a directory of the test's own");
        let bare = temporary.path().display().to_string();
        assert_eq!(
            about(&claim("file-acl", &[&bare, "mask::r-x"])),
            Answer::Failed(format!("{bare} has no access control list"))
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// A list that is not the kernel's form is said, never read as empty.
    ///
    /// The cases: a value of another version.
    ///
    /// Decided by: acl(5)'s xattr form, version 2 -- the kernel stores no other, so the value
    /// is handed in as read.
    #[test]
    fn a_list_not_in_the_kernel_s_form_is_said_to_be_none_it_writes() {
        assert_eq!(
            crate::answer::acl_read("/a", Ok(1u32.to_le_bytes().to_vec())),
            Err(Answer::Failed(
                "/a's access control list is not one the kernel writes".to_owned()
            ))
        );
        assert_eq!(
            crate::answer::acl_read("/a", Err(atomos_syscall_process::Errno::NODATA)),
            Ok(Vec::new())
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// docs/boot/testd.md, `timezone`: a zone that cannot be compared is a failure, never a
    /// pass.
    ///
    /// The cases: of what `date` gave: not run, nothing printed, the same, another.
    ///
    /// Decided by: the claim's text -- the machine's time and the zone's agree.
    #[test]
    fn a_zone_is_held_only_where_date_said_the_same_time_twice() {
        use atomos_syscall_process::supervision::{Error, Exit, Said};
        let printed = |said: &str| {
            Ok(Said {
                exit: Exit::Code(0),
                output: said.as_bytes().to_vec(),
                errors: Vec::new(),
            })
        };
        let gone = || {
            Err(Error::Start {
                program: "date +%z %Z".to_owned(),
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            })
        };
        assert_eq!(
            crate::answer::zoned("UTC", gone(), printed("+0000 UTC\n")),
            Answer::Failed("date could not be run, so the zone is a guess".to_owned())
        );
        assert_eq!(
            crate::answer::zoned("UTC", printed("+0000 UTC\n"), gone()),
            Answer::Failed("date could not be run, so the zone is a guess".to_owned())
        );
        assert_eq!(
            crate::answer::zoned("UTC", printed("\n"), printed("")),
            Answer::Failed("date said nothing about the time".to_owned())
        );
        assert_eq!(
            crate::answer::zoned("UTC", printed("+0000 UTC\n"), printed("+0000 UTC")),
            Answer::Ok(value("+0000 UTC"))
        );
        assert_eq!(
            crate::answer::zoned("Asia/Tokyo", printed("+0000 UTC"), printed("+0900 JST")),
            Answer::Failed(
                "this machine says \"+0000 UTC\" and Asia/Tokyo is \"+0900 JST\"".to_owned()
            )
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// docs/boot/testd.md, `machine-id-kept`: a journal that cannot be read, and a machine ID
    /// that cannot, are failures that say which.
    ///
    /// The cases: of the two reads.
    ///
    /// Decided by: the claim's text -- nothing read is nothing kept.
    #[test]
    fn a_kept_id_that_cannot_be_read_is_said_to_be_unread() {
        use crate::answer::id_kept_by;
        let machine = a_started_machine();
        let root = machine.path();
        let kept = format!("the machine ID is {STARTED_ID}, kept on sda1\n");
        std::fs::create_dir_all(root.join("etc")).expect("made");
        std::fs::write(root.join("etc/machine-id"), format!("{STARTED_ID}\n")).expect("written");
        assert_eq!(
            id_kept_by(Ok(kept.clone()), root),
            Answer::Ok(value(
                "the ID the machine runs with is the one kept on sda1, at /efi, the ESP of sda, the \
                 disk the running root is read from"
            ))
        );
        assert_eq!(
            id_kept_by(Err("journalctl could not be run".to_owned()), root),
            Answer::Failed("journalctl could not be run".to_owned())
        );
        std::fs::remove_file(root.join("etc/machine-id")).expect("removed");
        let Answer::Failed(why) = id_kept_by(Ok(kept), root) else {
            panic!("an ID that could not be read was kept");
        };
        assert!(
            why.starts_with("/etc/machine-id could not be read: ") && why.ends_with("(os error 2)"),
            "{why}"
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// docs/boot/testd.md, the keymap's row: nothing to compare is not agreement, and keys only
    /// one side binds are not compared.
    ///
    /// The cases: a console with no character, a compiled map with none, a console without a
    /// key the map binds.
    ///
    /// Decided by: the specification's "false when either cannot be read".
    #[test]
    fn a_keymap_with_no_character_on_either_side_is_no_agreement() {
        use crate::answer::keymap_held;
        // In /tmp itself (§5d rule 31), as the answers' other tests make theirs.
        let directory = atomos_testkit::shallow::read_back("testd-empty-sides")
            .expect("a directory of the test's own");
        let at = directory.place();
        let console = at.join("console");
        let console_said = console.to_string_lossy().into_owned();
        let compiled = |text: &str| {
            std::fs::write(at.join("cached_UTF-8_del.kmap"), text).expect("written");
            let gzipped = atomos_testkit::run::command("gzip")
                .args(["-f", "-n"])
                .arg(at.join("cached_UTF-8_del.kmap"))
                .status()
                .expect("gzip runs");
            assert!(gzipped.success());
        };
        compiled("keycode 16 = +U+0071\nkeycode 17 = +U+0077\n");
        std::fs::write(&console, "keycode 1 = Escape\n").expect("written");
        assert_eq!(
            keymap_held("de", at, &["cat", &console_said]),
            Answer::Failed("the console has no keymap loaded at all".to_owned())
        );
        // A console that binds one of the two: the other is not compared.
        std::fs::write(&console, "keycode 16 = +0x0b71\n").expect("written");
        assert_eq!(
            keymap_held("de", at, &["cat", &console_said]),
            Answer::Ok(value("1 of 1 keys loaded as de compiled them"))
        );
        compiled("keycode 1 = Escape\n");
        assert_eq!(
            keymap_held("de", at, &["cat", &console_said]),
            Answer::Failed("de compiled to no characters at all".to_owned())
        );
    }

    /// Technique: boundary. Oracle: specification.
    ///
    /// A keymap line is read only where it binds a keycode.
    ///
    /// The cases: a keycode line without its `=`.
    ///
    /// Decided by: the keymap's grammar, keymaps(5): `keycode N = ...`.
    #[test]
    fn a_keycode_without_its_binding_binds_nothing() {
        assert!(crate::answer::characters("keycode 30\nkeycode 30 0x0061\n").is_empty());
        assert_eq!(crate::answer::characters("keycode 30 = 0x0061\n").len(), 1);
    }

    /// Technique: boundary. Oracle: specification.
    ///
    /// The walk for a private key never walks the kernel's trees.
    ///
    /// The cases: the root of each of the kernel's trees.
    ///
    /// Decided by: `NOT_THE_IMAGE`.
    #[test]
    fn the_kernel_s_trees_are_not_walked() {
        for kernel in ["/proc", "/sys", "/dev", "/run"] {
            assert_eq!(
                crate::answer::private_key_under(std::path::Path::new(kernel), &[])
                    .map(|looked| looked.key),
                Ok(None),
                "{kernel}"
            );
        }
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// docs/boot/testd.md, `command-excludes`: a command that worked and printed the needle
    /// fails the claim, and the failure says the command whole and the needle.
    ///
    /// The cases: a command that worked, whose output holds the needle.
    ///
    /// Decided by: the claim's text -- the command's output has to be without the needle.
    #[test]
    fn an_excluded_needle_the_command_printed_is_said_with_the_command() {
        assert_eq!(
            about(&claim("command-excludes", &["atomos", "echo", "atomos"])),
            Answer::Failed("the output contains \"atomos\"; the command: echo atomos".to_owned())
        );
    }
}

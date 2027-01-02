// SPDX-License-Identifier: Apache-2.0

//! The Archive Manager extracting in a person's session (decision 0114;
//! REQ-PERM-299, REQ-FORMAT-314, roadmap M22.845): its batch run under its
//! own app unit as the image writes it -- the unit
//! `app-<identifier>.service` of `ada`'s service manager, with a drop-in of
//! hers that has it run the batch once (`Type=oneshot`) in place of the
//! window a launcher starts, every wall of the image's unit kept --
//! extracts an archive beneath a folder of hers: each member's bytes as the
//! archive holds them, a set-user-ID member without its bit, a member that
//! climbs out with `..` refused, a link out of the destination made as a
//! link and never written through, and an archive that writes through it
//! refused. The unit holds the whole baseline, `RestrictSUIDSGID=` among
//! it, as the extraction opens every folder name by name with `openat(2)`;
//! the breaker lays the unit's confinement, as her manager holds it, on a
//! transient unit that runs `atomos-testd opened-beneath`, whose
//! `openat2(2)` is answered `ENOSYS` (`errno 38`) -- the filter that would
//! have refused the extraction's former way -- while its `openat` name by
//! name opens the folder.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_archive::tar::{Format, Header, Writer};
use atomos_testkit::timeout::Timeout;

use super::desktop::as_ada;
use super::login::written_as;
use super::pooled::as_root;

/// The Archive Manager's identifier, its unit's name's.
const ARCHIVES: &str = "de.ts13.atomos.ArchiveManager";

/// The folder of `ada`'s the archives are put in, and extracted beneath.
const FOLDER: &str = "/home/ada/Beneath";

/// The folder of hers a link the archive makes points at: outside the
/// destination, where nothing may be written through it.
const OUTSIDE: &str = "/home/ada/Outside";

/// What the plain member holds.
const TEXT: &[u8] = b"beneath its destination\n";

/// What the set-user-ID member holds.
const PROGRAM: &[u8] = b"#!/bin/false\n";

/// The size a member of `data` says.
fn size(data: &[u8]) -> u64 {
    u64::try_from(data.len()).expect("a member's size fits a tar header")
}

/// The archive the batch extracts: a folder, a plain file, a set-user-ID
/// file, a member that climbs out of the destination, and a link out of
/// it -- written by the one tar writer, in pax where ustar cannot hold a
/// member.
fn members() -> Vec<u8> {
    let mut archive = Writer::new(Vec::new(), Format::Pax);
    let mut put = |header: Header<'_>, data: &[u8]| {
        archive
            .put(&header, &mut &data[..])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    };
    put(Header::directory(b"kept/"), b"");
    put(Header::file(b"kept/a.txt", size(TEXT)), TEXT);
    put(
        Header {
            mode: 0o4755,
            ..Header::file(b"kept/run", size(PROGRAM))
        },
        PROGRAM,
    );
    put(Header::file(b"../climbed", size(TEXT)), TEXT);
    put(Header::symlink(b"escape", OUTSIDE.as_bytes()), b"");
    archive
        .finish()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The archive that writes through the link [`members`] left in the
/// destination: a file beneath its name alone, as an archive does that
/// meets a link it did not make (CVE-2020-11736's family) -- no member of
/// the link's own name, which would ask the person whether to replace it.
fn through() -> Vec<u8> {
    let mut archive = Writer::new(Vec::new(), Format::Pax);
    archive
        .put(&Header::file(b"escape/planted", size(TEXT)), &mut &TEXT[..])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    archive
        .finish()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The Archive Manager's app unit, as her service manager names it.
fn archives_unit() -> String {
    atomos_app_id::app_unit(ARCHIVES)
}

/// The batch that extracts `archive` beneath `into`, laid by `ada` as a
/// drop-in over the image's unit, with `also` -- a line more of its
/// `[Service]`, or nothing -- and her manager told; the unit as the image
/// writes it, the window the launcher starts stopped -- and with it a
/// batch before, whose failure keeps it running.
fn extraction_laid(port: u16, key: &Path, archive: &str, into: &str, also: &str) {
    let unit = archives_unit();
    as_ada(
        port,
        key,
        &format!(
            "set -e\n\
             d=~/.config/systemd/user/'{unit}.d'\n\
             mkdir -p \"$d\" {into}\n\
             printf '[Service]\\nType=oneshot\\nRestart=no\\nExecStart=\\n\
             ExecStart={program} --force --extract-to={into} {archive}\\n{also}' \
             > \"$d/extract.conf\"\n\
             systemctl --user daemon-reload\n\
             systemctl --user stop '{unit}'",
            program = atomos_programs::ARCHIVE_MANAGER.path,
        ),
        "the batch was not laid over the Archive Manager's unit",
    );
}

/// The unit's `RestrictSUIDSGID=` as her manager holds it.
fn restricted(port: u16, key: &Path) -> String {
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user show '{}' -p RestrictSUIDSGID --value",
            archives_unit()
        ),
        "the unit's RestrictSUIDSGID could not be read",
    )
    .trim()
    .to_owned()
}

/// The file whose code says the Archive Manager's operation failed to the
/// journal (`CODE_FILE`), at `Warning`.
const FAILURE_SAID_AT: &str = "crates/atomos-archive-manager/src/window/operations.rs";

/// How a batch ended, as the journal says it by its fields.
#[derive(Debug, PartialEq, Eq)]
enum BatchEnded {
    /// Her manager's start job of the unit done: the batch ended, extracted.
    Finished,
    /// The Archive Manager's failure, said at `Warning` from its operations,
    /// with its message; its window stays open on it, so that the unit stays
    /// activating until the next step stops it.
    Failed(String),
}

/// The batch started, and how it ended: the first of the two entries the
/// journal holds after the start -- her manager's start job of the unit
/// done (`USER_UNIT`, `JOB_TYPE=start`, `JOB_RESULT=done`), or the program's
/// failure (`_SYSTEMD_USER_UNIT`, `PRIORITY=4`, `CODE_FILE`) -- matched by
/// their fields and waited for as journald gets them.
fn extraction_ended(port: u16, key: &Path, root: &Path) -> BatchEnded {
    let unit = archives_unit();
    let cursor = as_root(
        port,
        root,
        "journalctl -q -n 0 --show-cursor | sed -n 's/^-- cursor: //p'",
    );
    let cursor = cursor.trim();
    // A cursor of journald's: its fields, the seqnum ID's first.
    assert!(
        cursor.starts_with("s="),
        "the journal gave no cursor to follow after: {cursor:?}"
    );
    as_ada(
        port,
        key,
        &format!("systemctl --user start --no-block '{unit}'"),
        "the batch did not start",
    );
    let said = as_root(
        port,
        root,
        &format!(
            "timeout {} journalctl -q --no-pager -o json \
             --output-fields=MESSAGE,JOB_RESULT,CODE_FILE -f --after-cursor='{cursor}' \
             USER_UNIT='{unit}' JOB_TYPE=start JOB_RESULT=done + \
             _SYSTEMD_USER_UNIT='{unit}' PRIORITY=4 CODE_FILE={FAILURE_SAID_AT} \
             | head -n 1",
            Timeout::Scenario.duration().as_secs(),
        ),
    );
    println!("extraction: {unit} ended: {said}");
    let entry: atomos_json::Value = atomos_json::from_str(said.trim()).unwrap_or_else(|error| {
        panic!(
            "no entry said how {unit} ended ({}): {said}",
            atomos_error::said(&error)
        )
    });
    let field = |name: &str| entry.get(name).and_then(atomos_json::Value::as_str);
    // Her manager's entry has a CODE_FILE of its own, systemd's.
    match (field("JOB_RESULT"), field("CODE_FILE")) {
        (Some("done"), _) => BatchEnded::Finished,
        (None, Some(FAILURE_SAID_AT)) => {
            BatchEnded::Failed(field("MESSAGE").unwrap_or_default().to_owned())
        }
        _ => panic!("the entry is neither of the two waited for: {said}"),
    }
}

/// What is beneath `folder`, a line each: its path from the folder and its
/// kind, `d`, `f` or `l`, in order.
fn beneath(port: u16, key: &Path, folder: &str) -> String {
    as_ada(
        port,
        key,
        &format!("cd {folder} && find . -mindepth 1 -printf '%P %y\\n' | LC_ALL=C sort"),
        "the folder could not be listed",
    )
}

/// The breaker of the claim
/// [`the_archive_manager_extracts_beneath_its_destination_in_her_session`]:
/// the unit's confinement, as her manager holds it, laid on a transient
/// unit -- its filter refuses openat2 whole, and lets the extraction's way,
/// openat name by name, through.
fn the_unit_s_filter_refuses_openat2_and_lets_the_extraction_s_way_through(port: u16, key: &Path) {
    let held = as_ada(
        port,
        key,
        &format!(
            "systemctl --user show -p NoNewPrivileges -p LockPersonality -p RestrictRealtime \
             -p RestrictSUIDSGID -p SystemCallArchitectures '{}'",
            archives_unit()
        ),
        "the unit's confinement could not be read",
    );
    let properties: Vec<String> = held
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| format!("--property={line}"))
        .collect();
    assert!(
        properties.contains(&"--property=RestrictSUIDSGID=yes".to_owned()),
        "the unit's confinement: {held}"
    );
    let opened = as_ada(
        port,
        key,
        &format!(
            "systemd-run --user --wait --pipe --collect --quiet {} \
             /usr/lib/atomos/atomos-testd opened-beneath {FOLDER} out",
            properties.join(" ")
        ),
        "the confinement's answers could not be asked",
    );
    println!("extraction: {held}\nextraction: {opened}");
    assert_eq!(
        opened.trim(),
        format!(
            "openat2: errno {}\nopenat: opened",
            atomos_syscall_process::Errno::NOSYS.raw_os_error()
        ),
        "under the Archive Manager's unit's confinement"
    );
}

/// The step: the extraction beneath a folder of hers, each member as
/// decision 0114 says; then the breaker
/// ([`the_unit_s_filter_refuses_openat2_and_lets_the_extraction_s_way_through`]).
pub(crate) fn the_archive_manager_extracts_beneath_its_destination_in_her_session(
    port: u16,
    key: &Path,
    root: &Path,
) {
    as_ada(
        port,
        key,
        &format!("mkdir -p {FOLDER} {OUTSIDE}"),
        "her folders were not made",
    );
    written_as(
        "ada",
        port,
        key,
        &format!("{FOLDER}/members.tar"),
        &members(),
    );
    written_as(
        "ada",
        port,
        key,
        &format!("{FOLDER}/through.tar"),
        &through(),
    );

    // The unit as the image writes it: the whole baseline.
    let into = format!("{FOLDER}/out");
    extraction_laid(port, key, &format!("{FOLDER}/members.tar"), &into, "");
    assert_eq!(restricted(port, key), "yes");
    assert_eq!(extraction_ended(port, key, root), BatchEnded::Finished);
    assert_eq!(
        beneath(port, key, &into),
        "escape l\nkept d\nkept/a.txt f\nkept/run f\n"
    );
    assert_eq!(
        as_ada(
            port,
            key,
            &format!("cat {into}/kept/a.txt"),
            "the plain member"
        )
        .as_bytes(),
        TEXT
    );
    // The set-user-ID member, extracted without its bit and under the
    // person's mask (`PERSON_UMASK`, which her service manager hands every
    // unit it starts); the link made as the archive says, pointing out.
    let mask = u32::from_str_radix(atomos_program_manifest::PERSON_UMASK, 8)
        .expect("the person's mask, in octal");
    assert_eq!(
        as_ada(
            port,
            key,
            &format!("stat -c '%a' {into}/kept/run; readlink {into}/escape"),
            "the members' modes"
        ),
        format!("{:o}\n{OUTSIDE}\n", 0o755 & !mask)
    );
    // The member that climbs out was refused: her folder holds the two
    // archives and the destination alone.
    assert_eq!(
        beneath(port, key, FOLDER)
            .lines()
            .filter(|line| !line.starts_with("out/"))
            .collect::<Vec<_>>(),
        ["members.tar f", "out d", "through.tar f"]
    );

    // An archive that writes through the link, extracted over the same
    // destination: refused where the link is met -- the folder on the way
    // is opened with O_DIRECTORY and O_NOFOLLOW, which a link answers
    // ENOTDIR (open(2)) -- and nothing reaches the folder it points at.
    extraction_laid(port, key, &format!("{FOLDER}/through.tar"), &into, "");
    let ended = extraction_ended(port, key, root);
    assert!(
        matches!(&ended, BatchEnded::Failed(said) if said.contains("os error 20")),
        "the archive written through the link was not refused at it: {ended:?}"
    );
    assert_eq!(beneath(port, key, OUTSIDE), "");

    the_unit_s_filter_refuses_openat2_and_lets_the_extraction_s_way_through(port, key);

    // Her unit as the image writes it again.
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user stop '{unit}'; rm -r ~/.config/systemd/user/'{unit}.d'; \
             systemctl --user daemon-reload",
            unit = archives_unit()
        ),
        "the batch was not taken away",
    );
}

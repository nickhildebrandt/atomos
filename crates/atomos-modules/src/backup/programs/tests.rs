// SPDX-License-Identifier: Apache-2.0

//! The backup's programs run as each machine of a test runs them, against
//! the stand-ins and the model of `zfs` the testkit holds to OpenZFS's
//! answers.

#![cfg(test)]

use std::path::Path;
use std::process::Output;

use super::{PROGRAMS, program};

/// The stand-ins every machine of a test runs its programs against:
/// `ssh`, `ssh-keygen`, `date`, `mount`, `umount`, `atomos-time` and
/// `atomos-pools`.
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/backup");

/// The model of `zfs` they run against, which the testkit holds to what
/// OpenZFS answered (`atomos_testkit::zfs_answers`).
const ZFS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../atomos-testkit/data/zfs-answers/model/zfs"
);

/// A key as the build reads one from beside the project, the model's
/// signing key's first line.
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

/// A moment of the test's, 2026-12-15 at two in the morning, UTC, as
/// seconds and as a snapshot names it.
pub(super) const MONDAY: (u64, &str) = (1_797_300_000, "20261215T020000Z");

/// A machine of stand-ins in a directory of its own: every program of
/// the backup's, its paths moved below the directory.
pub(super) struct Machine {
    /// Its directory.
    directory: tempfile::TempDir,
    /// Whether its programs run over the pinned environment, in a
    /// namespace of their own: what they find in `/usr/bin` once a
    /// stand-in is taken away is then the image's, Debian's, never the
    /// machine's (decision 0077).
    pinned: bool,
}

impl Machine {
    /// A machine whose settings are `settings`.
    fn new(settings: &str) -> Self {
        let directory = tempfile::Builder::new()
            .prefix("atomos-backup-")
            .tempdir()
            .expect("a directory of the test's own");
        let machine = Self {
            directory,
            pinned: false,
        };
        let at = machine.at();
        for each in [
            "bin",
            "etc/datasets",
            "etc/sources",
            "etc/restore",
            "keys",
            "run",
            "tmp",
            "far",
            "content",
        ] {
            std::fs::create_dir_all(at.join(each)).expect("made");
        }
        for (name, from) in [
            ("zfs", Path::new(ZFS).to_owned()),
            ("ssh", Path::new(FIXTURES).join("ssh")),
            ("ssh-keygen", Path::new(FIXTURES).join("ssh-keygen")),
            ("date", Path::new(FIXTURES).join("date")),
            ("mount", Path::new(FIXTURES).join("mount")),
            ("umount", Path::new(FIXTURES).join("umount")),
            ("atomos-time", Path::new(FIXTURES).join("atomos-time")),
            ("atomos-pools", Path::new(FIXTURES).join("atomos-pools")),
        ] {
            let text = std::fs::read(from).expect("a stand-in");
            atomos_testkit::executable::write(at.join("bin").join(name), text, 0o755);
        }
        for (path, text) in PROGRAMS {
            let name = path.rsplit('/').next().expect("a name");
            atomos_testkit::executable::write(
                at.join("bin").join(name),
                machine.moved(&program(text)),
                0o755,
            );
        }
        machine.write("etc/settings", settings);
        machine.write(
            "etc/allowed_signers",
            &format!("files namespaces=\"atomos-backup\" {KEY}\n"),
        );
        machine.write("keys/key", &format!("{KEY}\n"));
        machine.write("calls", "");
        machine.write("now", &MONDAY.0.to_string());
        machine.write("moment", MONDAY.1);
        machine
    }

    /// Its directory.
    pub(super) fn at(&self) -> &Path {
        self.directory.path()
    }

    /// `text` with every path it reads on a machine moved below this one.
    fn moved(&self, text: &str) -> String {
        let at = self.at().display();
        text.replace("/etc/atomos/backup/", &format!("{at}/etc/"))
            .replace("/usr/lib/atomos/", &format!("{at}/bin/"))
            .replace("/run/atomos-restore", &format!("{at}/run"))
    }

    /// `text` written as `path` below it.
    pub(super) fn write(&self, path: &str, text: &str) {
        std::fs::write(self.at().join(path), text).expect("written");
    }

    /// The time it is, as seconds and as a snapshot names it.
    pub(super) fn when(&self, (seconds, moment): (u64, &str)) {
        self.write("now", &seconds.to_string());
        self.write("moment", moment);
    }

    /// What its time service answers `atomos-time trusted` with from
    /// now on: `status`, telling `told` -- nothing where it is `None`.
    /// Until a test says, its clock is trusted.
    pub(super) fn trusts(&self, status: u8, told: Option<u64>) {
        let told = told.map_or_else(|| "-".to_owned(), |told| told.to_string());
        self.write("trusted", &format!("{status} {told}\n"));
    }

    /// `program` of the backup's run with `arguments`, what the client
    /// asked being `asked`. Where the machine is [`Machine::pinned`],
    /// the pinned environment's `env` starts it, and gives it its
    /// variables once the namespace is made: the stand-ins' `mount`,
    /// first on its `PATH`, would otherwise be the one asked to lay the
    /// environment over the machine's.
    pub(super) fn run(&self, program: &str, arguments: &[&str], asked: Option<&str>) -> Output {
        let mut variables: Vec<(&str, std::ffi::OsString)> = vec![
            (
                "PATH",
                format!("{}:/usr/bin:/bin", self.at().join("bin").display()).into(),
            ),
            ("S", self.at().into()),
            ("TMPDIR", self.at().join("tmp").into()),
            ("CREDENTIALS_DIRECTORY", self.at().join("keys").into()),
        ];
        if let Some(asked) = asked {
            variables.push(("SSH_ORIGINAL_COMMAND", asked.into()));
        }
        let path = self.at().join("bin").join(program);
        let mut command = if self.pinned {
            let words = atomos_testkit::oracle::words("env");
            let mut command = atomos_testkit::run::cleared(&words[0]);
            command.args(&words[1..]);
            command.args(variables.into_iter().map(|(name, value)| {
                let mut assignment = std::ffi::OsString::from(format!("{name}="));
                assignment.push(value);
                assignment
            }));
            command.arg(path);
            command
        } else {
            let mut command = atomos_testkit::run::cleared(path);
            command.envs(variables);
            command
        };
        command.args(arguments).output().expect("ran")
    }

    /// The model of `zfs` asked `arguments`, which it answers.
    pub(super) fn zfs(&self, arguments: &[&str]) -> String {
        let said = self.run("zfs", arguments, None);
        assert!(said.status.success(), "zfs {arguments:?}: {}", told(&said));
        String::from_utf8_lossy(&said.stdout).into_owned()
    }

    /// Whether the model holds `name`.
    pub(super) fn holds(&self, name: &str) -> bool {
        self.run("zfs", &["list", "-H", "-o", "name", name], None)
            .status
            .success()
    }

    /// A property of `name`, as `zfs get` says its value.
    pub(super) fn property(&self, name: &str, property: &str) -> String {
        self.zfs(&["get", "-H", "-p", "-o", "value", property, name])
            .trim_end()
            .to_owned()
    }

    /// What its stand-ins were asked, a line each.
    pub(super) fn calls(&self) -> String {
        std::fs::read_to_string(self.at().join("calls")).expect("read")
    }

    /// `zfs` refusing to be called with `arguments`, saying `why`.
    fn fails(&self, arguments: &str, why: &str) {
        let key: String = arguments
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        std::fs::create_dir_all(self.at().join("fails")).expect("made");
        std::fs::write(self.at().join("fails").join(key), why).expect("written");
    }

    /// `other` reached at `host`, its endpoint forcing `scope`.
    fn reaches(&self, host: &str, other: &Self, scope: &str) {
        self.write(
            &format!("far/{host}"),
            &format!("{} {scope}\n", other.at().display()),
        );
    }
}

/// What a program said, both of its outputs.
pub(super) fn told(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// The machine `files`, its hub at 10.9.0.2: its pool `data`, with
/// `srv` of the pool's key -- mounted below the machine's directory,
/// the directory of its moment marker made -- and `atomos-journal` of
/// the early key's, each encrypted under a raw key of its own, and the
/// restore's dataset.
fn files() -> Machine {
    let machine = Machine::new("machine=files\nkeep=90\nhub=10.9.0.2\n");
    let srv = machine.at().join("srv");
    std::fs::create_dir_all(srv.join(".atomos-backup")).expect("made");
    machine.write(
        "etc/datasets/data",
        &format!(
            "srv {} pool\natomos-journal /var/log/journal early\n",
            srv.display()
        ),
    );
    machine.zfs(&["create", "data"]);
    for name in ["srv", "atomos-journal"] {
        let dataset = format!("data/{name}");
        machine.zfs(&[
            "create",
            "-o",
            "encryption=aes-256-gcm",
            "-o",
            "keyformat=raw",
            "-o",
            &format!("encryptionroot={dataset}"),
            &dataset,
        ]);
    }
    machine.zfs(&["set", &format!("mountpoint={}", srv.display()), "data/srv"]);
    machine.zfs(&["create", "-o", "canmount=off", "data/atomos-restore"]);
    machine
}

/// The hub's tree, as `Holding::tree` names it for `files`: its root, and
/// the machine's part -- its own, its pool's and each dataset's parent.
pub(super) const TREE: [&str; 5] = [
    "backups/atomos-backups",
    "backups/atomos-backups/files",
    "backups/atomos-backups/files/data",
    "backups/atomos-backups/files/data/srv",
    "backups/atomos-backups/files/data/atomos-journal",
];

/// The hub `keeper` at 10.9.0.2, whose pool `backups` holds what it
/// pulls of `files` at 10.9.0.20, received as `atomos-receive-1`; and
/// each reaching the other.
pub(super) fn site() -> (Machine, Machine) {
    let machine = files();
    let hub = Machine::new("machine=keeper\nkeep=90\nholding=backups\n");
    hub.write(
        "etc/sources/files",
        &format!(
            "address=10.9.0.20\npools=\"data\"\ntree=\"{}\"\naccount=atomos-receive-1\n",
            TREE[1..].join(" ")
        ),
    );
    hub.zfs(&[
        "create",
        "-o",
        "used=1000",
        "-o",
        "available=9000",
        "backups",
    ]);
    // The tree, as the import of the hub's pool makes it, once, apart.
    for dataset in TREE {
        hub.zfs(&[
            "create",
            "-u",
            "-o",
            "mountpoint=none",
            "-o",
            "readonly=on",
            dataset,
        ]);
    }
    let delegated = hub.run("delegate-the-backup", &["hub", "backups"], None);
    assert!(delegated.status.success(), "{}", told(&delegated));
    hub.reaches("10.9.0.20", &machine, "own");
    machine.reaches("10.9.0.2", &hub, "returned files");
    (machine, hub)
}

/// The machine's snapshots taken at `when`.
pub(super) fn snapshotted(machine: &Machine, when: (u64, &str)) {
    machine.when(when);
    let taken = machine.run("snapshot-a-pool", &["data"], None);
    assert!(taken.status.success(), "{}", told(&taken));
}

/// The hub's pull of `files`, which is to succeed: what it said.
pub(super) fn pulled(hub: &Machine) -> String {
    let pull = hub.run("pull-a-backup", &["files"], None);
    assert!(pull.status.success(), "{}", told(&pull));
    told(&pull)
}

/// Each break of `files`' backups no person decided, as its unit of its
/// own says them (`pull-a-backup files undecided`): whether one stands --
/// the unit failed --, and what it said.
pub(super) fn undecided(hub: &Machine) -> (bool, String) {
    let asked = hub.run("pull-a-backup", &["files", "undecided"], None);
    let said = told(&asked);
    match asked.status.code() {
        Some(0) => (false, said),
        Some(1) => (true, said),
        other => panic!("ended {other:?}: {said}"),
    }
}

/// A day later than `when`, as seconds and as a snapshot names it.
pub(super) fn days_after(
    (seconds, _): (u64, &str),
    days: u64,
    moment: &'static str,
) -> (u64, &'static str) {
    (seconds + days * 86_400, moment)
}

mod snapshots {
    use atomos_time::program::{JUMPED, UNTRUSTED};

    use super::{MONDAY, days_after, files, snapshotted, told};

    /// The machine's first snapshot of `srv`, taken at [`MONDAY`].
    const FIRST: &str = "data/srv@atomos-20261215T020000Z";

    /// Verifies: M10.54, decision 0207. Technique: state transition (trusted,
    /// untrusted, jumped, trusted again). Oracle: the ruling's three sentences
    /// and decision 0295's longer, never shorter.
    #[test]
    fn nothing_is_dated_or_destroyed_by_a_clock_the_time_service_does_not_trust() {
        // The coordinator's ruling of 2026-12-27 (coretech-r22): the
        // snapshots dated by the trusted time, and thinned by it alone.
        // Oracle: the snapshots and bookmarks left (`zfs list`), the
        // dates they carry, and what the run says.
        let machine = files();
        snapshotted(&machine, MONDAY);
        assert_eq!(
            machine.property(FIRST, "atomos:backup-taken"),
            MONDAY.0.to_string()
        );
        // The clock ten years ahead, no time trusted: the snapshots are
        // taken, nothing is dated, nothing destroyed, the time service's
        // word passed on to the journal.
        let decade = days_after(MONDAY, 3652, "20361215T020000Z");
        machine.trusts(UNTRUSTED, None);
        machine.when(decade);
        let taken = machine.run("snapshot-a-pool", &["data"], None);
        assert!(taken.status.success(), "{}", told(&taken));
        assert!(
            told(&taken).contains("<4>atomos-time: the stand-in's answer, 5"),
            "{}",
            told(&taken)
        );
        // And the name said to say no moment: the clock that gave it is
        // none the time service trusts.
        assert!(
            told(&taken).contains(
                "<4>the datasets of data are named @atomos-20361215T020000Z by a clock the time \
                 service does not trust: the name says no moment they were taken at, and they \
                 carry no atomos:backup-taken until a trusted run dates them\n"
            ),
            "{}",
            told(&taken)
        );
        let untrusted = "data/srv@atomos-20361215T020000Z";
        assert!(machine.holds(FIRST) && machine.holds(untrusted));
        assert_eq!(machine.property(untrusted, "atomos:backup-taken"), "-");
        assert!(!told(&taken).contains("destroyed"), "{}", told(&taken));
        // Trusted, but the clock jumped in this boot: the same, and
        // nothing dated by a time that jumped; the name said as one no
        // trusted clock gave.
        machine.trusts(JUMPED, Some(decade.0));
        machine.when(days_after(MONDAY, 3653, "20361216T020000Z"));
        let taken = machine.run("snapshot-a-pool", &["data"], None);
        assert!(taken.status.success(), "{}", told(&taken));
        assert!(
            told(&taken).contains(
                "<4>the datasets of data are named @atomos-20361216T020000Z by a clock the time \
                 service does not trust"
            ),
            "{}",
            told(&taken)
        );
        let jumped = "data/srv@atomos-20361216T020000Z";
        assert!(machine.holds(FIRST) && machine.holds(jumped));
        assert_eq!(machine.property(jumped, "atomos:backup-taken"), "-");
        // A time trusted again, a day after Monday, the machine's clock
        // still ten years ahead: what has no date is dated now and kept
        // from now, said; the first, a day old by its date, stays.
        let tuesday = days_after(MONDAY, 1, "20261216T020000Z").0;
        machine.trusts(0, Some(tuesday));
        machine.when(days_after(MONDAY, 3654, "20361217T020000Z"));
        let taken = machine.run("snapshot-a-pool", &["data"], None);
        assert!(taken.status.success(), "{}", told(&taken));
        for one in [untrusted, jumped, "data/srv@atomos-20361217T020000Z"] {
            assert_eq!(
                machine.property(one, "atomos:backup-taken"),
                tuesday.to_string(),
                "{one}"
            );
        }
        for one in [untrusted, jumped] {
            assert!(
                told(&taken).contains(&format!(
                    "{one} had no trusted time it was taken at: dated now, kept from now\n"
                )),
                "{}",
                told(&taken)
            );
        }
        assert!(machine.holds(FIRST));
        // Fourteen days after that, the machine's clock set right: the
        // first, fifteen days old by its date, is past keeping; those
        // dated a day after it are fourteen days old, and kept.
        machine.trusts(0, Some(tuesday + 14 * 86_400));
        snapshotted(&machine, days_after(MONDAY, 15, "20261230T020000Z"));
        assert!(!machine.holds(FIRST), "past keeping by its date");
        assert!(machine.holds(untrusted) && machine.holds(jumped));
        // Its bookmark, a hub's to continue from, is kept as long as a
        // hub keeps a backup.
        assert!(machine.holds("data/srv#atomos-20261215T020000Z"));
        // The time service ending as it never answers -- not there, or
        // killed: a fault, said and failed on; the snapshot taken,
        // nothing dated or destroyed, however old the clock says.
        machine.trusts(1, Some(tuesday + 400 * 86_400));
        machine.when(days_after(MONDAY, 400, "20280119T020000Z"));
        let taken = machine.run("snapshot-a-pool", &["data"], None);
        assert!(!taken.status.success(), "{}", told(&taken));
        assert!(
            told(&taken).contains("/atomos-time trusted ended 1: nothing is dated or destroyed"),
            "{}",
            told(&taken)
        );
        let faulted = "data/srv@atomos-20280119T020000Z";
        assert!(machine.holds(faulted) && machine.holds(untrusted) && machine.holds(jumped));
        assert_eq!(machine.property(faulted, "atomos:backup-taken"), "-");
    }

    /// Verifies: M10.54, decision 0207. Technique: equivalence classes (a clock
    /// ahead, a clock behind). Oracle: the ruling: the trusted time, never the
    /// clock as it stands.
    #[test]
    fn a_snapshot_is_aged_by_its_trusted_date_and_never_by_the_clock_it_was_taken_by() {
        // The machine's clock ten years ahead as it takes a snapshot,
        // its time service trusting the true time: ZFS's creation says
        // 2036, its date Monday -- and fifteen days on, by the trusted
        // time, it is past keeping, which its creation would never say.
        let machine = files();
        machine.trusts(0, Some(MONDAY.0));
        snapshotted(&machine, days_after(MONDAY, 3652, "20261215T020000Z"));
        assert_eq!(
            machine.property(FIRST, "creation"),
            days_after(MONDAY, 3652, "").0.to_string()
        );
        // The other way: the next taken by a clock set back to 2015,
        // dated by the trusted time -- kept for its days, however old
        // its creation -- while the first is past keeping by its date.
        let behind = "data/srv@atomos-20261230T020000Z";
        machine.trusts(0, Some(MONDAY.0 + 15 * 86_400));
        snapshotted(&machine, (1_450_000_000, "20261230T020000Z"));
        assert!(!machine.holds(FIRST), "past keeping by its date");
        assert_eq!(machine.property(behind, "creation"), "1450000000");
        machine.trusts(0, Some(MONDAY.0 + 16 * 86_400));
        snapshotted(&machine, days_after(MONDAY, 16, "20261231T020000Z"));
        assert!(machine.holds(behind));
    }

    /// Verifies: M10.54, decision 0207. Technique: state transition. Oracle:
    /// the brief's item 2 on bookmarks.
    #[test]
    fn a_bookmark_holds_no_date_of_its_own_and_is_aged_by_its_creation_on_a_trusted_run_alone() {
        // A bookmark takes no user property (OpenZFS's `zfs set` opens
        // file systems, volumes and snapshots alone): aged by its
        // creation, and only where a time is trusted and the clock has
        // not jumped. The first taken by a clock in 2015, its date
        // Monday: its bookmark's creation is past a hub's longest
        // keeping.
        let machine = files();
        machine.trusts(0, Some(MONDAY.0));
        snapshotted(&machine, (1_450_000_000, "20261215T020000Z"));
        let old = "data/srv#atomos-20261215T020000Z";
        assert_eq!(machine.property(old, "creation"), "1450000000");
        for (status, time, moment) in [
            (UNTRUSTED, None, "20261216T020000Z"),
            (JUMPED, Some(MONDAY.0 + 86_400), "20261217T020000Z"),
        ] {
            machine.trusts(status, time);
            snapshotted(&machine, (MONDAY.0 + 86_400, moment));
            assert!(machine.holds(old), "{status}");
        }
        machine.trusts(0, Some(MONDAY.0 + 2 * 86_400));
        machine.when(days_after(MONDAY, 2, "20261218T020000Z"));
        let taken = machine.run("snapshot-a-pool", &["data"], None);
        assert!(taken.status.success(), "{}", told(&taken));
        assert!(!machine.holds(old), "past keeping by its creation");
        assert!(
            told(&taken).contains(&format!("{old} is past keeping, and destroyed")),
            "{}",
            told(&taken)
        );
    }

    #[test]
    fn every_dataset_is_snapshotted_at_one_moment_bookmarked_signed_and_thinned_but_the_newest() {
        let machine = files();
        snapshotted(&machine, MONDAY);
        let srv = "data/srv@atomos-20261215T020000Z";
        let journal = "data/atomos-journal@atomos-20261215T020000Z";
        // One `zfs snapshot` for both: one moment.
        assert!(
            machine
                .calls()
                .contains(&format!("zfs snapshot {srv} {journal}")),
            "{}",
            machine.calls()
        );
        assert_eq!(
            machine.property(srv, "createtxg"),
            machine.property(journal, "createtxg")
        );
        for (snapshot, bookmark) in [
            (srv, "data/srv#atomos-20261215T020000Z"),
            (journal, "data/atomos-journal#atomos-20261215T020000Z"),
        ] {
            assert_eq!(
                machine.property(bookmark, "guid"),
                machine.property(snapshot, "guid")
            );
            // Signed over the machine, the snapshot and its GUID.
            let signed = machine.property(snapshot, "atomos:backup-signed");
            assert!(signed.len() > 40 && !signed.contains('\n'), "{signed}");
        }
        assert!(machine.calls().contains("ssh-keygen -q -Y sign -f"));
        // Fifteen days on: the first snapshot is past keeping, its
        // bookmark is not; the newest stays whatever its age.
        let later = days_after(MONDAY, 15, "20261230T020000Z");
        let held = "data/srv@atomos-20261215T020000Z";
        machine.zfs(&["hold", "atomos-send-7", held]);
        snapshotted(&machine, later);
        let again = machine.run("snapshot-a-pool", &["data"], None);
        assert!(
            again.status.success()
                && told(&again).contains(
                    "<5>the datasets of data are snapshotted @atomos-20261230T020000Z already"
                ),
            "the same moment twice: {}",
            told(&again)
        );
        assert!(machine.holds(held), "a held snapshot stays");
        assert!(!machine.holds(journal), "past keeping");
        assert!(machine.holds("data/atomos-journal#atomos-20261215T020000Z"));
        assert!(machine.holds("data/atomos-journal@atomos-20261230T020000Z"));
        machine.zfs(&["release", "atomos-send-7", held]);
    }

    #[test]
    fn the_moment_is_marked_inside_each_dataset_a_restore_puts_back_before_the_one_snapshot() {
        let machine = files();
        snapshotted(&machine, MONDAY);
        let taken = |snapshot: &str| {
            machine
                .at()
                .join("content")
                .join(snapshot.replace('/', "%"))
        };
        assert_eq!(
            std::fs::read_to_string(
                taken("data/srv@atomos-20261215T020000Z").join(".atomos-backup/moment")
            )
            .expect("the marker the snapshot took"),
            "atomos-backup files data/srv@atomos-20261215T020000Z\n"
        );
        // The early key's datasets are never put back: nothing marks them.
        assert!(!taken("data/atomos-journal@atomos-20261215T020000Z").exists());
        // Nowhere to write the marker: nothing is snapshotted.
        std::fs::remove_dir_all(machine.at().join("srv/.atomos-backup")).expect("removed");
        machine.when(days_after(MONDAY, 1, "20261216T020000Z"));
        let refused = machine.run("snapshot-a-pool", &["data"], None);
        assert_eq!(refused.status.code(), Some(1));
        assert!(
            told(&refused).contains("<3>the moment marker of data/srv cannot be written in"),
            "{}",
            told(&refused)
        );
        assert!(!machine.holds("data/srv@atomos-20261216T020000Z"));
    }

    #[test]
    fn the_marker_s_directory_is_made_its_own_anew_and_a_link_in_its_place_never_followed() {
        let machine = files();
        let directory = machine.at().join("srv/.atomos-backup");
        std::fs::remove_dir(&directory).expect("removed");
        let elsewhere = machine.at().join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("made");
        std::fs::write(elsewhere.join("kept"), "").expect("written");
        std::os::unix::fs::symlink(&elsewhere, &directory).expect("linked");
        let marked = machine.run("mark-a-pool", &["data"], None);
        assert!(marked.status.success(), "{}", told(&marked));
        assert!(
            told(&marked).contains("/srv/.atomos-backup is made for the moment marker of data/srv"),
            "{}",
            told(&marked)
        );
        let made = std::fs::symlink_metadata(&directory).expect("there");
        assert!(made.is_dir(), "a directory, no link");
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&made.permissions()) & 0o7777,
            0o755
        );
        assert!(
            elsewhere.join("kept").exists(),
            "where the link led is left alone"
        );
        // A directory a service's start gave its account, with what is
        // in it: made anew. The early key's datasets are given none.
        std::fs::write(directory.join("moment"), "stale\n").expect("written");
        let marked = machine.run("mark-a-pool", &["data"], None);
        assert!(marked.status.success(), "{}", told(&marked));
        assert!(!directory.join("moment").exists());
        assert_eq!(told(&marked).matches("is made for").count(), 1);
    }

    #[test]
    fn a_pool_that_lists_no_dataset_is_not_snapshotted() {
        let machine = files();
        machine.write("etc/datasets/data", "# nothing\n");
        let taken = machine.run("snapshot-a-pool", &["data"], None);
        assert_eq!(taken.status.code(), Some(1));
        assert!(told(&taken).contains("lists no dataset to back up"));
    }
}

mod endpoint {
    use super::{MONDAY, days_after, files, snapshotted, told};

    #[test]
    fn it_lists_snapshots_signed_and_bookmarks_and_sends_one_raw_held_from_a_bookmark() {
        let machine = files();
        snapshotted(&machine, MONDAY);
        snapshotted(&machine, days_after(MONDAY, 1, "20261216T020000Z"));
        let listed = machine.run("send-a-backup", &["-c", "own"], Some("list"));
        assert!(listed.status.success(), "{}", told(&listed));
        let listed = String::from_utf8_lossy(&listed.stdout).into_owned();
        let first = machine.property("data/srv@atomos-20261215T020000Z", "guid");
        assert!(
            listed.contains(&format!("data/srv@atomos-20261215T020000Z {first} ")),
            "{listed}"
        );
        assert!(
            listed.contains(&format!("data/srv#atomos-20261215T020000Z {first}\n")),
            "{listed}"
        );
        assert!(
            listed.lines().all(|line| !line.ends_with(" -")),
            "every snapshot signed: {listed}"
        );
        // From the GUID: the bookmark, held while it is sent.
        let sent = machine.run(
            "send-a-backup",
            &["-c", "own"],
            Some(&format!("send data/srv atomos-20261216T020000Z {first}")),
        );
        assert!(sent.status.success(), "{}", told(&sent));
        assert!(String::from_utf8_lossy(&sent.stdout).starts_with(&format!(
            "stream atomos-20261216T020000Z {} {first} aes-256-gcm raw",
            machine.property("data/srv@atomos-20261216T020000Z", "guid")
        )));
        let calls = machine.calls();
        for call in [
            "zfs hold atomos-send-",
            "zfs send -w -i data/srv#atomos-20261215T020000Z data/srv@atomos-20261216T020000Z",
            "zfs release atomos-send-",
        ] {
            assert!(calls.contains(call), "{call}: {calls}");
        }
        assert_eq!(
            machine.property("data/srv@atomos-20261216T020000Z", "userrefs"),
            "0"
        );
    }

    #[test]
    fn a_send_cut_short_lets_its_hold_go_and_an_unknown_base_is_sent_whole() {
        let machine = files();
        snapshotted(&machine, MONDAY);
        let snapshot = "data/srv@atomos-20261215T020000Z";
        machine.fails(&format!("send -w {snapshot}"), "a send cut short");
        let sent = machine.run(
            "send-a-backup",
            &["-c", "own"],
            Some("send data/srv atomos-20261215T020000Z"),
        );
        assert!(!sent.status.success());
        assert_eq!(machine.property(snapshot, "userrefs"), "0", "let go");
        let unknown = machine.run(
            "send-a-backup",
            &["-c", "own"],
            Some("send data/srv atomos-20261215T020000Z 424242"),
        );
        assert_eq!(unknown.status.code(), Some(3), "{}", told(&unknown));
        assert!(told(&unknown).contains("send it whole"));
    }

    #[test]
    fn it_refuses_a_login_a_scope_and_a_request_it_does_not_have() {
        let machine = files();
        snapshotted(&machine, MONDAY);
        for (arguments, asked, said) in [
            (vec!["-l"], None, "a login"),
            (
                vec!["-c", "everything"],
                Some("list"),
                "a scope it does not have",
            ),
            (
                vec!["-c", "returned ../x"],
                Some("list"),
                "a scope of no machine",
            ),
            (vec!["-c", "own"], Some("list all"), "list takes nothing"),
            (
                vec!["-c", "own"],
                Some("receive data/srv"),
                "no request it answers",
            ),
            (vec!["-c", "own"], Some(""), "nothing is no request"),
            (vec!["-c", "own"], Some("send data/srv"), "send takes"),
            (
                vec!["-c", "own"],
                Some("send data/vault atomos-20261215T020000Z"),
                "no dataset of the scope",
            ),
            (
                vec!["-c", "own"],
                Some("send data/srv yesterday"),
                "no snapshot of the backup's",
            ),
            (
                vec!["-c", "own"],
                Some("send data/srv atomos-2026;x"),
                "no snapshot of the backup's",
            ),
            (
                vec!["-c", "own"],
                Some("send data/srv atomos-20261215T020000Z 12x"),
                "is no GUID",
            ),
        ] {
            let refused = machine.run("send-a-backup", &arguments, asked);
            assert_eq!(
                refused.status.code(),
                Some(2),
                "{asked:?}: {}",
                told(&refused)
            );
            assert!(told(&refused).contains(said), "{said}: {}", told(&refused));
        }
        assert!(!machine.calls().contains("zfs send"), "nothing sent");
    }
}

mod pulls {
    use atomos_time::program::{JUMPED, UNTRUSTED};

    use super::{MONDAY, days_after, pulled, site, snapshotted, told, undecided};

    /// Where the hub keeps `files`'s `srv`.
    const PARENT: &str = "backups/atomos-backups/files/data/srv";

    #[test]
    fn a_hub_pulls_whole_then_step_by_step_from_bookmarks_and_holds_its_newest_alone() {
        let (machine, hub) = site();
        snapshotted(&machine, MONDAY);
        let said = pulled(&hub);
        assert!(
            said.contains(
                "the dataset data/srv of files is backed up as of atomos-20261215T020000Z"
            ),
            "{said}"
        );
        // A parent that holds no generation is said, never begun in silence
        // (the coordinator's decision 5 of 2026-12-30 on madeonce).
        assert!(
            said.contains(&format!(
                "<4>{PARENT} holds no generation of what files sent: one begins, whole -- the \
                 machine's first, or the earlier ones are lost\n"
            )),
            "{said}"
        );
        let generation = format!("{PARENT}/atomos-20261215T020000Z");
        let first = format!("{generation}@atomos-20261215T020000Z");
        assert_eq!(
            hub.property(&first, "guid"),
            machine.property("data/srv@atomos-20261215T020000Z", "guid")
        );
        assert_eq!(
            hub.property(&first, "atomos:backup-received"),
            MONDAY.0.to_string()
        );
        assert_eq!(
            hub.property(&first, "atomos:backup-signed"),
            machine.property("data/srv@atomos-20261215T020000Z", "atomos:backup-signed")
        );
        assert_eq!(hub.property(&first, "userrefs"), "1", "held");
        // Two more, the first thinned on the machine: from its bookmark.
        snapshotted(&machine, days_after(MONDAY, 15, "20261230T020000Z"));
        snapshotted(&machine, days_after(MONDAY, 16, "20261231T020000Z"));
        assert!(!machine.holds("data/srv@atomos-20261215T020000Z"));
        let said = pulled(&hub);
        assert!(said.contains("as of atomos-20261231T020000Z"), "{said}");
        assert!(machine.calls().contains(
            "zfs send -w -i data/srv#atomos-20261215T020000Z data/srv@atomos-20261230T020000Z"
        ));
        assert!(machine.calls().contains(
            "zfs send -w -i data/srv#atomos-20261230T020000Z data/srv@atomos-20261231T020000Z"
        ));
        for (snapshot, held) in [
            ("atomos-20261215T020000Z", "0"),
            ("atomos-20261230T020000Z", "0"),
            ("atomos-20261231T020000Z", "1"),
        ] {
            assert_eq!(
                hub.property(&format!("{generation}@{snapshot}"), "userrefs"),
                held,
                "{snapshot}"
            );
        }
        assert!(!hub.calls().contains("receive -F"), "never rolled back");
        // Nothing newer: nothing received.
        let said = pulled(&hub);
        assert!(said.contains("its newest already"), "{said}");
    }

    /// The machine `machine`'s `srv` made anew, encrypted as before: neither
    /// its snapshots nor its bookmarks are left.
    fn made_anew(machine: &super::Machine) {
        machine.zfs(&["destroy", "-r", "data/srv"]);
        machine.zfs(&[
            "create",
            "-o",
            "encryption=aes-256-gcm",
            "-o",
            "keyformat=raw",
            "-o",
            "encryptionroot=data/srv",
            "data/srv",
        ]);
    }

    /// Verifies: D-20261225-0413-3. Technique: state transition (one
    /// generation; a break, its earlier generation held; past keeping,
    /// kept whole; the hold released by hand, the person's act; thinned
    /// and destroyed), the pull and the machine's unit of undecided breaks
    /// asked at each. Oracle: the owner's rule ("never created empty";
    /// what is missing is an error), the coordinator's ruling 8 of
    /// 2026-12-27 (the line an error, the earlier generation never thinned
    /// while the break is not decided) and his decision 6 of 2026-12-30 on
    /// madeonce (a unit of its own per machine fails while a hold stands,
    /// the pull's exit stays truthful).
    #[test]
    fn a_chain_the_machine_broke_begins_a_new_generation_and_keeps_the_old_one_whole_until_a_person_decides()
     {
        let (machine, hub) = site();
        snapshotted(&machine, MONDAY);
        pulled(&hub);
        made_anew(&machine);
        snapshotted(&machine, days_after(MONDAY, 1, "20261216T020000Z"));
        hub.when(days_after(MONDAY, 1, "20261216T020000Z"));
        let pull = hub.run("pull-a-backup", &["files"], None);
        let said = told(&pull);
        let old = format!("{PARENT}/atomos-20261215T020000Z@atomos-20261215T020000Z");
        let new = format!("{PARENT}/atomos-20261216T020000Z@atomos-20261216T020000Z");
        assert!(
            said.contains(&format!(
                "<3>files holds neither the snapshot nor the bookmark the backups of data/srv go \
                 on from: a new generation begins, whole, beside {PARENT}/atomos-20261215T020000Z, \
                 which is kept whole: the chain broke\n"
            )),
            "{said}"
        );
        assert!(
            said.contains(
                "the dataset data/srv of files is backed up as of atomos-20261216T020000Z"
            ),
            "the new generation received: {said}"
        );
        // Received: the pull ends well, as it pulled. The machine's unit of
        // its own says the break and fails, what the machine's health shows.
        assert_eq!(pull.status.code(), Some(0), "{said}");
        let standing = format!(
            "<3>{PARENT}/atomos-20261215T020000Z, an earlier generation of what files sent, is \
             kept whole: the chain broke after atomos-20261215T020000Z: nothing of it is thinned \
             until a person lets it age out, releasing the hold atomos-broken-chain of {old}\n"
        );
        assert_eq!(undecided(&hub), (true, standing.clone()));
        assert_eq!(hub.property(&new, "userrefs"), "1", "the newest held");
        assert_eq!(
            hub.zfs(&["holds", "-H", &old]),
            format!("{old}\tatomos-broken-chain\tMon Dec 14 02:00 2026\n"),
            "the earlier generation's newest held for the break alone"
        );
        // Every pull after ends as it pulled; the unit fails while the
        // break stands.
        let again = pulled(&hub);
        assert!(again.contains("its newest already"), "{again}");
        assert_eq!(undecided(&hub), (true, standing));
        // Past keeping: nothing of the earlier generation thinned, said.
        hub.when(days_after(MONDAY, 200, "20270703T020000Z"));
        let thinned = hub.run("thin-the-backups", &[], None);
        assert!(thinned.status.success(), "{}", told(&thinned));
        assert!(
            told(&thinned).contains(&format!(
                "<4>{PARENT}/atomos-20261215T020000Z is kept whole: the chain broke after it, and \
                 no person has decided the break: nothing of it is thinned\n"
            )),
            "{}",
            told(&thinned)
        );
        assert!(hub.holds(&old), "the last copy of what the machine lost");
        // The person's act: the hold released. Nothing stands; keeping ages
        // it out then.
        hub.zfs(&["release", "atomos-broken-chain", &old]);
        assert_eq!(
            undecided(&hub),
            (
                false,
                "no break of what files sent waits for a person\n".to_owned()
            )
        );
        let thinned = hub.run("thin-the-backups", &[], None);
        assert!(thinned.status.success(), "{}", told(&thinned));
        assert!(!hub.holds(&old), "past keeping");
        assert!(!hub.holds(&format!("{PARENT}/atomos-20261215T020000Z")));
        assert!(hub.holds(&new), "the newest of the newest generation");
        snapshotted(&machine, days_after(MONDAY, 201, "20270704T020000Z"));
        let said = pulled(&hub);
        assert!(!said.contains("<3>"), "{said}");
    }

    /// Verifies: D-20261225-0413-3. Technique: state transition at the cut
    /// point between the hold and the receive. Oracle: the ruling's order
    /// -- the earlier generation held before the new one is received, so a
    /// pull cut in between leaves it held, never unheld beside a new one.
    #[test]
    fn a_pull_cut_short_after_the_hold_holds_it_once_and_begins_the_new_generation_next_time() {
        let (machine, hub) = site();
        snapshotted(&machine, MONDAY);
        pulled(&hub);
        made_anew(&machine);
        snapshotted(&machine, days_after(MONDAY, 1, "20261216T020000Z"));
        let new = format!("{PARENT}/atomos-20261216T020000Z");
        hub.fails(
            &format!("receive -u {new}"),
            "cannot receive: the pull was cut short",
        );
        let cut = hub.run("pull-a-backup", &["files"], None);
        assert_ne!(cut.status.code(), Some(0), "{}", told(&cut));
        let old = format!("{PARENT}/atomos-20261215T020000Z@atomos-20261215T020000Z");
        assert!(!hub.holds(&new), "nothing of the new generation");
        assert_eq!(hub.property(&old, "userrefs"), "2", "held for the break");
        std::fs::remove_dir_all(hub.at().join("fails")).expect("removed");
        pulled(&hub);
        assert!(undecided(&hub).0, "the break stands");
        assert!(hub.holds(&format!("{new}@atomos-20261216T020000Z")));
        assert_eq!(
            hub.zfs(&["holds", "-H", &old]),
            format!("{old}\tatomos-broken-chain\tMon Dec 14 02:00 2026\n"),
            "held once, by the break alone"
        );
    }

    #[test]
    fn a_list_that_is_none_a_snapshot_that_is_another_and_a_clone_fail_the_pull() {
        let (machine, hub) = site();
        snapshotted(&machine, MONDAY);
        for listed in [
            "data/srv@atomos-20261215T020000Z 12 -\ndata/srv@atomos-x 13 -\n",
            "data/srv@atomos-20261215T020000Z 12 sig;rm\n",
            "tank/srv@atomos-20261215T020000Z 12 -\n",
        ] {
            hub.write("far/10.9.0.20.listed", listed);
            let pull = hub.run("pull-a-backup", &["files"], None);
            assert_eq!(pull.status.code(), Some(1), "{listed}: {}", told(&pull));
            assert!(
                told(&pull).starts_with("<3>files listed "),
                "{}",
                told(&pull)
            );
        }
        hub.write(
            "far/10.9.0.20.listed",
            "data/srv@atomos-20261215T020000Z 12 -\n",
        );
        let pull = hub.run("pull-a-backup", &["files"], None);
        assert_eq!(pull.status.code(), Some(1));
        assert!(
            told(&pull).contains("is not the snapshot files listed"),
            "{}",
            told(&pull)
        );
        std::fs::remove_file(hub.at().join("far/10.9.0.20.listed")).expect("removed");
        hub.zfs(&[
            "destroy",
            "-r",
            &format!("{PARENT}/atomos-20261215T020000Z"),
        ]);
        pulled(&hub);
        hub.zfs(&[
            "set",
            "origin=backups/elsewhere@x",
            &format!("{PARENT}/atomos-20261215T020000Z"),
        ]);
        snapshotted(&machine, days_after(MONDAY, 1, "20261216T020000Z"));
        let pull = hub.run("pull-a-backup", &["files"], None);
        assert_eq!(pull.status.code(), Some(1));
        assert!(told(&pull).contains("is a clone"), "{}", told(&pull));
        // A machine that took no snapshot yet: nothing to pull, no fault.
        hub.write("far/10.9.0.20.listed", "");
        let pull = hub.run("pull-a-backup", &["files"], None);
        assert!(pull.status.success());
        assert!(told(&pull).contains("<5>files lists no snapshot yet"));
    }

    #[test]
    fn the_hub_thins_by_its_own_clock_never_the_newest_and_an_earlier_generation_whole() {
        let (machine, hub) = site();
        snapshotted(&machine, MONDAY);
        pulled(&hub);
        snapshotted(&machine, days_after(MONDAY, 1, "20261216T020000Z"));
        hub.when(days_after(MONDAY, 1, "20261216T020000Z"));
        pulled(&hub);
        let generation = format!("{PARENT}/atomos-20261215T020000Z");
        // The machine dated its snapshot ten years ahead: the hub thins
        // by when it received it.
        hub.zfs(&[
            "set",
            "creation=2112000000",
            &format!("{generation}@atomos-20261215T020000Z"),
        ]);
        hub.when(days_after(MONDAY, 91, "20270316T020000Z"));
        let thinned = hub.run("thin-the-backups", &[], None);
        assert!(thinned.status.success(), "{}", told(&thinned));
        assert!(
            !hub.holds(&format!("{generation}@atomos-20261215T020000Z")),
            "past keeping"
        );
        assert!(
            hub.holds(&format!("{generation}@atomos-20261216T020000Z")),
            "the newest"
        );
        // A snapshot that says no time it was received -- received
        // while none was trusted -- dated now and kept from now, said.
        let snapshot = format!("{generation}@atomos-20261216T020000Z");
        hub.zfs(&["release", "atomos-newest", &snapshot]);
        hub.zfs(&["create", &format!("{PARENT}/atomos-20270316T020000Z")]);
        hub.zfs(&["inherit", "atomos:backup-received", &snapshot]);
        let thinned = hub.run("thin-the-backups", &[], None);
        assert!(
            told(&thinned).contains(&format!(
                "{snapshot} had no received time: dated now, kept from now\n"
            )),
            "{}",
            told(&thinned)
        );
        assert!(hub.holds(&snapshot));
        assert_eq!(
            hub.property(&snapshot, "atomos:backup-received"),
            days_after(MONDAY, 91, "").0.to_string()
        );
        // An earlier generation, its snapshots past keeping, destroyed whole.
        hub.zfs(&[
            "set",
            &format!("atomos:backup-received={}", MONDAY.0),
            &snapshot,
        ]);
        let thinned = hub.run("thin-the-backups", &[], None);
        assert!(
            told(&thinned).contains("an earlier generation, holds nothing more, and is destroyed"),
            "{}",
            told(&thinned)
        );
        assert!(!hub.holds(&generation));
        assert!(told(&thinned).ends_with("is thinned to 90 days\n"));
    }

    /// Verifies: M10.54, decision 0207. Technique: state transition. Oracle:
    /// the ruling's three sentences, item 3 of its brief.
    #[test]
    fn a_hub_dates_what_it_receives_by_the_trusted_time_and_thins_nothing_by_a_clock_it_does_not_trust()
     {
        // The coordinator's ruling of 2026-12-27 (coretech-r22), on the
        // hub. Oracle: the snapshots left, the dates they carry and what
        // each run says.
        let (machine, hub) = site();
        // Received while no time is trusted: no date.
        snapshotted(&machine, MONDAY);
        hub.trusts(UNTRUSTED, None);
        pulled(&hub);
        let generation = format!("{PARENT}/atomos-20261215T020000Z");
        let first = format!("{generation}@atomos-20261215T020000Z");
        assert_eq!(hub.property(&first, "atomos:backup-received"), "-");
        // Received while the clock jumped: dated by the time trusted,
        // as the jump holds back thinning alone.
        snapshotted(&machine, days_after(MONDAY, 1, "20261216T020000Z"));
        let jumped = days_after(MONDAY, 1, "").0;
        hub.trusts(JUMPED, Some(jumped));
        pulled(&hub);
        let second = format!("{generation}@atomos-20261216T020000Z");
        assert_eq!(
            hub.property(&second, "atomos:backup-received"),
            jumped.to_string()
        );
        // Ten years on, but nothing trusted, or the clock jumped: nothing
        // destroyed, nothing dated, the time service's word said.
        snapshotted(&machine, days_after(MONDAY, 2, "20261217T020000Z"));
        hub.trusts(0, Some(days_after(MONDAY, 2, "").0));
        pulled(&hub);
        for (status, time) in [
            (UNTRUSTED, None),
            (JUMPED, Some(days_after(MONDAY, 3652, "").0)),
        ] {
            hub.trusts(status, time);
            let thinned = hub.run("thin-the-backups", &[], None);
            assert!(thinned.status.success(), "{}", told(&thinned));
            assert!(
                told(&thinned)
                    .contains(&format!("<4>atomos-time: the stand-in's answer, {status}")),
                "{}",
                told(&thinned)
            );
            assert!(!told(&thinned).contains("destroyed"));
            assert!(hub.holds(&first) && hub.holds(&second));
            assert_eq!(hub.property(&first, "atomos:backup-received"), "-");
        }
        // Trusted again, a hundred days on: the one without a date dated
        // now and kept from now; the one dated, past keeping, destroyed.
        let later = days_after(MONDAY, 100, "").0;
        hub.trusts(0, Some(later));
        let thinned = hub.run("thin-the-backups", &[], None);
        assert!(thinned.status.success(), "{}", told(&thinned));
        assert!(
            told(&thinned).contains(&format!(
                "{first} had no received time: dated now, kept from now\n"
            )),
            "{}",
            told(&thinned)
        );
        assert_eq!(
            hub.property(&first, "atomos:backup-received"),
            later.to_string()
        );
        assert!(hub.holds(&first));
        assert!(!hub.holds(&second), "past keeping by its date");
        // The time service ending as it never answers: a fault, said;
        // what was received is kept and held, with no date.
        snapshotted(&machine, days_after(MONDAY, 101, "20270326T020000Z"));
        hub.trusts(1, Some(days_after(MONDAY, 101, "").0));
        let said = pulled(&hub);
        let faulted = format!("{generation}@atomos-20270326T020000Z");
        assert!(
            said.contains(&format!(
                "/atomos-time trusted ended 1: {faulted} is not dated"
            )),
            "{said}"
        );
        assert!(hub.holds(&faulted));
        assert_eq!(hub.property(&faulted, "atomos:backup-received"), "-");
    }
}

/// What a hub keeps of the datasets a machine sends, and how its claim that
/// the machine's backups are current judges by it (the coordinator,
/// 2026-12-30, on the review of backedupset).
mod sent {
    use std::process::Output;

    use atomos_config::schema::backup::DATASETS_SENT;

    use super::{MONDAY, Machine, days_after, pulled, site, snapshotted, told};

    /// The hub's part of `files`.
    const PART: &str = "backups/atomos-backups/files";

    /// What the hub says as it finds the journal's dataset no longer listed.
    const NO_LONGER: &str = "<4>files no longer lists data/atomos-journal: what this hub holds \
                             of it is kept, and judged current no more";

    /// The project the hub's claim is derived from, as the backup module's
    /// tests write it: `keeper`, whose pool `backups` holds the backups,
    /// and `files`, every day, kept as long as it says by default.
    const PROJECT: &str = "name: office\nsites:\n  - name: here\n    timezone: UTC\nnetworks:\n  \
                           - name: lab\n    range: 10.9.0.0/24\n    internet: none\nmachines:\n  \
                           - name: keeper\n    instances: one\n  - name: files\n    instances: \
                           one\n";
    const KEEPER: &str = "networks:\n  - network: lab\n    address: 10.9.0.2\nvault:\n  unlock: \
                          passphrase\npools:\n  - name: backups\n    disks: 2\n    holds: \
                          [backups]\n";
    const FILES: &str = "networks:\n  - network: lab\n    address: 10.9.0.20\nvault:\n  unlock: \
                         passphrase\npools:\n  - name: data\n    disks: 1\n    encrypted: true\n    \
                         datasets:\n      - name: srv\n        path: /srv\n";

    /// The script of the hub's claim `backup:current/files`, as the build
    /// derives it for `keeper`.
    fn current() -> String {
        let machines = atomos_config::recommended::every(PROJECT, &[KEEPER, FILES])
            .unwrap_or_else(|error| panic!("assembled: {}", atomos_error::said(&error)));
        let keeper = machines
            .iter()
            .find(|config| config.name.value == "keeper")
            .expect("keeper");
        atomos_config::expectations::derive(keeper)
            .into_iter()
            .find(|claim| claim.id == "backup:current/files")
            .and_then(|claim| match claim.check {
                atomos_config::expectations::Check::CommandSucceeds { argv } => {
                    argv.into_iter().nth(2)
                }
                _ => None,
            })
            .expect("the claim's script")
    }

    /// The hub's claim asked of `hub` as it stands: what its check said.
    fn asked(hub: &Machine, script: &str) -> Output {
        atomos_testkit::executable::write(
            hub.at().join("bin/current"),
            format!("#!/bin/sh\n{script}\n"),
            0o755,
        );
        hub.run("current", &[], None)
    }

    /// `files` sending `srv` alone from now on, as an image whose list of
    /// the pool no longer names the journal's.
    fn srv_alone(machine: &Machine) {
        let srv = machine.at().join("srv");
        machine.write(
            "etc/datasets/data",
            &format!("srv {} pool\n", srv.display()),
        );
    }

    /// Verifies: REQ-BACKUP-162, decision 0094. Technique: state transition
    /// (a list sent, shrunk, pulled again). Oracle: docs/modules/backup.md
    /// "The hub keeps what a machine says it sends" -- the list kept as the
    /// pull finds it, a shrink said once, what the hub holds left there.
    #[test]
    fn a_pull_keeps_what_the_machine_lists_and_says_once_what_it_lists_no_more() {
        let (machine, hub) = site();
        snapshotted(&machine, MONDAY);
        pulled(&hub);
        assert_eq!(
            hub.property(PART, DATASETS_SENT),
            "data/atomos-journal data/srv"
        );
        // Its list shrinks: said at the pull that finds it, and kept so.
        srv_alone(&machine);
        let day = days_after(MONDAY, 1, "20261216T020000Z");
        snapshotted(&machine, day);
        hub.when(day);
        let shrunk = pulled(&hub);
        assert_eq!(hub.property(PART, DATASETS_SENT), "data/srv");
        let later = pulled(&hub);
        assert_eq!(
            (
                shrunk.matches(NO_LONGER).count(),
                later.matches(NO_LONGER).count()
            ),
            (1, 0),
            "{shrunk}\n{later}"
        );
        // What the hub holds of it stays: nothing takes it away.
        assert!(hub.holds(&format!("{PART}/data/atomos-journal")));
    }

    /// Verifies: REQ-BACKUP-162, decision 0094. Technique: decision table
    /// (listed or not; fresh, too old, undated; held or not). Oracle:
    /// docs/modules/backup.md -- a dataset listed is red unheld, too old or
    /// dated by no trusted time; one no longer listed is said kept, no
    /// failure.
    #[test]
    fn the_hub_s_claim_judges_what_the_machine_lists_and_says_what_it_no_longer_sends_kept() {
        let script = current();
        let (machine, hub) = site();
        snapshotted(&machine, MONDAY);
        pulled(&hub);
        let fresh = asked(&hub, &script);
        assert!(fresh.status.success(), "{}", told(&fresh));
        assert_eq!(
            String::from_utf8_lossy(&fresh.stdout),
            "the hub holds data/atomos-journal of files\nthe hub holds data/srv of files\n"
        );
        // No longer listed: past its age, kept and said, no failure.
        srv_alone(&machine);
        let day = days_after(MONDAY, 1, "20261216T020000Z");
        snapshotted(&machine, day);
        hub.when(day);
        pulled(&hub);
        hub.when((MONDAY.0 + 2 * 86_400 + 3_600, "20261217T030000Z"));
        let kept = asked(&hub, &script);
        assert!(kept.status.success(), "{}", told(&kept));
        assert_eq!(
            String::from_utf8_lossy(&kept.stdout),
            "the hub holds data/srv of files\nthe hub keeps data/atomos-journal of files, which \
             it no longer sends, since 2026-12-15\n"
        );
        // Listed, and past its age: red, as ever.
        hub.when((MONDAY.0 + 3 * 86_400 + 3_600, "20261218T030000Z"));
        let stale = asked(&hub, &script);
        assert_eq!(stale.status.code(), Some(1));
        assert_eq!(
            String::from_utf8_lossy(&stale.stderr),
            format!(
                "the newest backup of {PART}/data/srv was received 176400 s ago, past 172800\n"
            )
        );
        // Listed, and no backup of it dated by a trusted time -- each
        // received while none was trusted -- red: its age is not judged.
        let srv = format!("{PART}/data/srv");
        for snapshot in hub
            .zfs(&["list", "-H", "-o", "name", "-t", "snapshot", "-r", &srv])
            .lines()
        {
            hub.zfs(&["inherit", "atomos:backup-received", snapshot]);
        }
        let undated = asked(&hub, &script);
        assert_eq!(undated.status.code(), Some(1));
        assert_eq!(
            String::from_utf8_lossy(&undated.stderr),
            format!(
                "no backup of {srv} is dated by a trusted time yet: its age cannot be judged\n"
            )
        );
        // Listed and not come: red.
        hub.when(day);
        hub.zfs(&["set", &format!("{DATASETS_SENT}=data/notes data/srv"), PART]);
        let missing = asked(&hub, &script);
        assert_eq!(missing.status.code(), Some(1));
        assert_eq!(
            String::from_utf8_lossy(&missing.stderr),
            "files lists data/notes, of which the hub holds no backup\n"
        );
        // No list at all: red.
        hub.zfs(&["inherit", DATASETS_SENT, PART]);
        let unlisted = asked(&hub, &script);
        assert_eq!(unlisted.status.code(), Some(1));
        assert_eq!(
            String::from_utf8_lossy(&unlisted.stderr),
            "the hub holds no list of the datasets files sends: no pull of it read one\n"
        );
    }
}

/// The site after two snapshots of the machine's, a day apart, both
/// pulled: what the machine fetches back is there to fetch.
pub(super) fn backed_up() -> (Machine, Machine) {
    let (machine, hub) = site();
    snapshotted(&machine, MONDAY);
    pulled(&hub);
    snapshotted(&machine, days_after(MONDAY, 1, "20261216T020000Z"));
    pulled(&hub);
    (machine, hub)
}

/// The machine's fetch of `asked`, which is to succeed: what it said.
pub(super) fn fetched(machine: &Machine, asked: &str) -> String {
    let fetch = machine.run("fetch-a-restore", &["data", asked], None);
    assert!(fetch.status.success(), "{}", told(&fetch));
    told(&fetch)
}

mod restores {
    use atomos_config::schema::backup::{MOMENT, ORDERED, RESTORED};

    use super::super::{CHECK, RESTORE};
    use super::{Machine, backed_up, fetched, program, told};

    /// The file of the order `line` -- a pool's line, as `atomos restore`
    /// writes it -- as the build lays it in the image, which the programs
    /// read.
    fn carried(line: &str) -> String {
        crate::backup::order_file(
            &atomos_config::schema::backup::Order::read(line).expect("an order"),
        )
    }

    /// What the machine fetched of `srv`, at `moment`.
    fn fetched_at(moment: &str) -> String {
        format!("data/atomos-restore/srv@atomos-{moment}")
    }

    #[test]
    fn a_fetch_takes_one_moment_for_the_whole_pool_the_newest_or_the_one_asked() {
        let (machine, hub) = backed_up();
        let said = fetched(&machine, "newest");
        assert!(
            said.contains("are fetched from the hub as of 20261216T020000Z"),
            "{said}"
        );
        let snapshot = fetched_at("20261216T020000Z");
        assert_eq!(
            machine.property(&snapshot, "guid"),
            machine.property("data/srv@atomos-20261216T020000Z", "guid")
        );
        assert_eq!(
            machine.property("data/atomos-restore", "atomos:restore-moment"),
            "atomos-20261216T020000Z"
        );
        assert!(machine.property(&snapshot, "atomos:backup-signed").len() > 40);
        // The early key's datasets are never fetched.
        assert!(!machine.holds("data/atomos-restore/atomos-journal"));
        // An earlier moment, the one before taken away first.
        let said = fetched(&machine, "20261215T020000Z");
        assert!(
            said.contains("data/atomos-restore/srv is taken away"),
            "{said}"
        );
        assert!(machine.holds(&fetched_at("20261215T020000Z")));
        // One the hub holds no backup of every dataset at.
        machine.write(
            "etc/datasets/data",
            "srv /srv pool\nnotes /srv/notes pool\n",
        );
        hub.zfs(&[
            "create",
            "-p",
            "backups/atomos-backups/files/data/notes/atomos-20261216T020000Z",
        ]);
        hub.zfs(&["snapshot", "backups/atomos-backups/files/data/notes/atomos-20261216T020000Z@atomos-20261216T020000Z"]);
        let fetch = machine.run("fetch-a-restore", &["data", "20261215T020000Z"], None);
        assert_eq!(fetch.status.code(), Some(1));
        assert!(
                told(&fetch).contains("holds no backup of every dataset of data as of 20261215T020000Z; it holds them as of: 20261216T020000Z"),
                "{}",
                told(&fetch)
            );
        let said = fetched(&machine, "newest");
        assert!(said.contains("as of 20261216T020000Z"), "{said}");
        hub.zfs(&["destroy", "-r", "backups/atomos-backups/files/data/notes"]);
        // Nothing to fetch yet, which a later pull changes: said apart
        // from a fetch refused.
        let fetch = machine.run("fetch-a-restore", &["data", "newest"], None);
        assert_eq!(
            fetch.status.code(),
            Some(i32::from(atomos_config::schema::backup::NOTHING_TO_FETCH))
        );
        assert!(
            told(&fetch).contains("holds no moment at which it holds every dataset of data yet"),
            "{}",
            told(&fetch)
        );
    }

    #[test]
    fn a_fetch_held_to_what_the_hub_listed_and_a_tampered_stream_refused() {
        let (machine, _hub) = backed_up();
        machine.write("far/10.9.0.2.tampered", "");
        let fetch = machine.run("fetch-a-restore", &["data", "newest"], None);
        assert!(!fetch.status.success());
        assert!(told(&fetch).contains("invalid stream"), "{}", told(&fetch));
        std::fs::remove_file(machine.at().join("far/10.9.0.2.tampered")).expect("removed");
        let listed = machine.run("ssh", &["atomos-backup@10.9.0.2", "list"], None);
        let listed = String::from_utf8_lossy(&listed.stdout).replace(
            &machine.property("data/srv@atomos-20261216T020000Z", "guid"),
            "77",
        );
        machine.write("far/10.9.0.2.listed", &listed);
        // A listing that names another snapshot confirms no moment: the
        // newest is the one before, and the later one said.
        let fetch = machine.run("fetch-a-restore", &["data", "newest"], None);
        assert!(fetch.status.success(), "{}", told(&fetch));
        assert!(
            told(&fetch).contains(
                "the hub holds no backup of every dataset of data as of 20261216T020000Z, \
                 which this machine took later: the newest it holds, 20261215T020000Z, is \
                 fetched, and atomos restore --at names another"
            ),
            "{}",
            told(&fetch)
        );
        assert!(
            told(&fetch).contains("as of 20261215T020000Z"),
            "{}",
            told(&fetch)
        );
        // Asked by its name, the stream is held to the listing.
        let fetch = machine.run("fetch-a-restore", &["data", "20261216T020000Z"], None);
        assert_eq!(fetch.status.code(), Some(1));
        assert!(
            told(&fetch).contains("is not the snapshot the hub listed"),
            "{}",
            told(&fetch)
        );
    }

    #[test]
    fn a_check_takes_only_what_this_machine_took_and_reads_it_whole_with_the_pool_s_key() {
        let (machine, _hub) = backed_up();
        fetched(&machine, "20261215T020000Z");
        let snapshot = fetched_at("20261215T020000Z");
        let content = machine
            .at()
            .join("content")
            .join(snapshot.replace('/', "%"));
        std::fs::create_dir_all(content.join("notes")).expect("made");
        std::fs::write(content.join("notes/ledger"), "1\n").expect("written");
        let check = machine.run("check-a-restore", &["data", "asked"], None);
        assert!(check.status.success(), "{}", told(&check));
        assert!(
                told(&check).contains("the dataset srv of data restores as of 20261215T020000Z, its moment marker names it: 2 files read whole, every block's MAC held; a bookmark of data/srv has its GUID, 1 snapshots behind the newest"),
                "{}",
                told(&check)
            );
        let calls = machine.calls();
        for call in [
            "zfs load-key -L file://",
            "mount -t zfs -o ro data/atomos-restore/srv@",
            "umount ",
            "zfs unload-key data/atomos-restore/srv",
        ] {
            assert!(calls.contains(call), "{call}: {calls}");
        }
        // A block whose MAC does not hold: refused, and the key let go.
        std::fs::write(content.with_extension("torn"), "").expect("written");
        let before = machine.calls().matches("unload-key").count();
        let check = machine.run("check-a-restore", &["data", "asked"], None);
        assert!(!check.status.success(), "{}", told(&check));
        assert_eq!(machine.calls().matches("unload-key").count(), before + 1);
        std::fs::remove_file(content.with_extension("torn")).expect("removed");
        // A snapshot no bookmark of the live dataset has the GUID of,
        // though it keeps others -- a pool made anew that has snapshotted
        // since: taken by the machine's own signature, and by nothing
        // less.
        machine.zfs(&["destroy", "data/srv#atomos-20261215T020000Z"]);
        let check = machine.run("check-a-restore", &["data", "asked"], None);
        assert!(check.status.success(), "{}", told(&check));
        assert!(
                told(&check).contains("files read whole, every block's MAC held; no bookmark of data/srv has its GUID, and this machine's signature holds its GUID"),
                "{}",
                told(&check)
            );
        let other = machine.property("data/srv@atomos-20261216T020000Z", "atomos:backup-signed");
        for (signed, refused) in [
            (other.as_str(), "it is under no signature of this machine's"),
            ("-", "the hub sent its backup unsigned"),
        ] {
            machine.zfs(&["set", &format!("atomos:backup-signed={signed}"), &snapshot]);
            let check = machine.run("check-a-restore", &["data", "asked"], None);
            assert_eq!(check.status.code(), Some(1), "{}", told(&check));
            assert!(
                    told(&check).contains(&format!("<3>the hub sent data/srv as of 20261215T020000Z as a snapshot this machine never took: no bookmark of data/srv has its GUID, and {refused}")),
                    "{}",
                    told(&check)
                );
        }
    }

    /// Requirement: a check cut short -- its unit's stop is `SIGKILL`,
    /// which runs no trap -- never stops the next one. Technique: fault
    /// injection, the state such a cut leaves laid by hand: the key of
    /// what it read still loaded. Oracle: OpenZFS loads no key twice
    /// (`atomos_testkit::zfs_answers`: "Key already loaded").
    #[test]
    fn a_check_lets_go_first_of_a_key_a_check_cut_short_left_loaded() {
        let (machine, _hub) = backed_up();
        fetched(&machine, "20261215T020000Z");
        let staged = "data/atomos-restore/srv";
        let cut_short = |machine: &Machine| {
            machine.zfs(&["load-key", "-L", "file:///run/key", staged]);
            assert_eq!(machine.property(staged, "keystatus"), "available");
        };
        cut_short(&machine);
        machine.write("calls", "");
        let check = machine.run("check-a-restore", &["data", "asked"], None);
        assert!(check.status.success(), "{}", told(&check));
        assert!(
            told(&check).contains(&format!(
                "the key of {staged}, loaded before this check began, is let go of\n"
            )),
            "{}",
            told(&check)
        );
        assert!(
            told(&check).contains("the dataset srv of data restores as of 20261215T020000Z"),
            "{}",
            told(&check)
        );
        assert_eq!(machine.property(staged, "keystatus"), "unavailable");
        // Let go of before anything is loaded, and only the key that was
        // loaded, an encryption root's: the staging, which holds none of
        // its own, and the pool are never asked to let one go.
        let calls = machine.calls();
        let unloaded: Vec<&str> = calls
            .lines()
            .filter(|call| call.starts_with("zfs unload-key ") || call.starts_with("zfs load-key "))
            .collect();
        assert_eq!(
            unloaded,
            [
                format!("zfs unload-key {staged}"),
                format!(
                    "zfs load-key -L file://{}/keys/key {staged}",
                    machine.at().display()
                ),
                format!("zfs unload-key {staged}"),
            ],
            "{calls}"
        );
        // Nothing left loaded: nothing let go of first, nothing said.
        let check = machine.run("check-a-restore", &["data", "asked"], None);
        assert!(check.status.success(), "{}", told(&check));
        assert!(
            !told(&check).contains("loaded before this check began"),
            "{}",
            told(&check)
        );
        // The breaker: without its first step the check fails at its
        // load, as ZFS refuses a key loaded already.
        cut_short(&machine);
        atomos_testkit::executable::write(
            machine.at().join("bin/check-without-the-first-unload"),
            machine.moved(&program(&CHECK.replacen("@UNLOADED_FIRST@\n", "", 1))),
            0o755,
        );
        let check = machine.run("check-without-the-first-unload", &["data", "asked"], None);
        assert!(!check.status.success(), "{}", told(&check));
        assert!(
            told(&check).contains(&format!("Key already loaded for '{staged}'")),
            "{}",
            told(&check)
        );
        assert!(!told(&check).contains("restores as of"), "{}", told(&check));
    }

    #[test]
    fn an_older_backup_handed_back_under_a_newer_name_or_guid_is_refused_by_its_moment_marker() {
        let (machine, hub) = backed_up();
        // The hub renames its copy of Monday's snapshot to Tuesday's
        // name: listed and sent with Monday's GUID, which a bookmark of
        // the machine's has.
        let generation = "backups/atomos-backups/files/data/srv/atomos-20261215T020000Z";
        let tuesday = format!("{generation}@atomos-20261216T020000Z");
        hub.zfs(&["release", "atomos-newest", &tuesday]);
        hub.zfs(&["destroy", &tuesday]);
        hub.zfs(&[
            "rename",
            &format!("{generation}@atomos-20261215T020000Z"),
            &tuesday,
        ]);
        let refused = |machine: &Machine| {
            fetched(machine, "newest");
            let check = machine.run("check-a-restore", &["data", "asked"], None);
            assert_eq!(check.status.code(), Some(1), "{}", told(&check));
            assert!(
                !told(&check).contains("files read whole"),
                "{}",
                told(&check)
            );
            told(&check)
        };
        let said = refused(&machine);
        assert!(
                said.contains("<3>the hub sent data/srv as of 20261216T020000Z as a snapshot of another moment: its moment marker names files data/srv@atomos-20261215T020000Z"),
                "{said}"
            );
        // And under Tuesday's GUID besides, which the stream says and
        // no MAC covers.
        let guid = machine.property("data/srv@atomos-20261216T020000Z", "guid");
        hub.write(
            &format!("z/{}/guid", tuesday.replace('/', "%")),
            &format!("{guid}\n"),
        );
        let said = refused(&machine);
        assert!(
            said.contains("its moment marker names files data/srv@atomos-20261215T020000Z"),
            "{said}"
        );
        // No marker at all, or a link in its place: no moment is proven.
        let content = machine
            .at()
            .join("content")
            .join(fetched_at("20261216T020000Z").replace('/', "%"))
            .join(".atomos-backup");
        for planted in [false, true] {
            fetched(&machine, "newest");
            std::fs::remove_file(content.join("moment")).expect("removed");
            if planted {
                std::os::unix::fs::symlink(
                    machine.at().join("etc/settings"),
                    content.join("moment"),
                )
                .expect("linked");
            }
            let check = machine.run("check-a-restore", &["data", "asked"], None);
            assert_eq!(check.status.code(), Some(1));
            assert!(
                told(&check).contains("without the moment marker every snapshot of it carries"),
                "{}",
                told(&check)
            );
        }
    }

    #[test]
    fn a_pool_that_lost_its_bookmarks_takes_back_what_its_own_signature_holds() {
        let (machine, _hub) = backed_up();
        fetched(&machine, "newest");
        for mark in ["20261215T020000Z", "20261216T020000Z"] {
            machine.zfs(&["destroy", &format!("data/srv#atomos-{mark}")]);
        }
        let check = machine.run("check-a-restore", &["data", "asked"], None);
        assert!(check.status.success(), "{}", told(&check));
        assert!(
            told(&check).contains("this machine's signature holds its GUID"),
            "{}",
            told(&check)
        );
        let snapshot = fetched_at("20261216T020000Z");
        // Another machine's signature, and none.
        let other = machine.property("data/srv@atomos-20261215T020000Z", "atomos:backup-signed");
        machine.zfs(&["set", &format!("atomos:backup-signed={other}"), &snapshot]);
        let check = machine.run("check-a-restore", &["data", "asked"], None);
        assert_eq!(check.status.code(), Some(1));
        assert!(
            told(&check).contains("under no signature of this machine's"),
            "{}",
            told(&check)
        );
        machine.zfs(&["set", "atomos:backup-signed=-", &snapshot]);
        let check = machine.run("check-a-restore", &["data", "asked"], None);
        assert!(
            told(&check).contains("the hub sent its backup unsigned"),
            "{}",
            told(&check)
        );
    }

    #[test]
    fn a_dataset_in_the_clear_under_another_root_or_key_or_with_a_property_of_its_own_is_neither_checked_nor_restored()
     {
        for (property, value) in [
            ("encryption", "off"),
            ("encryptionroot", "data/atomos-restore"),
            ("keyformat", "passphrase"),
            ("mountpoint", "/etc"),
        ] {
            let (machine, _hub) = backed_up();
            fetched(&machine, "newest");
            machine.zfs(&[
                "set",
                &format!("{property}={value}"),
                "data/atomos-restore/srv",
            ]);
            if property == "mountpoint" {
                // Received with the stream, which a raw send never carries.
                machine.write("z/data%atomos-restore%srv/s.mountpoint", "received\n");
            }
            let check = machine.run("check-a-restore", &["data", "asked"], None);
            assert_eq!(check.status.code(), Some(1), "{property}");
            assert!(
                told(&check).contains("is not encrypted under a key of its own"),
                "{}",
                told(&check)
            );
            machine.write(
                "etc/restore/data",
                &carried("restore data 20261216T100000Z newest"),
            );
            machine.zfs(&[
                "set",
                "atomos:restore-order=20261216T100000Z atomos-20261216T020000Z",
                "data",
            ]);
            let restore = machine.run("restore-a-pool", &["data"], None);
            assert_eq!(restore.status.code(), Some(1), "{property}");
            assert!(
                told(&restore).contains("nothing is put in place"),
                "{}",
                told(&restore)
            );
            assert!(machine.holds("data/srv"), "the live dataset stays");
        }
        let (machine, _hub) = backed_up();
        let check = machine.run("check-a-restore", &["data", "asked"], None);
        assert!(
            told(&check).contains("<3>nothing of data was fetched"),
            "{}",
            told(&check)
        );
    }

    #[test]
    fn an_order_file_that_holds_no_order_fails_every_program_that_reads_it_and_is_said() {
        let (machine, _hub) = backed_up();
        // The order beneath a comment, as the build laid it until M10.43
        // found it: no order, never "no order to carry out".
        machine.write(
            "etc/restore/data",
            &format!(
                "# Written by atomos\n{}",
                carried("restore data 20261216T100000Z newest")
            ),
        );
        for (program, arguments) in [
            ("fetch-a-restore", &["data", "ordered"][..]),
            ("check-a-restore", &["data", "ordered"]),
            ("restore-a-pool", &["data"]),
            ("release-a-restore", &["data"]),
        ] {
            let ran = machine.run(program, arguments, None);
            assert_eq!(ran.status.code(), Some(1), "{program}: {}", told(&ran));
            assert!(
                told(&ran).contains("<3>") && told(&ran).contains("/data is no restore order"),
                "{program}: {}",
                told(&ran)
            );
        }
        assert!(!machine.at().join("run/data").exists(), "nothing marked");
    }

    #[test]
    fn a_restore_order_is_fetched_checked_and_marked_where_only_root_marks() {
        let (machine, _hub) = backed_up();
        // No order: nothing done, nothing fetched.
        for program in ["fetch-a-restore", "check-a-restore"] {
            let ran = machine.run(program, &["data", "ordered"], None);
            assert!(
                ran.status.success() && told(&ran).contains("has no restore order"),
                "{}",
                told(&ran)
            );
        }
        let nothing = machine.run("restore-a-pool", &["data"], None);
        assert!(nothing.status.success() && nothing.stdout.is_empty());
        machine.write(
            "etc/restore/data",
            &carried("restore data 20261216T100000Z 20261215T020000Z"),
        );
        // Not fetched yet: the restore waits.
        let waits = machine.run("restore-a-pool", &["data"], None);
        assert!(
            told(&waits).contains("<5>the restore 20261216T100000Z of data waits"),
            "{}",
            told(&waits)
        );
        let said = fetched(&machine, "ordered");
        assert!(said.contains("as of 20261215T020000Z"), "{said}");
        let check = machine.run("check-a-restore", &["data", "ordered"], None);
        assert!(check.status.success(), "{}", told(&check));
        assert!(told(&check).contains("the machine starts again to put them in place"));
        assert!(
            machine.at().join("run/data").exists(),
            "word left for the restart"
        );
        // Marked where only root marks, with the GUID it read whole, and
        // the account that fetched left without its powers over it.
        let checked = machine.property("data/atomos-restore/srv@atomos-20261215T020000Z", "guid");
        assert_eq!(
            machine.property("data", "atomos:restore-order"),
            format!("20261216T100000Z atomos-20261215T020000Z {checked}")
        );
        assert!(
            machine
                .calls()
                .contains("zfs unallow -r -u atomos-restore data/atomos-restore")
        );
        // Received onto after the check: refused, until it is again what was read.
        machine.zfs(&[
            "snapshot",
            "data/atomos-restore/srv@atomos-20261215T030000Z",
        ]);
        let refused = machine.run("restore-a-pool", &["data"], None);
        assert_eq!(refused.status.code(), Some(1));
        assert!(
            told(&refused).contains(
                "<3>data/atomos-restore/srv is not what the check read whole for the restore \
                 20261216T100000Z: nothing is put in place"
            ),
            "{}",
            told(&refused)
        );
        assert!(
            machine.holds("data/srv") && !machine.holds("data/atomos-replaced/srv"),
            "nothing put in place"
        );
    }

    /// Verifies: REQ-BACKUP-192. Technique: fault-injection. Oracle: specification.
    ///
    /// A restore order is carried out after the version that runs is
    /// marked good (the coordinator, 2026-12-28: a version is judged by
    /// what it is, never by whether a hub answers): where its fetch
    /// cannot reach the hub, the fetch fails, said at the error's
    /// priority, and the pool stays as it was -- nothing replaced, the
    /// restore waiting for a fetch, said.
    #[test]
    fn a_restore_order_whose_hub_is_not_reached_fails_said_and_leaves_the_pool_as_it_was() {
        let (machine, _hub) = backed_up();
        machine.write(
            "etc/restore/data",
            "restore 20261216T100000Z 20261215T020000Z\n",
        );
        let live = machine.property("data/srv", "guid");
        std::fs::remove_file(machine.at().join("far/10.9.0.2")).expect("the hub unreached");
        let fetch = machine.run("fetch-a-restore", &["data", "ordered"], None);
        assert!(!fetch.status.success(), "{}", told(&fetch));
        assert!(
            told(&fetch).contains("No route to host"),
            "{}",
            told(&fetch)
        );
        let check = machine.run("check-a-restore", &["data", "ordered"], None);
        assert!(!check.status.success(), "{}", told(&check));
        assert!(
            told(&check).contains("<3>nothing of data was fetched"),
            "{}",
            told(&check)
        );
        let restore = machine.run("restore-a-pool", &["data"], None);
        assert!(
            told(&restore).contains("<5>the restore 20261216T100000Z of data waits"),
            "{}",
            told(&restore)
        );
        assert_eq!(
            machine.property("data/srv", "guid"),
            live,
            "the pool as it was"
        );
        assert!(
            !machine.holds("data/atomos-replaced/srv"),
            "nothing replaced"
        );
    }

    /// A machine whose order restores `data` as of Monday, fetched and
    /// checked, and its hub.
    fn checked() -> (Machine, Machine) {
        let (machine, hub) = backed_up();
        machine.write(
            "etc/restore/data",
            &carried("restore data 20261216T100000Z 20261215T020000Z"),
        );
        fetched(&machine, "ordered");
        let check = machine.run("check-a-restore", &["data", "ordered"], None);
        assert!(check.status.success(), "{}", told(&check));
        (machine, hub)
    }

    #[test]
    fn a_checked_restore_is_put_in_place_as_the_machine_starts_and_confirmed_once() {
        let (machine, _hub) = checked();
        // Marked: neither fetched nor checked again, and kept by the release.
        assert!(fetched(&machine, "ordered").contains("already"));
        let check = machine.run("check-a-restore", &["data", "ordered"], None);
        assert!(
            told(&check).contains("checked for the restore 20261216T100000Z already"),
            "{}",
            told(&check)
        );
        let release = machine.run("release-a-restore", &["data"], None);
        assert!(
            told(&release).contains("stays until it is put in place"),
            "{}",
            told(&release)
        );
        // As the machine starts: in place, what it replaces kept aside.
        let live_guid = machine.property("data/srv", "guid");
        let restore = machine.run("restore-a-pool", &["data"], None);
        assert!(restore.status.success(), "{}", told(&restore));
        assert!(
            told(&restore).contains("the restore 20261216T100000Z of data is in place"),
            "{}",
            told(&restore)
        );
        assert!(machine.holds("data/srv@atomos-20261215T020000Z"));
        assert!(
            !machine.holds("data/srv@atomos-20261216T020000Z"),
            "the backup as of the moment asked"
        );
        assert_eq!(
            machine.property("data/srv", "mountpoint"),
            machine.at().join("srv").display().to_string(),
            "its own properties"
        );
        assert_eq!(
            machine.property("data/atomos-replaced/srv", "guid"),
            live_guid
        );
        assert_eq!(
            machine.property("data/atomos-replaced/srv", "canmount"),
            "off"
        );
        assert!(
            machine.holds("data/atomos-journal"),
            "the early key's are not put back"
        );
        assert_eq!(
            machine.property("data", "atomos:restored"),
            "20261216T100000Z"
        );
        // Carried out: nothing again.
        let again = machine.run("restore-a-pool", &["data"], None);
        assert!(
            again.status.success() && again.stdout.is_empty(),
            "{}",
            told(&again)
        );
        // A second restore waits for the first one's confirmation.
        machine.write(
            "etc/restore/data",
            &carried("restore data 20261217T100000Z newest"),
        );
        fetched(&machine, "ordered");
        assert!(
            machine
                .run("check-a-restore", &["data", "ordered"], None)
                .status
                .success()
        );
        let refused = machine.run("restore-a-pool", &["data"], None);
        assert_eq!(refused.status.code(), Some(1));
        assert!(
            told(&refused).contains(
                "still keeps what the restore 20261216T100000Z replaced: confirm it first"
            ),
            "{}",
            told(&refused)
        );
        // Confirmed: what it replaced destroyed, once.
        machine.write(
            "etc/restore/data",
            &carried("confirm data 20261216T100000Z"),
        );
        let confirmed = machine.run("restore-a-pool", &["data"], None);
        assert!(
            told(&confirmed).contains("is destroyed, as confirmed"),
            "{}",
            told(&confirmed)
        );
        assert!(!machine.holds("data/atomos-replaced"));
        assert_eq!(
            machine.property("data", "atomos:restore-confirmed"),
            "20261216T100000Z"
        );
        let again = machine.run("restore-a-pool", &["data"], None);
        assert!(again.status.success() && again.stdout.is_empty());
    }

    #[test]
    fn a_restore_cut_short_is_taken_up_where_it_was_left() {
        let (machine, _hub) = backed_up();
        machine.write("etc/datasets/data", "srv /srv pool\nnotes /notes pool\n");
        machine.zfs(&[
            "create",
            "-o",
            "encryption=aes-256-gcm",
            "-o",
            "keyformat=raw",
            "-o",
            "encryptionroot=data/notes",
            "data/notes",
        ]);
        let mut mark = "20261216T100000Z atomos-20261216T020000Z".to_owned();
        for name in ["srv", "notes"] {
            let staged = format!("data/atomos-restore/{name}");
            machine.zfs(&[
                "create",
                "-o",
                "encryption=aes-256-gcm",
                "-o",
                "keyformat=raw",
                "-o",
                &format!("encryptionroot={staged}"),
                &staged,
            ]);
            machine.zfs(&["snapshot", &format!("{staged}@atomos-20261216T020000Z")]);
            mark = format!(
                "{mark} {}",
                machine.property(&format!("{staged}@atomos-20261216T020000Z"), "guid")
            );
        }
        machine.zfs(&[
            "set",
            "atomos:restore-moment=atomos-20261216T020000Z",
            "data/atomos-restore",
        ]);
        machine.zfs(&["set", &format!("atomos:restore-order={mark}"), "data"]);
        machine.write(
            "etc/restore/data",
            &carried("restore data 20261216T100000Z newest"),
        );
        machine.fails(
            "rename data/atomos-restore/notes data/notes",
            "the machine stopped",
        );
        let cut = machine.run("restore-a-pool", &["data"], None);
        assert!(!cut.status.success());
        std::fs::remove_dir_all(machine.at().join("fails")).expect("removed");
        let taken_up = machine.run("restore-a-pool", &["data"], None);
        assert!(taken_up.status.success(), "{}", told(&taken_up));
        assert!(
            machine.holds("data/atomos-replaced/srv")
                && machine.holds("data/atomos-replaced/notes")
        );
        assert!(
            !machine.holds("data/atomos-restore/srv")
                && !machine.holds("data/atomos-restore/notes")
        );
    }

    /// One of the restore's last records, before it says it is in place.
    #[derive(Clone, Copy)]
    enum Record {
        /// The order recorded carried out on the pool.
        Restored,
        /// The check's mark taken away from the pool.
        Ordered,
        /// The fetch's moment taken away from the pool's staging.
        Moment,
    }

    /// The restore's lines of `records`, in their order.
    fn lines(records: &[Record]) -> String {
        records
            .iter()
            .map(|record| match record {
                Record::Restored => format!("zfs set \"{RESTORED}=$order\" \"$pool\"\n"),
                Record::Ordered => format!("zfs inherit {ORDERED} \"$pool\"\n"),
                Record::Moment => format!("zfs inherit {MOMENT} \"$staged\"\n"),
            })
            .collect()
    }

    /// The restore's own order of its last records: carried out first,
    /// then the check's mark and the fetch's moment taken away.
    const RECORDED_FIRST: [Record; 3] = [Record::Restored, Record::Ordered, Record::Moment];

    /// The order of the same records until 2026-12-26: the mark and the
    /// moment taken away before the order is recorded carried out.
    const RECORDED_LAST: [Record; 3] = [Record::Ordered, Record::Moment, Record::Restored];

    /// A machine whose restore of `data` as of Monday was fetched and
    /// checked, then stopped at the call `stopped`, as a stop ends the
    /// unit, by SIGKILL: what it had done stays, and nothing after it is
    /// done. The machine, its hub, and the GUIDs of the live dataset and
    /// of the snapshot the check read whole.
    fn stopped_at(stopped: &str) -> (Machine, Machine, String, String) {
        let (machine, hub) = checked();
        let live = machine.property("data/srv", "guid");
        let read_whole =
            machine.property("data/atomos-restore/srv@atomos-20261215T020000Z", "guid");
        machine.fails(stopped, "the machine stopped");
        let cut = machine.run("restore-a-pool", &["data"], None);
        assert_eq!(cut.status.code(), Some(1), "{}", told(&cut));
        assert!(told(&cut).contains("the machine stopped"), "{}", told(&cut));
        std::fs::remove_dir_all(machine.at().join("fails")).expect("removed");
        (machine, hub, live, read_whole)
    }

    #[test]
    fn a_restore_stopped_once_it_is_recorded_is_found_carried_out_and_left_alone_at_the_next_start()
    {
        let (machine, _hub, live, read_whole) = stopped_at("inherit atomos:restore-order data");
        // Stopped right after the record: the check's mark and the
        // fetch's moment are left beside it.
        assert_eq!(
            machine.property("data", "atomos:restored"),
            "20261216T100000Z"
        );
        assert!(
            machine
                .property("data", "atomos:restore-order")
                .starts_with("20261216T100000Z atomos-20261215T020000Z "),
            "{}",
            machine.property("data", "atomos:restore-order")
        );
        assert_eq!(
            machine.property("data/atomos-restore", "atomos:restore-moment"),
            "atomos-20261215T020000Z"
        );
        // The next start: the order is carried out, and the restore says
        // nothing and does nothing.
        let next = machine.run("restore-a-pool", &["data"], None);
        assert!(next.status.success(), "{}", told(&next));
        assert_eq!(told(&next), "");
        assert_eq!(
            machine.property("data/srv@atomos-20261215T020000Z", "guid"),
            read_whole
        );
        assert_eq!(machine.property("data/atomos-replaced/srv", "guid"), live);
        // Nor are the order's fetch and check started for it again, and
        // the release takes the fetch's moment away.
        for program in ["fetch-a-restore", "check-a-restore"] {
            let ran = machine.run(program, &["data", "ordered"], None);
            assert!(
                ran.status.success() && told(&ran).contains("has no restore order"),
                "{}",
                told(&ran)
            );
        }
        let release = machine.run("release-a-restore", &["data"], None);
        assert!(release.status.success(), "{}", told(&release));
        assert_eq!(
            machine.property("data/atomos-restore", "atomos:restore-moment"),
            "-"
        );
    }

    #[test]
    fn a_restore_stopped_right_before_its_record_is_taken_up_and_recorded_at_the_next_start() {
        let (machine, _hub, live, read_whole) =
            stopped_at("set atomos:restored=20261216T100000Z data");
        // Stopped right before the record: in place, and not recorded.
        assert_eq!(
            machine.property("data/srv@atomos-20261215T020000Z", "guid"),
            read_whole
        );
        assert_eq!(machine.property("data", "atomos:restored"), "-");
        // The next start runs it again from its first step, moves
        // nothing twice, and records it.
        let again = machine.run("restore-a-pool", &["data"], None);
        assert!(again.status.success(), "{}", told(&again));
        assert_eq!(
            told(&again),
            "the restore 20261216T100000Z of data is in place; what it replaced is kept in \
                 data/atomos-replaced until it is confirmed\n"
        );
        assert_eq!(
            machine.property("data", "atomos:restored"),
            "20261216T100000Z"
        );
        assert_eq!(
            machine.property("data/srv@atomos-20261215T020000Z", "guid"),
            read_whole
        );
        assert_eq!(machine.property("data/atomos-replaced/srv", "guid"), live);
        assert_eq!(machine.property("data", "atomos:restore-order"), "-");
        assert_eq!(
            machine.property("data/atomos-restore", "atomos:restore-moment"),
            "-"
        );
    }

    #[test]
    fn a_dataset_kept_aside_by_a_restore_stopped_right_after_its_move_is_never_mounted() {
        let (machine, _hub, live, read_whole) =
            stopped_at("set canmount=off data/atomos-replaced/srv");
        // Stopped between the live dataset's move aside and its
        // `canmount`: moved, with no `canmount` of its own yet, and the
        // backup not yet in its place.
        assert_eq!(machine.property("data/atomos-replaced/srv", "guid"), live);
        assert!(!machine.holds("data/srv"));
        assert_eq!(
            machine.property("data/atomos-restore/srv@atomos-20261215T020000Z", "guid"),
            read_whole
        );
        // The next start takes it up there: never mounted, and the
        // backup in its place.
        let again = machine.run("restore-a-pool", &["data"], None);
        assert!(again.status.success(), "{}", told(&again));
        assert_eq!(
            machine.property("data/atomos-replaced/srv", "canmount"),
            "off"
        );
        assert_eq!(
            machine.property("data/srv@atomos-20261215T020000Z", "guid"),
            read_whole
        );
        assert_eq!(
            machine.property("data", "atomos:restored"),
            "20261216T100000Z"
        );
    }

    #[test]
    fn the_former_order_of_the_records_leaves_a_restore_stopped_between_them_never_recorded() {
        // The breaker: the check's mark and the fetch's moment taken
        // away before the order is recorded carried out, as the restore
        // did until 2026-12-26, and the same stop -- right before the
        // record -- lands between them.
        let (machine, _hub) = checked();
        let own = program(RESTORE);
        let recorded_first = lines(&RECORDED_FIRST);
        assert!(own.contains(&recorded_first), "{own}");
        let former = own.replace(&recorded_first, &lines(&RECORDED_LAST));
        atomos_testkit::executable::write(
            machine.at().join("bin/restore-a-pool"),
            machine.moved(&former),
            0o755,
        );
        machine.fails(
            "set atomos:restored=20261216T100000Z data",
            "the machine stopped",
        );
        let cut = machine.run("restore-a-pool", &["data"], None);
        assert_eq!(cut.status.code(), Some(1), "{}", told(&cut));
        std::fs::remove_dir_all(machine.at().join("fails")).expect("removed");
        // At every start after it the restore waits for a check it had
        // taken the mark of away.
        for _ in 0..2 {
            let waits = machine.run("restore-a-pool", &["data"], None);
            assert!(waits.status.success(), "{}", told(&waits));
            assert_eq!(
                told(&waits),
                "<5>the restore 20261216T100000Z of data waits: its backups are not \
                     fetched and checked for it yet\n"
            );
        }
        // Fetched and checked for it again, it is refused at every start
        // after: what it would keep aside is kept aside already.
        fetched(&machine, "ordered");
        let check = machine.run("check-a-restore", &["data", "ordered"], None);
        assert!(check.status.success(), "{}", told(&check));
        for _ in 0..2 {
            let refused = machine.run("restore-a-pool", &["data"], None);
            assert_eq!(refused.status.code(), Some(1), "{}", told(&refused));
            assert!(
                told(&refused).contains("dataset already exists"),
                "{}",
                told(&refused)
            );
        }
        assert_eq!(machine.property("data", "atomos:restored"), "-");
    }

    #[test]
    fn a_release_takes_away_what_a_fetch_left() {
        let (machine, _hub) = backed_up();
        fetched(&machine, "newest");
        let release = machine.run("release-a-restore", &["data"], None);
        assert!(release.status.success(), "{}", told(&release));
        assert!(!machine.holds("data/atomos-restore/srv"));
        assert_eq!(
            machine.property("data/atomos-restore", "atomos:restore-moment"),
            "-"
        );
    }
}

mod delegation {
    use super::{MONDAY, Machine, files, site, snapshotted, told};

    /// The hub's tree as it is: each dataset below the pool, by name.
    fn tree(hub: &Machine) -> String {
        hub.zfs(&[
            "list",
            "-H",
            "-o",
            "name",
            "-t",
            "filesystem",
            "-r",
            "backups",
        ])
    }

    /// Verifies: D-20261225-0413-3 (item 3). Technique: state transition --
    /// the tree made; a dataset's parent lost; its machine's pool's part
    /// lost; the whole tree lost. Oracle: the owner's decision ("never made
    /// again empty; a loss is said and what hangs on it held") and the
    /// coordinator's decision 5 of 2026-12-30 on madeonce (each dataset's
    /// parent from the project, never made by a pull): each part not there
    /// said as an error, nothing of the backup's making one anew, the
    /// machine it is of given no power to receive -- the delegation ending
    /// well for the rest of the hub -- and pulled not at all, never a first
    /// pull into an empty tree -- `zfs list` the same before and after; the
    /// tree's root lost, nothing granted and the delegation failed.
    #[test]
    fn a_part_of_the_hub_s_tree_lost_is_said_and_never_made_anew_nor_pulled_into() {
        let (machine, hub) = site();
        snapshotted(&machine, MONDAY);
        // A dataset's parent lost alone -- the first the pull takes, so
        // that nothing is received before it: said, and never made by the
        // pull.
        hub.zfs(&[
            "destroy",
            "-r",
            "backups/atomos-backups/files/data/atomos-journal",
        ]);
        let before = tree(&hub);
        let made = hub.calls().matches("zfs create").count();
        let delegated = hub.run("delegate-the-backup", &["hub", "backups"], None);
        assert!(delegated.status.success(), "{}", told(&delegated));
        assert!(
            told(&delegated).contains(
                "<3>backups/atomos-backups/files/data/atomos-journal, which the import of its \
                 pool makes once, is not there"
            ),
            "{}",
            told(&delegated)
        );
        let pull = hub.run("pull-a-backup", &["files"], None);
        assert_eq!(pull.status.code(), Some(1), "{}", told(&pull));
        assert!(
            told(&pull)
                .contains("<3>backups/atomos-backups/files/data/atomos-journal, which the import"),
            "{}",
            told(&pull)
        );
        assert_eq!(
            hub.calls().matches("zfs create").count(),
            made,
            "nothing made"
        );
        assert_eq!(tree(&hub), before, "nothing made anew");
        // Lost before anything was received below it: a generation's held
        // snapshot is never destroyed by `destroy -r`.
        hub.zfs(&["destroy", "-r", "backups/atomos-backups/files/data"]);
        let before = tree(&hub);
        let granted = hub
            .calls()
            .matches("zfs allow -u atomos-receive-1 ")
            .count();
        let delegated = hub.run("delegate-the-backup", &["hub", "backups"], None);
        // The rest of the hub runs: every pull and the thinning require the
        // delegation, which ends well.
        assert!(delegated.status.success(), "{}", told(&delegated));
        assert!(
            told(&delegated).contains(
                "<3>backups/atomos-backups/files/data, which the import of its pool makes once, \
                 is not there: nothing is received below it, and it is not made anew, empty"
            ),
            "{}",
            told(&delegated)
        );
        assert_eq!(
            hub.calls()
                .matches("zfs allow -u atomos-receive-1 ")
                .count(),
            granted,
            "no power to receive below a tree that is not whole"
        );
        assert!(
            told(&delegated).contains("the hub's accounts hold their powers"),
            "the rest of the hub's granted"
        );
        let pull = hub.run("pull-a-backup", &["files"], None);
        assert_eq!(pull.status.code(), Some(1), "{}", told(&pull));
        assert!(
            told(&pull)
                .contains("<3>backups/atomos-backups/files/data/atomos-journal, which the import"),
            "{}",
            told(&pull)
        );
        assert!(!told(&pull).contains("pulled"), "{}", told(&pull));
        assert_eq!(tree(&hub), before, "nothing made anew");

        hub.zfs(&["destroy", "-r", "backups/atomos-backups"]);
        let delegated = hub.run("delegate-the-backup", &["hub", "backups"], None);
        assert_eq!(delegated.status.code(), Some(1), "{}", told(&delegated));
        assert!(told(&delegated).contains("<3>backups/atomos-backups, which the import"));
        let pull = hub.run("pull-a-backup", &["files"], None);
        assert_eq!(pull.status.code(), Some(1), "{}", told(&pull));
        assert_eq!(tree(&hub), "backups\n", "nothing made anew");
    }

    /// Verifies: D-20261223-0423-2 and D-20261225-0413-3. Technique: state
    /// transition -- the tree as the import made it apart; a person's
    /// `readonly=off` and `mountpoint` on parts of it; the delegation at
    /// the next start. Oracle: the review of madeonce, finding 7 -- the
    /// tree's properties are set once, by its making, and the delegation
    /// reads them: a departure said as a warning, never set back, and the
    /// machine still given its powers.
    #[test]
    fn a_departure_from_the_tree_made_apart_is_said_and_never_set_back() {
        let (_machine, hub) = site();
        let delegated = hub.run("delegate-the-backup", &["hub", "backups"], None);
        assert!(delegated.status.success(), "{}", told(&delegated));
        assert!(!told(&delegated).contains("<4>"), "{}", told(&delegated));
        hub.zfs(&["set", "readonly=off", "backups/atomos-backups/files"]);
        hub.zfs(&["set", "mountpoint=/srv/backups", "backups/atomos-backups"]);
        let delegated = hub.run("delegate-the-backup", &["hub", "backups"], None);
        assert!(delegated.status.success(), "{}", told(&delegated));
        let said = told(&delegated);
        for (dataset, mountpoint, readonly) in [
            ("backups/atomos-backups", "/srv/backups", "on"),
            ("backups/atomos-backups/files", "none", "off"),
        ] {
            assert!(
                said.contains(&format!(
                    "<4>{dataset} has mountpoint={mountpoint} and readonly={readonly}, where the \
                     import of its pool made it apart, none and on: a departure, said, and not \
                     set back\n"
                )),
                "{said}"
            );
            assert_eq!(hub.property(dataset, "readonly"), readonly);
            assert_eq!(hub.property(dataset, "mountpoint"), mountpoint);
        }
        assert!(
            said.contains("files is received as atomos-receive-1"),
            "{said}"
        );
    }

    #[test]
    fn a_machine_s_accounts_get_their_powers_back_anew_and_a_send_s_hold_is_let_go() {
        let machine = files();
        machine.zfs(&["snapshot", "data/srv@atomos-20261215T020000Z"]);
        machine.zfs(&["hold", "atomos-send-41", "data/srv@atomos-20261215T020000Z"]);
        machine.zfs(&["hold", "keep", "data/srv@atomos-20261215T020000Z"]);
        let delegated = machine.run("delegate-the-backup", &["machine", "data"], None);
        assert!(delegated.status.success(), "{}", told(&delegated));
        assert!(told(&delegated).contains("is let go of by atomos-send-41"));
        assert_eq!(
            machine.property("data/srv@atomos-20261215T020000Z", "userrefs"),
            "1",
            "another's hold stays"
        );
        let calls = machine.calls();
        let first_grant = calls.find("zfs allow").expect("granted");
        for account in [
            "atomos-backup",
            "atomos-snapshot",
            "atomos-thin",
            "atomos-restore",
        ] {
            let taken = calls
                .find(&format!("zfs unallow -r -u {account} data"))
                .expect(account);
            assert!(
                taken < first_grant,
                "{account} taken back before anything is granted"
            );
        }
        for grant in [
            "zfs allow -u atomos-backup hold,release,send:encrypted data/srv",
            "zfs allow -u atomos-snapshot bookmark,destroy,mount,snapshot,userprop data/atomos-journal",
            "zfs allow -u atomos-restore create,destroy,mount,receive:append,userprop data/atomos-restore",
        ] {
            assert!(calls.contains(grant), "{grant}: {calls}");
        }
        assert!(
            !calls.contains(" send data") && !calls.contains(",receive,"),
            "{calls}"
        );
    }

    #[test]
    fn a_hub_bounds_each_machine_by_its_share_and_grants_it_its_own_part_alone() {
        let (_machine, hub) = site();
        // The calls the delegation made, before the test's own reading of a
        // property below adds one of its own.
        let calls = hub.calls();
        assert_eq!(hub.property("backups/atomos-backups", "readonly"), "on");
        // Each machine's share reckoned and set by the pools' program
        // before its account is granted it -- never by a reckoning of the
        // script's own, nor a `zfs get` of it (the review of poolhardening,
        // finding 4) -- its dataset made by the import alone, never here.
        let shared = calls
            .find("atomos-pools shared backups backups/atomos-backups/files\n")
            .expect(&calls);
        let granted = calls.find("zfs allow -u atomos-receive-1 ").expect(&calls);
        assert!(shared < granted, "{calls}");
        // What it reads of the tree is whether the import made it apart.
        assert!(
            calls
                .lines()
                .filter(|call| call.starts_with("zfs get"))
                .all(|call| call.starts_with("zfs get -H -o value mountpoint ")
                    || call.starts_with("zfs get -H -o value readonly ")),
            "{calls}"
        );
        // Nothing made from the delegation's first call on: the test's own
        // making of the tree, as the import makes it, comes before.
        let delegation = &calls[calls.find("zfs unallow ").expect("taken back")..];
        assert!(!delegation.contains("zfs create"), "{calls}");
        for call in [
            "zfs unallow -r -u atomos-receive-1 backups",
            "zfs allow -u atomos-receive-1 create,hold,mount,receive:append,release,userprop backups/atomos-backups/files",
            "zfs allow -u atomos-thin destroy,mount,userprop backups/atomos-backups",
            "zfs allow -d -u atomos-backup hold,release,send:encrypted backups/atomos-backups",
        ] {
            assert!(calls.contains(call), "{call}: {calls}");
        }
        // The thinning's powers, exactly those named and granted once
        // (the coordinator's ruling of 2026-12-27 on `userprop`): none
        // more beside them, none granted by another call.
        let thinning: Vec<&str> = calls
            .lines()
            .filter(|call| call.starts_with("zfs allow ") && call.contains(" atomos-thin "))
            .collect();
        assert_eq!(
            thinning,
            ["zfs allow -u atomos-thin destroy,mount,userprop backups/atomos-backups"]
        );
        // The tree is read, never set: the import made it apart.
        assert!(
            !calls.contains("zfs set mountpoint")
                && !calls.contains("zfs set readonly")
                && !calls.contains("zfs set canmount"),
            "{calls}"
        );
        let neither = Machine::new("machine=x\n");
        let said = neither.run("delegate-the-backup", &["both"], None);
        assert_eq!(said.status.code(), Some(2));
        assert!(told(&said).contains("is neither machine nor hub"));
    }
}

mod signatures {

    use super::{MONDAY, days_after, fetched, pulled, site, snapshotted, told};

    #[test]
    #[ignore = "an oracle: needs the pinned ssh-keygen and env, and the mechanism stage runs it"]
    fn openssh_verifies_the_signature_a_snapshot_carries_and_refuses_one_changed() {
        let (mut machine, hub) = site();
        // OpenSSH's own `ssh-keygen` in the stand-in's place -- the
        // image's, Debian's, pinned, which the machine's programs find
        // once they run over the environment -- and a key of its making
        // that the machine signs with.
        std::fs::remove_file(machine.at().join("bin/ssh-keygen")).expect("removed");
        machine.pinned = true;
        let key = machine.at().join("keys/key");
        std::fs::remove_file(&key).expect("removed");
        let made = atomos_testkit::run::pinned("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "files", "-f"])
            .arg(&key)
            .status()
            .expect("unshare runs");
        assert!(made.success());
        let public = std::fs::read_to_string(key.with_extension("pub")).expect("read");
        let public: Vec<&str> = public.split_whitespace().take(2).collect();
        machine.write(
            "etc/allowed_signers",
            &format!("files namespaces=\"atomos-backup\" {}\n", public.join(" ")),
        );
        snapshotted(&machine, MONDAY);
        pulled(&hub);
        snapshotted(&machine, days_after(MONDAY, 1, "20261216T020000Z"));
        pulled(&hub);
        fetched(&machine, "newest");
        for mark in ["20261215T020000Z", "20261216T020000Z"] {
            machine.zfs(&["destroy", &format!("data/srv#atomos-{mark}")]);
        }
        let check = machine.run("check-a-restore", &["data", "asked"], None);
        assert!(check.status.success(), "{}", told(&check));
        assert!(told(&check).contains("this machine's signature holds its GUID"));
        // One character of it changed: refused.
        let snapshot = "data/atomos-restore/srv@atomos-20261216T020000Z";
        let signed = machine.property(snapshot, "atomos:backup-signed");
        let middle = signed.len() / 2;
        let flipped = if &signed[middle..=middle] == "A" {
            "B"
        } else {
            "A"
        };
        let changed = format!("{}{flipped}{}", &signed[..middle], &signed[middle + 1..]);
        machine.zfs(&["set", &format!("atomos:backup-signed={changed}"), snapshot]);
        let check = machine.run("check-a-restore", &["data", "asked"], None);
        assert_eq!(check.status.code(), Some(1), "{}", told(&check));
        assert!(told(&check).contains("under no signature of this machine's"));
    }
}

mod client {
    use atomos_cryptography::policy::SSH;

    use super::program;

    /// Verifies: REQ-SEC-253. Technique: differential. Oracle:
    /// specification (the cryptography register's SSH rows), read by
    /// the image's own OpenSSH.
    ///
    /// What every program of the backup's asks an endpoint for, as the
    /// image's OpenSSH -- Debian's, pinned (decision 0077) -- reads the
    /// options it reaches one with (`ssh -G`): the register's key
    /// exchange, cipher and MAC, each whole, and the one kind of key a
    /// machine makes as the only host key it takes.
    #[test]
    #[ignore = "an oracle: needs the pinned ssh, and the mechanism stage runs it"]
    fn the_image_s_openssh_reads_the_client_s_options_as_the_register_s_lists() {
        let reach = program(super::super::REACHED);
        let words: Vec<&str> = reach.split_whitespace().collect();
        let options: Vec<&str> = words
            .windows(2)
            .filter(|pair| pair[0] == "-o")
            .map(|pair| pair[1])
            .collect();
        assert!(
            options
                .iter()
                .any(|option| option.starts_with("KexAlgorithms=")),
            "{reach}"
        );
        let read = atomos_testkit::run::pinned("ssh")
            .args(["-G", "-F", "/dev/null"])
            .args(options.iter().flat_map(|option| ["-o", option]))
            .arg("atomos-backup@192.0.2.1")
            .output()
            .expect("unshare runs");
        let said = String::from_utf8_lossy(&read.stdout);
        assert!(
            read.status.success(),
            "{said}{}",
            String::from_utf8_lossy(&read.stderr)
        );
        for (keyword, list) in [
            ("kexalgorithms", SSH.key_exchange),
            ("ciphers", SSH.ciphers),
            ("macs", SSH.macs),
            ("hostkeyalgorithms", SSH.key),
        ] {
            let line = format!("{keyword} {list}");
            assert!(
                said.lines().any(|read| read == line),
                "{line:?} in:\n{said}"
            );
        }
    }
}

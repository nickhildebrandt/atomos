// SPDX-License-Identifier: Apache-2.0

//! Earlier versions of a person's files on a booted desktop (roadmap
//! M22.23; the owner, 2026-12-18): `ada`'s home a dataset of the machine's
//! pool, snapshotted by the backup's names, read by her from the dataset's
//! snapshot directory -- ZFS mounting a snapshot as she looks into it, the
//! kernel judging each file by the rights it had then -- and an earlier
//! version restored beside the file in Files, by the keys a person presses.
//!
//! Files reads the snapshots itself: no service of atomos's lists or opens
//! them, and nothing gives Files a right `ada` does not have. That the
//! directory suffices is what this case measures, with a breaker for each
//! boundary: a snapshot is read-only; a file that was not hers to read when
//! it was kept stays unreadable; another account reads nothing of her
//! home's snapshots; and a snapshot open while it is thinned stays until it
//! is closed.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::{Path, PathBuf};
use std::time::Instant;

use atomos_backup_moment::{Moment, SNAPSHOT_PREFIX};
use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, Transcript, asked, booted_from};
use atomos_testkit::timeout::Timeout;

use super::alarms::CALL;
use super::building::{
    built_answering, enrolled_firmware, its_raw_disk, setup_credential, signing_keys, started_from,
};
use super::desktop::{as_ada, as_ada_until, every_app_stopped, its_hardware, settled};
use super::desktop_apps::{UnitState, focused_by_the_person, unit_states};
use super::kept::{machine_own, with_ssh_forwarded};
use super::login::{BOUNDED_CONFIGURATION, EXAMPLE_KEY};
use super::pooled::as_root;
use super::vaulted::{PASSPHRASE, admitted};
use super::vm::{changed_in_its_project, looked_up_as_recommended};
use crate::common::administrator::acknowledging;
use crate::common::fixtures::{SEALED_ACKNOWLEDGES, edited, session_acknowledged};

/// What the bounded fixture is given beside its desktop: a pool whose one
/// dataset is `ada`'s home, and the vault that opens at boot by its TPM, as
/// every machine's does, which its test acknowledges
/// ([`SEALED_ACKNOWLEDGES`]).
const HOME_ON_A_POOL: &str = "pools:
  - name: data
    capacity: 2GiB
    disks: 1
    datasets:
      - name: ada
        path: /home/ada
vault:
  unlock: tpm
updates:
  reachable_from: [lan]
";

/// The bounded fixture's last acknowledgement, which [`UNBACKED`] follows.
const ROOT_ACKNOWLEDGED: &str =
    "    because: the test logs in as root with the key its build made\n";

/// The pool's data has no backup: acknowledged as the pooled fixture does,
/// the test's disk thrown away with the test. The case takes its snapshots
/// itself, by the backup's names, as the backup takes them where there is
/// a hub.
const UNBACKED: &str = "  - warning: data-without-backup
    digest: 7701a109d2b17fe8f3d867184b9e62dd971e22ec0a9e5b20b9a9cf5f0a55309e
    because: the test's disk is thrown away with the test
";

/// The moments of the two snapshots the case takes, as the backup names
/// them (Q-454), oldest first.
const MOMENTS: [&str; 2] = ["20261223T020000Z", "20261224T020000Z"];

/// Where `ada` reads the snapshot of `moment` of her home.
fn snapshot_of(moment: &str) -> String {
    format!("/home/ada/.zfs/snapshot/atomos-{moment}")
}

/// The machine: the bounded fixture with `ada`'s desktop session, her home
/// the dataset `data/ada` of its pool, and `also` -- what a test lays on
/// it of its own -- built in `at` and started. Answers the machine, the
/// port its SSH is reached at, `ada`'s key and root's.
pub(crate) fn a_desktop_whose_home_is_a_dataset(
    at: &Path,
    also: &str,
) -> (Machine, u16, PathBuf, PathBuf) {
    let key = at.join("key");
    let made = atomos_testkit::run::command("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "versions@test", "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen runs; the effect stage checks that it is installed");
    assert!(made.success(), "no key was made");
    let public = std::fs::read_to_string(at.join("key.pub")).expect("its public half");
    let configuration = changed_in_its_project(at, BOUNDED_CONFIGURATION, |fixture| {
        let keyed = edited(&fixture, EXAMPLE_KEY, public.trim());
        format!(
            "{}\ndesktop:\n  users: [ada]\n{HOME_ON_A_POOL}{also}",
            edited(
                &keyed,
                ROOT_ACKNOWLEDGED,
                &format!("{ROOT_ACKNOWLEDGED}{UNBACKED}")
            )
        )
    });
    looked_up_as_recommended(at);
    admitted(at.as_os_str());
    session_acknowledged(at, "bounded.atomos.yaml");
    acknowledging(at, "bounded.atomos.yaml", SEALED_ACKNOWLEDGES);
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    its_raw_disk(at);
    let (vault, own) = machine_own(at, "bounded");
    let (machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            at,
            &machine::Machine {
                disks: vec![booted_from(&started_from(at))],
                ports: vec![asked(at)],
                // The image's key the stand-in for atomos Setup installs its
                // vault with at the first start, sealed to the TPM, the
                // machine then starting again (D-20261224-0120).
                credentials: vec![setup_credential(at, &vault, &own)],
                ..its_hardware(at, network)
            },
        )
    });
    (machine, port, key, at.join("keys/ssh-root"))
}

/// Earlier versions of `ada`'s files, on the machine of
/// [`a_desktop_whose_home_is_a_dataset`]: her files written, her home
/// snapshotted as the backup names its snapshots, changed and snapshotted
/// again -- in Files between the two, the file's one version opened from its
/// context menu and restored beside it; each read back from the snapshot
/// directory by her, with the time the first look and a later one take said
/// for the record; and the boundaries broken.
pub(crate) fn earlier_versions_of_a_person_s_files(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    // Her home is hers as the image gave it at the start
    // ([`her_home_is_hers`]): nothing here gives it to her.
    as_ada(
        port,
        key,
        "mkdir -p ~/Kept ~/Closed && printf 'first\\n' > ~/Kept/report.txt && \
         printf 'closed then\\n' > ~/Closed/secret.txt && chmod 000 ~/Closed/secret.txt",
        "ada's files could not be written",
    );
    let snapshotted = |moment: &str| {
        as_root(
            port,
            root,
            &format!("zfs snapshot data/ada@atomos-{moment}"),
        );
    };
    // Beside her files, before the first snapshot: a set-user-ID and
    // set-group-ID program of nobody's, which the home's own mount does not
    // honour; run again from the snapshot, which OpenZFS mounts itself
    // ([`nothing_raised_from_a_snapshot`]).
    as_root(port, root, RAISED_LAID);
    snapshotted(MOMENTS[0]);
    // Saved as an editor saves, a new file in the old one's place; the
    // secret opened to her since.
    as_ada(
        port,
        key,
        "printf 'second\\n' > ~/Kept/report.new && mv ~/Kept/report.new ~/Kept/report.txt && \
         chmod 600 ~/Closed/secret.txt",
        "ada's files could not be changed",
    );
    // Files first, in its app's unit as every app runs: the one version
    // there is, saved as a copy beside the file, and restored in its place.
    restored_in_files(machine, port, key);
    snapshotted(MOMENTS[1]);
    as_ada(
        port,
        key,
        "printf 'now\\n' > ~/Kept/report.txt",
        "ada's file could not be saved",
    );
    // The measurement: the snapshot directory read by ada herself, the
    // first look at the newer snapshot mounting it, the second finding it
    // mounted.
    let read = as_ada(
        port,
        key,
        &format!(
            "ls ~/.zfs/snapshot && for look in first again; do \
               s=$(date +%s%N); cat {1}/Kept/report.txt; e=$(date +%s%N); \
               echo \"$look look: $(( (e - s) / 1000 )) us\"; done && \
             cat {0}/Kept/report.txt && findmnt -n -o SOURCE,FSTYPE,OPTIONS {1}",
            snapshot_of(MOMENTS[0]),
            snapshot_of(MOMENTS[1])
        ),
        "ada read no snapshot of her home",
    );
    println!("ada's snapshots, read by her:\n{read}");
    let lines: Vec<&str> = read.lines().collect();
    assert!(
        lines.contains(&format!("atomos-{}", MOMENTS[0]).as_str())
            && lines.contains(&format!("atomos-{}", MOMENTS[1]).as_str()),
        "{read}"
    );
    assert_eq!(
        lines.iter().filter(|line| **line == "second").count(),
        2,
        "{read}"
    );
    assert!(lines.contains(&"first"), "{read}");
    // findmnt aligns its columns: the mount read by its fields.
    let snapshot = format!("data/ada@atomos-{}", MOMENTS[1]);
    assert!(
        lines.iter().any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            matches!(fields.as_slice(), [source, "zfs", options]
                if *source == snapshot && options.split(',').any(|option| option == "ro"))
        }),
        "the snapshot is mounted read-only as the dataset's: {read}"
    );
    nothing_raised_from_a_snapshot(port, root);
    boundaries_hold(port, (key, root));
    thinned_while_open(port, (key, root));
}

/// Where [`RAISED_LAID`] lays its program in `ada`'s home: hidden, so that
/// Files lists nothing more of it.
const RAISED: &str = ".atomos-raised";

/// A copy of `id`, given to `nobody` and made set-user-ID and set-group-ID,
/// laid by root in `ada`'s home ([`RAISED`]).
const RAISED_LAID: &str = "mkdir /home/ada/.atomos-raised && \
     cp /usr/bin/id /home/ada/.atomos-raised/ids && \
     chown 65534:65534 /home/ada/.atomos-raised/ids && \
     chmod 6755 /home/ada/.atomos-raised/ids";

/// No set-ID file laid in `ada`'s home raises anything from a snapshot of
/// it (decision 0325, amended 2026-12-30): where OpenZFS mounts the
/// snapshot itself, the set-ID program of nobody's ([`RAISED_LAID`]) runs
/// as root, who starts it, as the snapshot's mount is `nosuid`. OpenZFS
/// mounts a snapshot by its own `mount -i`, which reads none of the
/// dataset's properties -- its `setuid=off` from the pool's root
/// ([`atomos_config::schema::storage::ROOT_PROPERTIES`]) among them -- so
/// its `nosuid` is the module's switch the image loads it with
/// ([`atomos_modules::storage::SNAPSHOTS_NO_SETUID`]); without it the
/// program ran as nobody (2026-12-31). The snapshot's mount takes no
/// `nodev` from either: roadmap M4.314.
fn nothing_raised_from_a_snapshot(port: u16, root: &Path) {
    let at = format!("{}/{RAISED}", snapshot_of(MOMENTS[0]));
    let said = as_root(
        port,
        root,
        &format!(
            "{at}/ids -u && {at}/ids -g && findmnt -n -o OPTIONS {}",
            snapshot_of(MOMENTS[0])
        ),
    );
    println!("from ada's snapshot:\n{said}");
    let lines: Vec<&str> = said.lines().map(str::trim).collect();
    assert_eq!(lines.get(..2), Some(&["0", "0"][..]), "{said}");
    let options: Vec<&str> = lines
        .get(2)
        .map_or_else(Vec::new, |line| line.split(',').collect());
    assert!(
        options.contains(&"nosuid"),
        "the snapshot's mount honours set-ID files: {said}"
    );
}

/// The units of `ada`'s session that keep what is hers in her home, each
/// with whether it ends by itself once idle: the Secret Service, whose
/// store is there and which the bus starts for the first call of its name
/// ([`FIRST_CALL`]), and the Clocks' alarm service, which ends with no
/// alarm or timer set (`atomos-clocks-alarms`'s engine).
const HOME_KEEPERS: [(&str, bool); 2] = [
    ("atomos-secret-service.service", false),
    ("atomos-clocks-alarms.service", true),
];

/// The first call for the Secret Service's name, as any program of hers
/// makes one: the default collection's path asked for, which the bus starts
/// the service to answer (decision 0242 point 1, as amended 2027-01-01).
const FIRST_CALL: &str = "busctl --user call org.freedesktop.secrets /org/freedesktop/secrets \
                          org.freedesktop.Secret.Service ReadAlias s default";

/// Where the Clocks' alarm service keeps its alarms and timers in a
/// person's home: `$XDG_STATE_HOME/atomos-clocks/alarms`
/// (`atomos_clocks_interface::files`, decision 0138), written whole after
/// every change.
const ALARMS_STORE: &str = "~/.local/state/atomos-clocks/alarms";

/// The timer the alarm service is asked to keep in [`ALARMS_STORE`], and
/// then to remove: an identifier as its records take one, 32 lowercase
/// hexadecimal digits.
const KEPT_TIMER: &str = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";

/// The claims of `ada`'s home on the machine of
/// [`a_desktop_whose_home_is_a_dataset`], each by its name.
pub(crate) const HER_HOME_CLAIMS: [&str; 3] = [
    "storage:owner/home/ada",
    "storage:group/home/ada",
    "storage:mode/home/ada",
];

/// `ada`'s home on the machine of [`a_desktop_whose_home_is_a_dataset`] is
/// hers, as the image makes a dataset's top that is a home at every start
/// ([`atomos_config::schema::storage::HOMES_MADE`]): the dataset's top,
/// root's as ZFS made it at the machine's first start, given to her before
/// her session. Held four ways. Its claims ([`HER_HOME_CLAIMS`]), held in
/// the boot's round its daemon `said`, as its transcript holds it: hers,
/// her group's, `0700`. The units of her session that keep their own there
/// ([`HOME_KEEPERS`]), the Secret Service called once, have started -- each
/// `active`, or started and ended with success where it ends by itself once
/// idle -- within an answer's bound, and the Secret Service's store is a
/// directory of hers in her home. The alarm service, which writes nothing
/// until it is asked to keep something, keeps a timer set and removed over
/// her session bus, as the Clocks ask it, in a file of hers in her home
/// ([`ALARMS_STORE`]). Her session's places in it were made by her own
/// unit, which ran as her and succeeded over the dataset's home
/// (D-20261226-1659). And a breaker: the top given back to root and opened,
/// as a filesystem made by root leaves it, is read so by the claims' own
/// question, and the image's rule, applied as the start applies it, gives
/// it back to her, and she writes in it again.
pub(crate) fn her_home_is_hers(said: &Transcript, port: u16, (key, root): (&Path, &Path)) {
    for claim in HER_HOME_CLAIMS {
        assert!(
            said.lines()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} did not hold: {}",
            said.lines()
                .filter(|line| line.contains("/home/ada"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    as_ada(
        port,
        key,
        FIRST_CALL,
        "the Secret Service did not answer its first call",
    );
    let properties = "-p Id -p ActiveState -p Result -p ExecMainStartTimestampMonotonic";
    let script = format!(
        "systemctl --user show {properties} {}",
        HOME_KEEPERS.map(|(unit, _)| unit).join(" ")
    );
    let held = |said: &str| {
        let states = unit_states(said);
        states.len() == HOME_KEEPERS.len()
            && HOME_KEEPERS
                .iter()
                .all(|(unit, ends)| states.iter().any(|state| state.runs(unit, *ends)))
    };
    // Asked until it holds, within an answer's bound, past which the wait
    // fails the test with what was said.
    as_ada_until(
        port,
        key,
        &script,
        "the session's units that keep their own in her home did not run",
        held,
    );
    let store = as_ada(
        port,
        key,
        "stat -c '%U %F' ~/.local/share/atomos-secret-service",
        "the Secret Service's store is not in her home",
    );
    assert_eq!(store.trim(), "ada directory", "{store}");
    let alarms = as_ada(
        port,
        key,
        &format!(
            "{CALL} SetTimer 'a{{sv}}' 4 id s {KEPT_TIMER} duration x 60 name s '' state s \
             stopped && {CALL} RemoveTimer s {KEPT_TIMER} && stat -c '%U %F' {ALARMS_STORE}"
        ),
        "the alarm service kept no timer in her home",
    );
    assert_eq!(alarms.trim(), "ada regular file", "{alarms}");
    // Her places, made by her own unit as her (D-20261226-1659) over the
    // home the dataset holds: the unit ran to its end and succeeded.
    let places = as_root(
        port,
        root,
        &format!(
            "systemctl show --property=ActiveState,Result,User {}; stat -c '%n %U %a' \
             /home/ada/.config /home/ada/.config/dconf",
            atomos_config::schema::desktop::places_unit("ada")
        ),
    );
    for line in [
        "ActiveState=active",
        "Result=success",
        "User=ada",
        "/home/ada/.config ada 700",
        "/home/ada/.config/dconf ada 700",
    ] {
        assert!(places.lines().any(|said| said == line), "{line}: {places}");
    }

    let asked = "stat -c '%U:%G %a' /home/ada";
    as_root(
        port,
        root,
        "chown root:root /home/ada && chmod 0755 /home/ada",
    );
    assert_eq!(as_root(port, root, asked).trim(), "root:root 755");
    as_root(
        port,
        root,
        &format!(
            "systemd-tmpfiles --create {}",
            atomos_config::schema::storage::HOMES_MADE
        ),
    );
    assert_eq!(as_root(port, root, asked).trim(), "ada:ada 700");
    as_ada(
        port,
        key,
        "mkdir ~/Given && rmdir ~/Given",
        "she could not write in her home given back to her",
    );
}

/// What a unit's manager said of it ([`unit_states`]), read for what
/// [`a_desktop_whose_home_is_a_dataset`]'s session runs.
impl UnitState<'_> {
    /// Whether it is `unit` and runs: `active`, or -- where it `ends` by
    /// itself once idle -- started and ended with success.
    fn runs(&self, unit: &str, ends: bool) -> bool {
        self.id == unit
            && (self.state == "active"
                || (ends
                    && self.state == "inactive"
                    && self.result == "success"
                    && !matches!(self.started, "" | "0")))
    }
}

/// The breakers of the boundaries: what ada may not do with a snapshot,
/// and what another account may not read of it.
fn boundaries_hold(port: u16, (key, root): (&Path, &Path)) {
    let written = as_ada(
        port,
        key,
        &format!(
            "touch {}/Kept/report.txt 2>&1 || true",
            snapshot_of(MOMENTS[0])
        ),
        "the write into a snapshot",
    );
    assert!(written.contains("Read-only file system"), "{written}");
    let then = as_ada(
        port,
        key,
        &format!(
            "cat ~/Closed/secret.txt && cat {}/Closed/secret.txt 2>&1 || true",
            snapshot_of(MOMENTS[0])
        ),
        "the file that was not hers to read then",
    );
    assert!(
        then.starts_with("closed then\n") && then.contains("Permission denied"),
        "readable now, and not as it was kept: {then}"
    );
    let another = as_root(
        port,
        root,
        &format!(
            "runuser -u nobody -- cat {}/Kept/report.txt 2>&1 || true",
            snapshot_of(MOMENTS[0])
        ),
    );
    assert!(
        another.contains("Permission denied"),
        "another account read ada's snapshot: {another}"
    );
}

/// In Files, by the keys a person presses, both of what a version offers
/// (`atomos-files`' versions dialog): the folder `~/Kept` shown, its one
/// file chosen, its context menu's "Earlier Versions" by its access key;
/// in the dialog the newest version has the focus, and Tab moves into its
/// buttons, which have no access key -- each row would repeat it --
/// "Save a Copy" first, "Restore" after it; Return presses the one reached.
///
/// "Save a Copy" lays the version beside the file, named by the moment it
/// was kept at, as the file's own name is taken, and leaves the file as it
/// is; the copy is put away again, so that the folder holds its one file.
/// "Restore" puts the version in the file's place, and the file that stood
/// there into her home's trash, its words unharmed and its place said by
/// its information file, from where she takes it back. Her newer words are
/// then saved again, as an editor saves, for the next snapshot to keep.
fn restored_in_files(machine: &Machine, port: u16, key: &Path) {
    let kept = Moment::of_snapshot(&format!("{SNAPSHOT_PREFIX}{}", MOMENTS[0]))
        .expect("the backup's name of a snapshot")
        .seconds();
    // The moment in her local time, as Files names a copy by it
    // (`atomos_files::format::stamp`).
    let stamp = as_ada(
        port,
        key,
        &format!("date -d @{kept} '+%Y-%m-%d %H-%M'"),
        "the moment in her local time",
    );
    let copy = format!("report ({}).txt", stamp.trim_end());
    let asked = pressed_on_the_version(machine, port, key, Offered::SaveACopy);
    let saved = as_ada_until(
        port,
        key,
        &format!("{{ cat ~/Kept/'{copy}'; echo ---; cat ~/Kept/report.txt; }} 2>/dev/null || true"),
        "Files saved no copy",
        |said| said == "first\n---\nsecond\n",
    );
    println!(
        "Files saved a copy of the version in {:.1} s, {copy:?}: {saved:?}",
        asked.elapsed().as_secs_f64()
    );
    as_ada(
        port,
        key,
        &format!("rm ~/Kept/'{copy}'"),
        "the copy could not be put away",
    );
    let asked = pressed_on_the_version(machine, port, key, Offered::Restore);
    let restored = as_ada_until(
        port,
        key,
        "{ cat ~/Kept/report.txt; echo ---; cat ~/.local/share/Trash/files/report.txt; \
         grep '^Path=' ~/.local/share/Trash/info/report.txt.trashinfo; } 2>/dev/null || true",
        "Files restored no version",
        |said| said == "first\n---\nsecond\nPath=/home/ada/Kept/report.txt\n",
    );
    println!(
        "Files restored the version in {:.1} s: {restored:?}",
        asked.elapsed().as_secs_f64()
    );
    as_ada(
        port,
        key,
        "printf 'second\\n' > ~/Kept/report.new && mv ~/Kept/report.new ~/Kept/report.txt",
        "ada's file could not be saved again",
    );
    as_ada(
        port,
        key,
        &format!("systemctl --user stop app-{FILES}.service"),
        "Files could not be stopped",
    );
}

/// The app ID of Files.
const FILES: &str = "de.ts13.atomos.Files";

/// A button of a version's row in Files's versions dialog, in the order
/// Tab reaches them.
#[derive(Debug, Clone, Copy)]
enum Offered {
    /// "Save a Copy": the version beside the file.
    SaveACopy,
    /// "Restore": the version in the file's place, the file in the trash.
    Restore,
}

impl Offered {
    /// How many presses of Tab reach it from its row.
    const fn tabs(self) -> usize {
        match self {
            Self::SaveACopy => 1,
            Self::Restore => 2,
        }
    }
}

/// Files started over `~/Kept`, and `button` of its one file's newest
/// version pressed by keys ([`restored_in_files`]). Answers when the keys
/// began.
fn pressed_on_the_version(machine: &Machine, port: u16, key: &Path, button: Offered) -> Instant {
    every_app_stopped(machine, port, key);
    as_ada(
        port,
        key,
        &format!(
            "busctl --user --timeout={} call {FILES} {} org.freedesktop.Application Open \
             'asa{{sv}}' 1 file:///home/ada/Kept 0",
            Timeout::Start.duration().as_secs(),
            atomos_activation::object_path(FILES)
        ),
        "Files was not asked to show the folder",
    );
    // Shown without the focus, as a window an app shows of its own: the
    // person gives it, as the keys pressed to it ask.
    let _ = settled(machine, "Files over the folder");
    focused_by_the_person(machine, port, key, FILES);
    let asked = Instant::now();
    let opened: [&[&str]; 3] = [&["ctrl", "a"], &["shift", "f10"], &["e"]];
    let reached = std::iter::repeat_n(&["tab"][..], button.tabs());
    for keys in opened.into_iter().chain(reached).chain([&["ret"][..]]) {
        machine
            .press_together(keys)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let _ = settled(machine, &format!("after {keys:?} for {button:?}"));
    }
    asked
}

/// The decision table's "thinned while open": the snapshot open in a
/// process is not destroyed -- ZFS finds it busy, and the backup's thinning
/// keeps it until the next run -- and once closed it is.
fn thinned_while_open(port: u16, (key, root): (&Path, &Path)) {
    let dataset = format!("data/ada@atomos-{}", MOMENTS[1]);
    let open = as_root(
        port,
        root,
        &format!(
            "exec 3< {}/Kept/report.txt && {{ zfs destroy {dataset} 2>&1; echo \"destroyed: $?\"; \
             cat <&3; }}",
            snapshot_of(MOMENTS[1])
        ),
    );
    println!("the snapshot thinned while it is open: {open}");
    assert!(
        open.contains("destroyed: 1") && open.contains("busy") && open.ends_with("second\n"),
        "{open}"
    );
    let closed = as_root(
        port,
        root,
        &format!("zfs destroy {dataset} && echo destroyed"),
    );
    assert_eq!(closed, "destroyed\n");
    let gone = as_ada(
        port,
        key,
        "ls ~/.zfs/snapshot",
        "ada's snapshots after the thinning",
    );
    assert_eq!(gone, format!("atomos-{}\n", MOMENTS[0]));
}

#[test]
fn the_session_s_units_are_read_by_their_properties_keys_in_systemctl_s_own_order() {
    // In the order `systemctl --user show -p Id -p ActiveState -p Result
    // -p ExecMainStartTimestampMonotonic` said it on the versions machine
    // (2026-12-26, block homedataset's first run): a service's `Result`
    // and its start first, the unit's `Id` and `ActiveState` after them, a
    // block each.
    let said = "Result=success\nExecMainStartTimestampMonotonic=86260646\n\
                Id=atomos-secret-service.service\nActiveState=active\n\n\
                Result=success\nExecMainStartTimestampMonotonic=86259267\n\
                Id=atomos-clocks-alarms.service\nActiveState=inactive\n";
    let states = unit_states(said);
    assert_eq!(states.len(), HOME_KEEPERS.len(), "{states:?}");
    for (unit, ends) in HOME_KEEPERS {
        assert!(
            states.iter().any(|state| state.runs(unit, ends)),
            "{unit}: {states:?}"
        );
    }
    // Never started: no start, and so not run, whatever its result.
    let never = "Result=success\nExecMainStartTimestampMonotonic=0\n\
                 Id=atomos-clocks-alarms.service\nActiveState=inactive\n";
    assert!(
        !unit_states(never)
            .iter()
            .any(|state| state.runs("atomos-clocks-alarms.service", true))
    );
    // Failed: not run.
    let failed = "Result=exit-code\nExecMainStartTimestampMonotonic=8123456\n\
                  Id=atomos-secret-service.service\nActiveState=failed\n";
    assert!(
        !unit_states(failed)
            .iter()
            .any(|state| state.runs("atomos-secret-service.service", false))
    );
}

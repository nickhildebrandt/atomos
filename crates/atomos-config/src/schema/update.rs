// SPDX-License-Identifier: Apache-2.0

//! What a machine is told of its updates, and the names its updater's
//! units, files and sockets go by (decisions 0067, 0078 and 0098).
//!
//! A project's file says nothing of where its updates come from: there are
//! two ways (decision 0098, the owner's of 2026-12-16), and neither is a
//! field. Without a Management Server, an administrator's `atomos publish`
//! builds each machine and pushes its image to it, over mutual TLS, to the
//! machine's receiver, which hands it to its writer; with one, the
//! Management Server builds and rolls out, and machines fetch from it (not
//! built: M9.2). So every machine of a project that admits an
//! administrator -- someone who can sign a version -- takes updates; one of
//! a project with none takes none, as nobody could sign one.
//!
//! One block says how versions reach a machine, `updates`, and its one
//! field the networks an administrator's `atomos publish` reaches the
//! machine's receiver from, `reachable_from` -- a choice written wherever
//! it applies (decision 0100), whose recommendation is decision 0098's
//! rule: the networks the project runs that the machine is on, but one the
//! internet reaches into or whose clients are kept apart
//! ([`crate::choices`]). Written empty, no network reaches it, and
//! versions reach the machine by an installer stick alone, which weakens it
//! (`updates-by-stick-alone`) and so is acknowledged with why.

use atomos_yaml::Spanned;

/// Where versions reach a machine of a project that admits an
/// administrator from (decision 0098): a block of one field, a choice
/// written wherever it applies (decision 0100), and read by
/// [`crate::schema::Config::pushed_from`].
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Updates {
    /// The networks the machine's receiver answers on ([`RECEIVER`], on
    /// [`RECEIVE_PORT`]), where an administrator's `atomos publish`
    /// reaches it from. Written empty, none: by an installer stick alone --
    /// no receiver, no account, no opening, and every version, a fix of a
    /// flaw among them, waits for somebody at the machine. Where the list
    /// itself was written, too, so that an empty one can be pointed at.
    pub reachable_from: Spanned<Vec<Spanned<String>>>,
}

/// Where an image carries `atomos-update`, which writes a newer version into
/// the machine's free slot.
pub const PROGRAM: &str = "/usr/lib/atomos/atomos-update";

/// Where the build tells it the project and the machine.
pub const SETTINGS: &str = "/etc/atomos/update";

/// Where the build lists the administrators whose signature it takes.
pub const ADMINISTRATORS: &str = "/etc/atomos/administrators";

/// Where the build writes the velocity brake's limits the writer counts an
/// update by (decision 0097).
pub const BRAKE: &str = atomos_brake::limits::IN_IMAGE;

/// Where the build writes the public half of the project's recovery key,
/// where it has one (decision 0097).
pub const RECOVERY: &str = "/etc/atomos/recovery";

/// The socket a push into slot `slot` comes in on, which [`RECEIVER`]
/// alone reaches, as [`RECEIVE_ACCOUNT`]: systemd accepts each connection
/// and starts an instance of [`writer`] for it.
#[must_use]
pub fn push_socket(slot: &str) -> String {
    format!("atomos-update-push-{slot}.socket")
}

/// The writer of a push into slot `slot`: a template whose instance systemd
/// starts for each connection [`push_socket`] accepts, the connection its
/// standard input and output, allowed its own slot's two partitions alone
/// ([`SLOT_LINKS`]). [`REBOOT`] starts the machine again where it wrote.
#[must_use]
pub fn writer(slot: &str) -> String {
    format!("atomos-update-push-{slot}@.service")
}

/// The directory the push sockets and the report's are bound in: of `/run`,
/// what the receiver sees, read-only, in the empty one it is given.
pub const SOCKETS: &str = "/run/atomos-update";

/// Where [`push_socket`] listens for slot `slot`.
#[must_use]
pub fn pushed_at(slot: &str) -> String {
    format!("{SOCKETS}/push-{slot}")
}

/// The socket the machine's report is asked on, which [`RECEIVER`] alone
/// reaches, as [`RECEIVE_ACCOUNT`]: systemd starts an instance of
/// [`REPORTER`] for each connection.
pub const REPORT_SOCKET: &str = "atomos-update-report.socket";

/// The template that says the machine's report on each connection.
pub const REPORTER: &str = "atomos-update-report@.service";

/// Where [`REPORT_SOCKET`] listens, in [`SOCKETS`].
pub const REPORTED_AT: &str = "/run/atomos-update/report";

/// What a push's writer exits with where it took nothing and nothing is
/// wrong with the machine -- what was pushed refused, a connection cut --
/// which its unit counts as a success, so that a refused push fails no unit
/// and no trial: `atomos_update::program::REFUSED`.
pub const TAKE_REFUSED: u8 = 3;

/// The template that starts the machine again once a writer wrote a
/// version: each writer's `OnSuccess=`, an instance a writer's
/// (`@%p-%i`), so that systemd tells it how that writer ended
/// (`$MONITOR_EXIT_STATUS`), and it starts the machine again where the
/// writer exited 0 alone -- not where it took nothing. The writer itself
/// cannot ask systemd, nor can a `+` command of its unit.
pub const REBOOT: &str = "atomos-update-reboot@.service";

/// The unit each push's writer wants and starts after (decision 0098):
/// chrony asked, five minutes at most -- once, where nothing the machine
/// reaches can set the clock ([`crate::schema::time::settable`]) -- whether
/// it set the clock from a source that proved who it is, and the answer left
/// where the writer reads it (`atomos_image::floor::PUSH_CLOCK`). Its own, as the writer's empty
/// `/run` holds no socket of chrony's; asked again for every push, as it
/// keeps nothing after it ends.
pub const CLOCK: &str = "atomos-update-clock.service";

/// How long [`CLOCK`] may take, in seconds, as its `TimeoutStartSec=`
/// says: its five minutes asking chrony, and what is left of a minute. What
/// a writer's start waits for at most, once the minimum is raised: on a
/// machine whose chrony set the clock it is answered at once, and on one
/// whose chrony did not, after those five minutes -- so what a claim that
/// starts a writer waits for its start at the most.
pub const CLOCK_TIMEOUT: u32 = 360;

/// The socket an administrator's `atomos publish` reaches the machine on
/// (decision 0098): systemd accepts each connection on [`RECEIVE_PORT`],
/// so many at a time and from one address at a time, and starts an
/// instance of [`RECEIVER`] for it.
pub const RECEIVER_SOCKET: &str = "atomos-update-receive.socket";

/// The receiver: a template whose instance systemd starts for each
/// connection [`RECEIVER_SOCKET`] accepts, the connection its standard
/// input -- `atomos-update receive`, as [`RECEIVE_ACCOUNT`], with no
/// capability. It completes mutual TLS before it reads anything of the
/// connection's, admits an administrator's certificate for one of the
/// machine's two principals alone, and hands the connection to the free
/// slot's [`push_socket`] or to [`REPORT_SOCKET`], each its alone to reach.
pub const RECEIVER: &str = "atomos-update-receive@.service";

/// The TCP port the receiver answers on. Not 22, which is SSH's, nor 443,
/// which is the Web's: a port of its own, so that the firewall opens it
/// for this alone.
pub const RECEIVE_PORT: u16 = 7443;

/// The name the receiver's key is given to it under, as its credential:
/// the key its project made for the machine, which the keyring gives from
/// the vault ([`crate::schema::vault::receiver_entry`]).
pub const RECEIVER_KEY: &str = "receiver.key";

/// The keyring's table of the receiver's key: the `updates` module's part
/// of the keyring's.
pub const RECEIVER_TABLE: &str = "/etc/atomos/credentials.d/updates";

/// The account the receiver runs as (decision 0098): a service account,
/// no password, no home, no shell, and no capability -- the one that may
/// reach the push sockets and the report's, each its own.
pub const RECEIVE_ACCOUNT: &str = "atomos-receive";

/// The slots, by where they lie on the disk: the writer's instances, and
/// the names their partitions are linked by under [`SLOT_LINKS`].
pub const SLOTS: [&str; 2] = ["a", "b"];

/// Where udev links the disk the machine started from, `disk`, and each
/// slot's partitions, `a`, `a-verity`, `b` and `b-verity`, as
/// `atomos-update slot-of` names them: the device names the writer's
/// instances are allowed.
pub const SLOT_LINKS: &str = "/dev/disk/atomos";

/// The udev rules that make those links.
pub const SLOT_RULES: &str = "/etc/udev/rules.d/70-atomos-slots.rules";

/// The unit that starts the machine again where the version that runs is on
/// trial and its boot did not complete: a try of it counted off each time,
/// until systemd-boot starts the version before -- no person needed.
/// Started by its timer for a boot that hangs, and at once by a check of
/// the boot's assessment that failed ([`CHECK_FALLS_BACK`]).
pub const FALLBACK: &str = "atomos-update-fallback.service";

/// The drop-in, under each check of the boot's assessment, that starts
/// [`FALLBACK`] where the check fails for good (`OnFailure=`): a version on
/// trial falls back at once (decision 0078).
pub const CHECK_FALLS_BACK: &str = "20-atomos-check-falls-back.conf";

/// The timer that starts [`FALLBACK`], once, a while after the vault is
/// open -- a person typing its passphrase may take any time.
pub const FALLBACK_TIMER: &str = "atomos-update-fallback.timer";

/// The unit that reads the minimum version the machine's TPM holds
/// (decision 0078) -- defining the counter on a machine whose TPM has none
/// -- and holds the version that runs to it: one of the checks
/// `boot-complete.target` waits for, so that a version that cannot read the
/// minimum, which no update is written without, falls back.
pub const FLOOR: &str = "atomos-update-floor.service";

/// The unit that reads the hardware the machine has and records it for the
/// writer, which is confined from the processor's flags and the machine's
/// network interfaces (the owner's decision of 2026-12-16): wanted by each
/// writer's instance and started before it, so that a version is held to
/// what the machine has at the moment it would be written.
pub const HARDWARE: &str = "atomos-update-hardware.service";

/// The unit that raises the minimum to the version that runs, once
/// `systemd-bless-boot` marked it good: on every boot that is not on trial.
pub const RAISE: &str = "atomos-update-raise.service";

/// How long [`RAISE`] may take, in seconds, as its `TimeoutStartSec=`
/// says: five minutes for the clock, five of tries for the record and five
/// for the counting, and five to spare. What the claims that read the
/// counter and the record wait for it at the most, its end not seen.
pub const RAISE_TIMEOUT: u32 = 1200;

/// The unit that reads the boot's identifier and the TPM's clock for the
/// velocity brake (decision 0097) before each writer's pass, where the
/// writer reads them: the writer reaches no TPM, and nothing its `+`
/// commands leave in its `/run` outlasts them.
pub const BRAKE_CLOCK: &str = "atomos-update-brake-clock.service";

/// The NV index of the TPM's counter, `atomos_image::floor::INDEX`, which
/// this crate cannot reach: the claim reads the counter by it, and the
/// engine's test holds the two to each other.
pub const FLOOR_INDEX: u32 = 0x01A7_0001;

/// The NV index of the record beside the counter of the last version proven
/// and marked good, `atomos_image::floor::proven::INDEX` (decision 0094),
/// held to it the same way.
pub const PROVEN_INDEX: u32 = 0x01A7_0002;

/// The day a count of 1 stands for, as days since 1970-01-01,
/// `atomos_image::floor::EPOCH_DAY`, held to it the same way.
pub const FLOOR_EPOCH_DAY: i64 = 20_454;

/// Where the unit that reads the minimum leaves the counter's eight bytes
/// as it read them at boot, `atomos_image::floor::DIRECTORY` and its
/// `COUNT`, held to them the same way: what a machine whose clock nothing
/// can set still holds, as nothing raised it since.
pub const FLOOR_READ_COUNT: &str = "/run/atomos-update-floor/count";

/// And the record's beside it, `atomos_image::floor::proven::VALUE`, held
/// to it the same way.
pub const FLOOR_READ_RECORD: &str = "/run/atomos-update-floor/proven";

/// And the mark it leaves where the TPM holds no record,
/// `atomos_image::floor::proven::ABSENT`, held to it the same way.
pub const FLOOR_READ_NO_RECORD: &str = "/run/atomos-update-floor/proven-absent";

/// And the record's public area, `atomos_image::floor::proven::PUBLIC`,
/// held to it the same way: there with no value beside it where the TPM
/// holds a record never written.
pub const FLOOR_READ_RECORD_PUBLIC: &str = "/run/atomos-update-floor/proven-public";

/// And the marks it leaves where the TPM refused it the counter,
/// `atomos_image::floor::FAILED`, or the record,
/// `atomos_image::floor::proven::FAILED`, held to them the same way: a half
/// read as none for a refusal is no half read at all.
pub const FLOOR_READ_COUNT_REFUSED: &str = "/run/atomos-update-floor/failed";

/// See [`FLOOR_READ_COUNT_REFUSED`].
pub const FLOOR_READ_RECORD_REFUSED: &str = "/run/atomos-update-floor/proven-failed";

/// How [`RAISE`] waits for the clock before it raises the minimum, on a
/// machine where something can set it (`settable`,
/// [`crate::schema::time::settable`]): chrony asked whether it set the
/// clock from a source it selected -- which `authselectmode require` makes
/// one that proved who it is (the `time` module) -- with a second at most
/// left to correct, as the minimum's unit asks it
/// (`atomos_image::floor::clock_commands`), up to thirty times, ten seconds
/// apart. Where it did not within those five minutes, that is said and the
/// pass skipped, tried again at the timer's next or the next start: a
/// manifest's day, an administrator's key's and the day of the version the
/// minimum is raised to are judged against the clock. Where nothing the
/// machine reaches can set it, chrony is asked once, and where it did not
/// set the clock, [`CLOCK_NEVER_SET`] is said and the pass skipped: five
/// minutes would delay that verdict and never change it. Outside the
/// sandbox (+), whose `ProtectClock=` refuses even reading the kernel's
/// state of the clock; never in the writer's unit, whose empty `/run` --
/// which systemd mounts for a `+` command as well -- holds no socket of
/// chrony's, the one way chronyc reaches it (`cmdport 0`).
#[must_use]
pub fn clock_wait(settable: bool) -> String {
    let (tries, why) = if settable {
        (
            30,
            "the clock is not set by a source that proved who it is after five minutes, so no \
             version is judged by its day before the next pass"
                .to_owned(),
        )
    } else {
        (
            1,
            format!(
                "{CLOCK_NEVER_SET}, so no version is judged by its day and its minimum is not \
                 raised"
            ),
        )
    };
    format!(
        "+/bin/sh -c '/usr/bin/chronyc -n waitsync {tries} 1 0 10 >/dev/null || \
         {{ echo \"<5>atomos-update: {why}\" >&2; exit 1; }}'"
    )
}

/// What [`RAISE`] says where nothing the machine reaches can set its clock
/// -- no time server it has a way to, and no hypervisor's clock
/// ([`crate::schema::time::settable`]) -- and chrony, asked once, did not:
/// the words the claims of the minimum hold such a machine to. No
/// apostrophe: the unit carries them inside a single-quoted `sh -c`.
pub const CLOCK_NEVER_SET: &str = "nothing this machine reaches can set its clock -- no time \
                                   server it has a way to, and no clock of a hypervisor";

/// The condition [`RAISE`] runs on: the version that runs marked good, as
/// `systemd-bless-boot` says -- on this boot, `good`, or before it, `clean`
/// -- outside the sandbox (+), as it reads the firmware's variables and the
/// ESP; a dollar doubled, as systemd reads one it is not to expand. Where
/// it cannot say -- the ESP not mounted, the variables unread -- the unit
/// fails, said at an alert's priority, rather than skip as on trial: a
/// minimum never raised and nobody told would be no minimum.
/// `SYSTEMD_RELAX_ESP_CHECKS=1` spares it the probe of the ESP's block
/// device, which the unit's `DevicePolicy=closed` denies a `+` command as
/// well -- the device cgroup holds the whole unit; the ESP is the one
/// mounted at `/efi`.
pub const MARKED_GOOD: &str = "+/bin/sh -c 'status=$$(SYSTEMD_RELAX_ESP_CHECKS=1 \
                               /usr/lib/systemd/systemd-bless-boot status) && \
                               [ -n \"$$status\" ] || { echo \"<1>atomos-update: \
                               systemd-bless-boot could not say whether the version that runs \
                               is marked good, so the minimum is not raised\" >&2; exit 255; }; \
                               case \"$$status\" in good|clean) ;; *) exit 1;; esac'";

/// The condition [`FALLBACK`] runs on: the boot counted, not marked since,
/// and a version's UKI on the ESP keeping a try (`atomos-update trial`),
/// outside the sandbox (+), as it reads the firmware's variables. Where
/// none keeps one, a start again would start what has no try left, for
/// ever: the machine stays where it is, said at the highest priority.
pub const STILL_ON_TRIAL: &str = "+/usr/lib/atomos/atomos-update trial";

/// What a unit of atomos's that stops the machine when it fails is given on
/// a boot systemd-boot counts, under `/run/systemd/system/<unit>.d/`: a
/// failure starts the machine again, a try counted off, until systemd-boot
/// starts the version before (decision 0067). The image carries it here;
/// `atomos-init` lays it over each such unit where the boot is counted.
pub const ON_TRIAL: &str = "/usr/lib/atomos/on-trial.conf";

/// The name [`ON_TRIAL`] is laid over a unit under, in
/// `/run/systemd/system/<unit>.d/`: after every drop-in atomos writes, so
/// that what it says holds (`atomos_init::slot::ON_TRIAL_NAMED`).
pub const ON_TRIAL_NAMED: &str = "99-atomos-on-trial.conf";

/// What `atomos-init` lays over emergency and rescue mode on a boot
/// systemd-boot counts, beside [`ON_TRIAL`]: their shell, left or refused,
/// starts the machine again, and so does [`TRIAL_WINDOW`] in it (decision
/// 0067). The image carries it here.
pub const RESCUED_ON_TRIAL: &str = "/usr/lib/atomos/rescued-on-trial.conf";

/// How long a boot on trial has to be marked good before the machine is
/// started again, a try counted off (decision 0067): the fallback timer's
/// `OnActiveSec=`, from the vault opened, and the longest a shell in
/// emergency or rescue mode is left on trial. The rule: a version is rolled
/// back only where its boot has not reached good by then. The window guards
/// against a hang, not against a slow start -- a version that is healthy
/// and slow is never rolled back for its slowness -- so it lies well above
/// the longest boot measured, which a hang far outlasts.
pub const TRIAL_WINDOW: &str = "15min";

/// What a machine of the project is told of its updates, from the project
/// file it is assembled with: present where the project admits an owner,
/// who can sign a version (decision 0096).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// The project's name, which a manifest is signed for.
    pub project: String,
    /// Where the project file lists its administrators.
    pub at: crate::error::Location,
    /// The project's owners, the administrators it admits with `full`
    /// (decision 0096): whose signature a version is taken under, and whose
    /// certificate the receiver admits.
    pub administrators: Vec<atomos_vault::administrator::Administrator>,
    /// The public half of the project's recovery key, where it has one: what
    /// may give any approval of the velocity brake alone (decision 0097).
    pub recovery: Option<RecoveryKey>,
    /// The velocity brake's limits the machine counts an update by
    /// (decision 0097): the project's `brake` block, over atomos's
    /// defaults.
    pub brake: atomos_brake::limits::Limits,
}

/// The public half of the project's recovery key, and where the project
/// file writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryKey {
    /// The key.
    pub key: atomos_vault::administrator::PublicKey,
    /// Where its `key` is written.
    pub at: crate::error::Location,
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::{Administrator, PrivateKey};

    use super::{MARKED_GOOD, PROGRAM, STILL_ON_TRIAL, push_socket, pushed_at, writer};
    use crate::project::read;

    #[test]
    fn the_fallback_asks_atomos_update_whether_a_try_is_left() {
        assert_eq!(STILL_ON_TRIAL, format!("+{PROGRAM} trial"));
    }

    /// How [`MARKED_GOOD`] ends where `systemd-bless-boot status` says
    /// `said` and exits `exit`: its exit status, and what it said on
    /// standard error. Run as systemd runs it -- its dollars single -- with
    /// a stand-in for `systemd-bless-boot`.
    fn marked_good(said: &str, exit: u8) -> (Option<i32>, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let bless = directory.path().join("systemd-bless-boot");
        atomos_testkit::executable::write(
            &bless,
            format!("#!/bin/sh\n[ \"$1\" = status ] || exit 9\nprintf '{said}'\nexit {exit}\n"),
            0o755,
        );
        let script = MARKED_GOOD
            .strip_prefix("+/bin/sh -c '")
            .and_then(|script| script.strip_suffix('\''))
            .expect("a shell's command")
            .replace("$$", "$")
            .replace(
                "/usr/lib/systemd/systemd-bless-boot",
                &bless.display().to_string(),
            );
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .output()
            .expect("sh runs");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    #[test]
    #[ignore = "an oracle: needs a shell, and the mechanism stage runs it"]
    fn the_minimum_is_raised_marked_good_skipped_on_trial_and_failed_unsaid() {
        // Marked good on this boot, or never on trial: raised.
        assert_eq!(marked_good("good\\n", 0), (Some(0), String::new()));
        assert_eq!(marked_good("clean\\n", 0), (Some(0), String::new()));
        // On trial, or marked bad: skipped, as a condition skips.
        assert_eq!(marked_good("indeterminate\\n", 0), (Some(1), String::new()));
        assert_eq!(marked_good("bad\\n", 0), (Some(1), String::new()));
        // It could not say -- the ESP not found -- or said nothing: the unit
        // failed, an alert said.
        for (said, exit) in [("", 1), ("", 0), ("good\\n", 1)] {
            let (status, alert) = marked_good(said, exit);
            assert_eq!(status, Some(255), "{said:?} {exit}");
            assert!(
                alert.starts_with("<1>atomos-update: systemd-bless-boot could not say"),
                "{alert}"
            );
        }
    }

    /// A project of one machine, its one administrator `nick` -- admitted
    /// by himself where `admitted` says -- and `more` after it.
    fn project(more: &str, admitted: bool) -> Result<crate::project::Project, String> {
        let key = PrivateKey::generate().expect("a key");
        let record = Administrator {
            name: "nick".to_owned(),
            key: key.public().expect("public"),
            created: "2026-12-12".parse().expect("a day"),
            expires: "2027-12-12".parse().expect("a day"),
        };
        let mut entry = format!(
            "  - name: nick\n    mail: nick@example.org\n    key: {}\n    created: 2026-12-12\n    \
             expires: 2027-12-12\n",
            record.key
        );
        if admitted {
            let owner = atomos_vault::administrator::Appointment {
                mail: "nick@example.org".to_owned(),
                external: false,
                rights: atomos_vault::administrator::rights::Grants::full(),
            };
            let signature = record
                .admitted_by(&key, &owner)
                .expect("signed")
                .to_string();
            entry.push_str(
                "    rights:\n      - right: full\n    admitted:\n      by: nick\n      signature: \
                 |\n",
            );
            for line in signature.lines() {
                entry.push_str("        ");
                entry.push_str(line);
                entry.push('\n');
            }
        }
        read(
            "atomos.project.yaml",
            &format!(
                "name: office\nsites:\n  - name: office\n    timezone: Europe/Berlin\nmachines:\n  \
                 - name: gw\n    instances: one\nadministrators:\n{entry}{more}"
            ),
        )
        .map_err(|error| atomos_journal::said(&error))
    }

    #[test]
    fn a_project_says_nothing_of_where_its_updates_come_from() {
        // Removed with the push (decision 0098): no address, no block.
        let why = project(
            "update:\n  from: https://images.example.net/office/\n",
            true,
        )
        .expect_err("refused");
        assert!(why.contains("update"), "{why}");
    }

    #[test]
    fn a_machine_of_a_project_with_an_administrator_is_told_its_project_and_who_signs() {
        let assembled = |admitted: bool| {
            let mut read = project("", admitted).expect("it reads");
            let machine = crate::project::machine("gw.atomos.yaml", "").expect("read");
            let mut files = vec![(0, "gw.atomos.yaml".to_owned(), machine)];
            crate::recommended::fill(&mut read, "atomos.project.yaml", &mut files).expect("filled");
            let read_files = files
                .into_iter()
                .map(|(index, path, file)| (&read.machines[index], path, file))
                .collect();
            crate::project::assemble_every(&read, "atomos.project.yaml", read_files)
                .expect("assembled")
                .remove(0)
                .2
        };
        let told = assembled(true).published.expect("told");
        assert_eq!(told.project, "office");
        assert!(told.at.line > 1);
        assert_eq!(
            told.administrators
                .iter()
                .map(|administrator| administrator.name.as_str())
                .collect::<Vec<_>>(),
            ["nick"]
        );
        // Nobody admitted, nobody to sign a version: no update taken.
        assert_eq!(assembled(false).published, None);
    }

    #[test]
    fn each_slot_has_its_push_socket_and_its_writer() {
        assert_eq!(push_socket("a"), "atomos-update-push-a.socket");
        assert_eq!(writer("b"), "atomos-update-push-b@.service");
        assert_eq!(pushed_at("a"), "/run/atomos-update/push-a");
    }
}

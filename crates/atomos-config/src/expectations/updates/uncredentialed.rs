// SPDX-License-Identifier: Apache-2.0

//! The claim of the credentials of the units that ask a cluster's etcd for
//! the updater (roadmap M5.244), on a server of a site's cluster that
//! versions are pushed to:
//!
//! - `updates:quorum_uncredentialed`: what the admission, the renewal and
//!   the rejoin are handed is every credential they declare -- k3s's client
//!   of etcd, each loaded from k3s's file by its path, its default beside
//!   it -- read by systemd as it starts a unit of theirs, by count and by
//!   name, and none of them the default systemd hands where the file does
//!   not read. Asked of a unit of the claim's own, never of theirs: the
//!   renewal's unit copied whole under a name no image carries
//!   ([`CopiedUnit`]) -- its credentials, its user and its sandbox as the
//!   image's writer of units wrote them -- its command alone replaced by
//!   the test daemon's `read-credentials`, which opens each file of its
//!   credential directory, says it read it by its name or that it holds
//!   the default, never what it holds, and counts what it read of the
//!   names declared. Nothing of the cluster's is touched: no file of k3s's
//!   moved, no unit of the updater's started, no voter taken -- a check on
//!   a person's machine moves no live key of the cluster and starts
//!   nothing that can restart it.
//!
//!   The copy is a second unit that is handed k3s's client of etcd beside
//!   the three, and is held to this: it exists on a test image alone --
//!   the test daemon it runs is laid by the test image's layer, and the
//!   build's audit refuses any image that carries a unit of a program it
//!   does not have, this one among them -- and for the length of the check
//!   alone, under `/run`; its program says no credential's content; and it
//!   is taken away with its drop-in as the check ends, a `TERM` among the
//!   ways. Killed, the check leaves the two files under `/run` until the
//!   machine stops, the unit itself gone from systemd once its run ended
//!   (`CollectMode=inactive-or-failed`), its credentials with it.
//!
//!   That the three units are written from the one declaration the copy is
//!   made of is held by the updates module's tests and the build's audit;
//!   that the real rejoin works with what it is handed -- the image's own,
//!   a credential of the same name handed to the machine at its start
//!   standing in for none -- by the QEMU test of a member, in its guest
//!   alone.
//!
//!   Broken by the same unit with one credential loaded from a path that
//!   does not exist: systemd hands its default in its place, as it does
//!   where k3s has not made the file (systemd.exec(5), `SetCredential=`),
//!   the program names it as handed its default, and the claim fails
//!   saying so.

use atomos_secret::credential::NOT_GIVEN;
use atomos_test_world::claim::Argv;

use super::{Breaker, Check, Expectation, Level, Origin};
use crate::expectations::reading::{LATE, TESTD, cursor, read, says};
use crate::expectations::{BROKEN_DROP_IN, CopiedUnit, DropIn, Section, quoted};
use crate::schema::update::{CREDENTIALS_ASKED, ETCD_CREDENTIALS, RENEWAL};

/// The claim's name.
pub(super) const ID: &str = "updates:quorum_uncredentialed";

/// The claim's own unit, of a name no image carries: the renewal's, copied
/// under `/run` on a test image for the length of the check alone.
const ASKED: &str = CREDENTIALS_ASKED;

/// What its program's lines are marked by in the journal
/// (`SyslogIdentifier=`, its stream's own, whether or not journald still
/// finds the process's unit as it reads them).
const MARK: &str = "atomos-asked-quorum-credentials";

/// The test daemon's verb that reads the credentials
/// (`atomos-testd`'s `credentials` module).
const READS: &str = "read-credentials";

/// What the program's last line ends with.
const COUNTED: &str = "declared credentials read";

/// How long the claim may take, in seconds: two reloads of systemd, the
/// unit's start -- three files read -- and [`LATE`] for its lines to reach
/// the journal, within a minute and a half.
const BOUND: u32 = 90;

/// How long `timeout` waits after its `TERM` before it kills the claim, in
/// seconds: what takes the copy away is given that.
const KILLED_AFTER: u32 = 10;

/// The copy the claim asks in: the renewal's unit, under [`ASKED`].
const COPIED: CopiedUnit<'static> = CopiedUnit::new(RENEWAL, ASKED);

/// The names of the credentials the units declare, a space apart.
fn declared() -> String {
    ETCD_CREDENTIALS
        .iter()
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The lines of the copy's own drop-in: its command, the test daemon's
/// reading of every declared credential, told the default each has; its
/// lines in the journal, and marked; and the unit gone from systemd once
/// its run ended, however it ended. Nothing of what it is handed or how it
/// is confined.
fn asked_lines() -> [(Section, String); 2] {
    [
        (
            Section::Unit,
            format!(
                "Description=The credentials of the units that ask the cluster's etcd, read by \
                 their names ({ID})\nCollectMode=inactive-or-failed\n"
            ),
        ),
        (
            Section::Service,
            format!(
                "ExecStart=\nExecStart={TESTD} {READS} \"{NOT_GIVEN}\" {}\n\
                 StandardOutput=journal\nSyslogIdentifier={MARK}\n",
                declared()
            ),
        ),
    ]
}

/// What the program says where it was handed every declared credential,
/// its lines a space apart: each read by its name, in the order of their
/// names, and the count.
fn handed() -> String {
    let mut names: Vec<&str> = ETCD_CREDENTIALS.iter().map(|(name, _)| *name).collect();
    names.sort_unstable();
    let read: Vec<String> = names.iter().map(|name| format!("read {name} ")).collect();
    format!(
        "{}{count} of {count} {COUNTED} ",
        read.concat(),
        count = names.len()
    )
}

/// What `updates:quorum_uncredentialed` asks, by `bash`: the copy laid, and
/// taken away again as the script ends -- `TERM`, `INT` and `HUP` end it;
/// started alone (`--job-mode=ignore-dependencies`), as the renewal it was
/// copied from waits for k3s's start, which the claim asks nothing of; and
/// what its program said after the journal's cursor taken before the
/// start, read once its last line is there, [`LATE`] seconds at most.
fn script() -> String {
    let sections = asked_lines();
    let sections: Vec<(Section, &str)> = sections
        .iter()
        .map(|(section, lines)| (*section, lines.as_str()))
        .collect();
    let filter = format!("--after-cursor=\"$cursor\" SYSLOG_IDENTIFIER={MARK}");
    let counted = quoted(COUNTED);
    let ended = says(&filter, &[counted.as_str()], LATE);
    let said = read(&format!("--output=cat {filter}"));
    format!(
        "gone() {{ {taken}; }}; trap gone EXIT; trap 'exit 124' TERM INT HUP; \
         {laid} || {{ echo \"{ASKED} was not made from {RENEWAL}\"; exit 1; }}; \
         cursor=$({cursor}) || {{ echo \"the journal's cursor was not read\"; exit 1; }}; \
         systemctl start --job-mode=ignore-dependencies {ASKED} >/dev/null 2>&1; started=$?; \
         {ended} >/dev/null 2>&1; \
         said=$({said} 2>/dev/null | tr '\\n' ' '); \
         [ \"$started\" = 0 ] && [ \"$said\" = {handed} ] || \
         {{ echo \"{ASKED}, made as {RENEWAL} is: its start ended $started, its program \
         said: ${{said:-nothing}}\"; exit 1; }}",
        taken = COPIED.taken(),
        laid = COPIED.laid(&sections),
        cursor = cursor(),
        handed = quoted(&handed()),
    )
}

/// The lines of the breaker's drop-in: the copy's credentials loaded again
/// from k3s's files, the last from a path beside its file that does not
/// exist, after an empty one that resets the list (systemd.exec(5)); the
/// defaults stay, so systemd hands the last's in its place.
fn one_missing() -> String {
    let last = ETCD_CREDENTIALS.len() - 1;
    ETCD_CREDENTIALS.iter().enumerate().fold(
        "LoadCredential=\n".to_owned(),
        |lines, (at, (name, file))| {
            if at == last {
                format!("{lines}LoadCredential={name}:{file}.absent\n")
            } else {
                format!("{lines}LoadCredential={name}:{file}\n")
            }
        },
    )
}

/// The breaker: [`one_missing`] laid over the claim's own unit, read after
/// the drop-in that gives it its command; taken away by the mend.
fn breaker() -> Breaker {
    let drop_in = DropIn::new(ASKED, BROKEN_DROP_IN);
    Breaker::Commands {
        breaks: drop_in.laid(&[(Section::Service, &one_missing())]),
        mends: drop_in.taken(),
        outcome: atomos_test_answer::Outcome::Otherwise,
    }
}

/// The claim `updates:quorum_uncredentialed`, on a server of a site's
/// cluster that versions are pushed to, under a timeout of its own.
pub(super) fn quorum_uncredentialed(origin: Origin) -> Expectation {
    Expectation {
        breaker: breaker(),
        id: ID.to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: Argv::new(
                "timeout".to_owned(),
                vec![
                    format!("--kill-after={KILLED_AFTER}"),
                    BOUND.to_string(),
                    "bash".to_owned(),
                    "-c".to_owned(),
                    script(),
                ],
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    //! The claim run by `bash` against stand-ins for what it asks -- systemd
    //! and the copy it starts, the test daemon's read of the journal -- in a
    //! directory of the test's own, the renewal's unit there as the image
    //! has it (technique: state transitions of the copy, and fault
    //! injection: a credential defaulted, a unit refused before its program
    //! ran, a start that never ends; oracle: the claim's exit status, what
    //! it says, and what it leaves behind).

    use std::path::Path;

    use super::{
        ASKED, ETCD_CREDENTIALS, MARK, RENEWAL, asked_lines, breaker, declared, handed,
        one_missing, script,
    };
    use crate::expectations::{Breaker, Section};

    /// How the stand-in copy starts.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Units {
        /// As systemd starts it: each credential read from its file, the
        /// last's default handed where the breaker's drop-in is there --
        /// its source a path that does not exist -- the program saying so
        /// and failing.
        Handed,
        /// Refused before its program runs, as systemd refuses a unit one of
        /// whose credentials' paths does not answer (`243/CREDENTIALS`):
        /// nothing said.
        Refused,
        /// Never ending: the claim's bound runs out.
        Hung,
    }

    /// The renewal's unit, as the stand-in image has it.
    const RENEWAL_UNIT: &str = "[Unit]\nDescription=The renewal\n[Service]\nUser=atomos-quorum\n";

    /// `text` with every absolute path the claim reads under `root`: the
    /// image's units, `/run` and the test daemon.
    fn rooted(text: &str, root: &Path) -> String {
        let at = root.display();
        text.replace("'/etc/", &format!("'{at}/etc/"))
            .replace("'/run/", &format!("'{at}/run/"))
            .replace(
                crate::expectations::reading::TESTD,
                &format!("{at}/bin/atomos-testd"),
            )
    }

    /// The stand-ins under `root`: the renewal's unit; systemd, which
    /// records each call and starts the copy as `units` says, keeping what
    /// it found of the copy and its drop-ins; and the test daemon, which
    /// reads what the copy said.
    fn laid(root: &Path, units: Units) {
        let bin = root.join("bin");
        let state = root.join("state");
        let image = root.join("etc/systemd/system");
        for directory in [&bin, &state, &image, &root.join("run/systemd/system")] {
            std::fs::create_dir_all(directory).expect("made");
        }
        std::fs::write(image.join(RENEWAL), RENEWAL_UNIT).expect("written");
        let mut sorted: Vec<&str> = ETCD_CREDENTIALS.iter().map(|(name, _)| *name).collect();
        sorted.sort_unstable();
        let missing = ETCD_CREDENTIALS[ETCD_CREDENTIALS.len() - 1].0;
        let started = match units {
            Units::Hung => "sleep 60; status=0; said=".to_owned(),
            Units::Refused => "status=1; said=".to_owned(),
            Units::Handed => {
                let lines = |defaulted: Option<&str>| {
                    sorted
                        .iter()
                        .map(|name| {
                            if Some(*name) == defaulted {
                                format!("{name} was handed its default, not its file\n")
                            } else {
                                format!("read {name}\n")
                            }
                        })
                        .collect::<Vec<_>>()
                        .concat()
                };
                let whole = lines(None);
                let short = lines(Some(missing));
                format!(
                    "if [ -e \"$copy.d/atomos-broken.conf\" ]; then status=1; \
                     said='{short}2 of 3 declared credentials read\n'; else status=0; \
                     said='{whole}3 of 3 declared credentials read\n'; fi"
                )
            }
        };
        atomos_testkit::executable::write(
            bin.join("systemctl"),
            format!(
                "#!/bin/bash\nstate={state}\necho \"$*\" >>$state/asked\n\
                 case \"$1\" in start) copy={root}/run/systemd/system/$3; \
                 cp \"$copy\" $state/copy || exit 5; cat \"$copy.d\"/*.conf >$state/drop-ins; \
                 {started}; printf %s \"$said\" >$state/said; [ $status = 0 ] ;; esac\n",
                state = state.display(),
                root = root.display(),
            ),
            0o755,
        );
        // The test daemon's reads of the journal: its cursor, that the
        // copy's last line is there, and what it said -- each failing, and
        // the read saying nothing, where it said nothing.
        atomos_testkit::executable::write(
            bin.join("atomos-testd"),
            format!(
                "#!/bin/bash\n[ \"$1\" != journal-cursor ] || {{ echo s=1; exit 0; }}\n\
                 echo \"$*\" >>{state}/read\n\
                 [ -s {state}/said ] || exit 1\n\
                 [ \"$1\" = journal-says ] || cat {state}/said\n",
                state = state.display()
            ),
            0o755,
        );
    }

    /// The `PATH` the claim runs with: the stand-ins first.
    fn path(root: &Path) -> String {
        format!(
            "{}:/usr/sbin:/usr/bin:/sbin:/bin",
            root.join("bin").display()
        )
    }

    /// What came of the claim run by the image's `bash` under `root`, with
    /// the tools Debian's, pinned (decision 0077), under a `timeout` of
    /// `bound` seconds where one is given: whether it held, what it said,
    /// and what the stand-in systemd was asked, in its order.
    fn asked(root: &Path, bound: Option<u32>) -> (bool, String, Vec<String>) {
        let script = rooted(&script(), root);
        let mut command = match bound {
            None => atomos_testkit::run::pinned("bash"),
            Some(seconds) => {
                let mut command = atomos_testkit::run::pinned("timeout");
                command.args(["--kill-after=5", &seconds.to_string(), "bash"]);
                command
            }
        };
        let ran = command
            .args(["-c", &script])
            .env("PATH", path(root))
            .output()
            .expect("bash runs");
        let asked = std::fs::read_to_string(root.join("state/asked")).unwrap_or_default();
        (
            ran.status.success(),
            String::from_utf8_lossy(&ran.stdout).into_owned(),
            asked.lines().map(str::to_owned).collect(),
        )
    }

    /// What systemd is asked of a claim that laid its copy, started it and
    /// took it away.
    fn started_once() -> Vec<String> {
        vec![
            "daemon-reload".to_owned(),
            format!("start --job-mode=ignore-dependencies {ASKED}"),
            "daemon-reload".to_owned(),
        ]
    }

    /// That nothing of the copy is left under `root`'s `/run`: its file,
    /// its drop-in, and its drop-ins' directory.
    fn nothing_left(root: &Path) {
        let units = root.join("run/systemd/system");
        assert!(!units.join(ASKED).exists());
        assert!(!units.join(format!("{ASKED}.d")).exists());
    }

    /// Requirement: roadmap M5.244 -- every credential the units declare is
    /// handed them, read by count and by name in a unit made as theirs
    /// is; and nothing of the copy is left.
    #[test]
    #[ignore = "an oracle: needs the pinned bash, sh, timeout, cp, rm, rmdir, mkdir, tr, sleep and cat, and the mechanism stage runs it"]
    fn the_uncredentialed_claim_holds_where_a_copy_of_the_renewal_reads_every_credential() {
        let root = tempfile::tempdir().expect("a directory");
        laid(root.path(), Units::Handed);
        let (held, said, asked) = asked(root.path(), None);
        assert!(held, "{said}");
        assert_eq!(said, "");
        assert_eq!(asked, started_once());
        // The copy started is the renewal's unit, byte for byte, its
        // command given by its own drop-in.
        let state = root.path().join("state");
        assert_eq!(
            std::fs::read_to_string(state.join("copy")).expect("copied"),
            RENEWAL_UNIT
        );
        let [(_, unit), (_, service)] = asked_lines();
        assert_eq!(
            std::fs::read_to_string(state.join("drop-ins")).expect("laid"),
            rooted(
                &format!("[Unit]\n{unit}\n[Service]\n{service}"),
                root.path()
            )
        );
        // What it said read after the cursor, its own lines alone, once its
        // last was there.
        let reads = std::fs::read_to_string(state.join("read")).expect("read");
        let filter = format!("--after-cursor=s=1 SYSLOG_IDENTIFIER={MARK}");
        assert_eq!(
            reads.lines().collect::<Vec<_>>(),
            [
                format!(
                    "journal-says --within 30 --contains declared credentials read -- {filter}"
                ),
                format!("read-journal -- --output=cat {filter}"),
            ]
        );
        nothing_left(root.path());
    }

    /// Requirement: the same -- a credential handed its default, as the
    /// breaker has one handed, fails the claim, which names it; a unit refused
    /// before its program ran fails it, nothing said; a start that never
    /// ends fails it by its bound. Nothing of the copy is left, however the
    /// claim ends.
    #[test]
    #[ignore = "an oracle: needs the pinned bash, sh, timeout, cp, rm, rmdir, mkdir, tr, sleep and cat, and the mechanism stage runs it"]
    fn the_uncredentialed_claim_fails_naming_what_was_not_handed_and_leaves_nothing() {
        let Breaker::Commands { breaks, mends, .. } = breaker() else {
            panic!("the module's own commands");
        };
        let root = tempfile::tempdir().expect("a directory");
        laid(root.path(), Units::Handed);
        let sh = |script: &str| {
            atomos_testkit::run::pinned("sh")
                .args(["-c", &rooted(script, root.path())])
                .env("PATH", path(root.path()))
                .status()
                .expect("sh runs")
                .success()
        };
        assert!(sh(&breaks), "{breaks}");
        let broken = root
            .path()
            .join(format!("run/systemd/system/{ASKED}.d/atomos-broken.conf"));
        assert_eq!(
            std::fs::read_to_string(&broken).expect("laid"),
            format!("[Service]\n{}", one_missing())
        );
        let (held, said, _) = asked(root.path(), None);
        assert!(!held);
        let missing = ETCD_CREDENTIALS[ETCD_CREDENTIALS.len() - 1].0;
        assert!(
            said.starts_with(&format!(
                "{ASKED}, made as {RENEWAL} is: its start ended 1, its program said: "
            )) && said.contains(&format!(
                "read atomos.etcd-client.crt {missing} was handed its default, not its file \
                 read atomos.etcd-server-ca.crt 2 of 3 declared"
            )),
            "{said}"
        );
        // The copy gone; the breaker's drop-in its mend's to take away.
        assert!(
            !root
                .path()
                .join(format!("run/systemd/system/{ASKED}"))
                .exists()
        );
        assert!(broken.exists());
        assert!(sh(&mends), "{mends}");
        assert!(!broken.exists());
        // Refused before its program ran.
        let root = tempfile::tempdir().expect("a directory");
        laid(root.path(), Units::Refused);
        let (held, said, asked_of) = asked(root.path(), None);
        assert!(!held);
        assert_eq!(
            said.trim_end(),
            format!("{ASKED}, made as {RENEWAL} is: its start ended 1, its program said: nothing")
        );
        assert_eq!(asked_of, started_once());
        nothing_left(root.path());
        // A start that never ends: the claim's bound runs out, and its
        // `TERM` takes the copy away all the same.
        let root = tempfile::tempdir().expect("a directory");
        laid(root.path(), Units::Hung);
        let (held, _, asked_of) = asked(root.path(), Some(3));
        assert!(!held);
        assert_eq!(asked_of, started_once());
        nothing_left(root.path());
    }

    #[test]
    fn the_copy_reads_every_declared_credential_and_the_breaker_has_the_last_defaulted() {
        // Oracle: systemd.exec(5) -- an empty `ExecStart=` resets the
        // commands and an empty `LoadCredential=` the credentials, and one
        // whose path does not exist is handed its `SetCredential=` default
        // -- and the names the units declare.
        assert_eq!(
            declared(),
            "atomos.etcd-server-ca.crt atomos.etcd-client.crt atomos.etcd-client.key"
        );
        let [(unit, _), (service, lines)] = asked_lines();
        assert_eq!((unit, service), (Section::Unit, Section::Service));
        assert_eq!(
            lines,
            "ExecStart=\nExecStart=/usr/lib/atomos/atomos-testd read-credentials \"not given: \
             its source gave nothing at this start\" atomos.etcd-server-ca.crt \
             atomos.etcd-client.crt atomos.etcd-client.key\n\
             StandardOutput=journal\nSyslogIdentifier=atomos-asked-quorum-credentials\n"
        );
        assert_eq!(
            handed(),
            "read atomos.etcd-client.crt read atomos.etcd-client.key read \
             atomos.etcd-server-ca.crt 3 of 3 declared credentials read "
        );
        assert_eq!(
            one_missing(),
            "LoadCredential=\n\
             LoadCredential=atomos.etcd-server-ca.crt:/var/lib/rancher/k3s/server/tls/etcd/\
             server-ca.crt\n\
             LoadCredential=atomos.etcd-client.crt:/var/lib/rancher/k3s/server/tls/etcd/\
             client.crt\n\
             LoadCredential=atomos.etcd-client.key:/var/lib/rancher/k3s/server/tls/etcd/\
             client.key.absent\n"
        );
        // And the check moves nothing of k3s's and starts no unit of the
        // updater's: it names none of k3s's files, and starts its copy
        // alone.
        let script = script();
        for (_, file) in ETCD_CREDENTIALS {
            assert!(!script.contains(file), "{file}");
        }
        assert_eq!(script.matches("systemctl start").count(), 1);
        assert!(script.contains(&format!(
            "systemctl start --job-mode=ignore-dependencies {ASKED}"
        )));
        assert!(!script.contains("k3s.service"));
    }
}

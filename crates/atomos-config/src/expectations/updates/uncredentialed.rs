// SPDX-License-Identifier: Apache-2.0

//! The claim of the units that ask a cluster's etcd for the updater
//! (roadmap M5.244), on a server of a site's cluster that versions are
//! pushed to:
//!
//! - `updates:quorum_uncredentialed`: the admission, the renewal and the
//!   rejoin start where k3s has not made its client of etcd, and their
//!   program says why it asks no etcd -- never systemd's refusal to start
//!   them (`243/CREDENTIALS`) -- and once k3s's files are there, each is
//!   handed them. Each loads them by name alone, through a link of the
//!   image's credential store to k3s's file; a link that leads nowhere is a
//!   credential systemd leaves out. Asked on the machine as it runs, k3s
//!   running: its three files moved aside, beside the link, for the while
//!   the units are started -- k3s read them as it started, and the
//!   claim's own stop of k3s would take the server's voter, which a check
//!   may not (decision 0148, amended 2026-12-27) -- and a reason to start
//!   the machine again laid, without which the admission's condition skips
//!   it: the renewal and the rejoin end well, saying they asked no etcd,
//!   the admission fails, holding the restart, each naming the file it did
//!   not read; the files, the reason and the admission's standing put back
//!   as they were; and the renewal and the rejoin started again, ending
//!   well and naming no file they did not read. However the check ends --
//!   a unit that said otherwise, its own bound run out -- the files are put
//!   back, the reason taken away and the admission's standing as it was,
//!   and no unit of the three is left failed; and the breaker's mend puts
//!   the files back too.
//!
//!   Broken by the form the units had until 2026-12-27, each credential
//!   loaded by its path with an empty default beside it, laid over each
//!   unit at runtime: systemd reads past the empty default in a unit file,
//!   and a path that does not answer fails the unit before its program
//!   runs (measurement 0114, run 8, amended 2026-12-27).

use super::{Breaker, Check, Expectation, Level, Origin};
use crate::expectations::{BROKEN_DROP_IN, DropIn, Section};
use crate::schema::update::{
    ADMISSION, ADMISSION_STANDING, ETCD_CREDENTIALS, REJOIN, RENEWAL, RESTART, WRITTEN_REASON,
};

/// The claim's name.
pub(super) const ID: &str = "updates:quorum_uncredentialed";

/// How long the claim waits for the renewal and the rejoin of the boot to
/// end and for k3s to have made its client of etcd, in seconds: a start of
/// k3s (`atomos_etcd::turn::WITHIN`).
const PATIENCE: u32 = 240;

/// How long the claim may take, in seconds: [`PATIENCE`], the three units
/// refused, and the renewal and the rejoin each waiting for etcd to answer
/// -- seconds where k3s runs, four minutes each at most where it does not
/// -- within ten minutes with [`KILLED_AFTER`].
const BOUND: u32 = 580;

/// How long `timeout` waits after its `TERM` before it kills the claim, in
/// seconds: what puts k3s's files back is given that.
const KILLED_AFTER: u32 = 20;

/// What a file the claim moves aside is named beside its own name.
const ASIDE: &str = ".atomos-aside";

/// The identifier of the line the updater's program says last, the most
/// its unit held (`atomos_journal::message::UNIT_MEMORY_PEAK`): written
/// out, as the message is raised in the program alone (C-WARNINGS-2), and
/// held to the catalogue's by a test.
const PEAK: &str = "69596718e1b3455e80f2933faa90733f";

/// k3s's three files of its client of etcd, a space apart.
fn files() -> String {
    ETCD_CREDENTIALS
        .iter()
        .map(|(_, file)| *file)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The commands that put each of k3s's files the claim moved aside back
/// where k3s keeps it: what the check runs however it ends, and the
/// breaker's mend first.
fn files_put_back() -> String {
    format!(
        "for f in {files}; do [ ! -e \"$f{ASIDE}\" ] || mv -f \"$f{ASIDE}\" \"$f\"; done",
        files = files()
    )
}

/// What `updates:quorum_uncredentialed` asks, by `bash`, waiting `patience`
/// seconds at most for the renewal and the rejoin of the boot to end and
/// k3s's files to be there (the module's documentation, above). Each unit
/// is started alone (`--job-mode=ignore-dependencies`): the rejoin requires
/// `boot-complete.target`, which a claim before stops with the clock's
/// keeper, and a start of the target would run the boot's check again
/// beside the admission the claim leaves failed for a moment. What a run
/// said is what its main process said after the journal's cursor taken
/// before its start, read once the program's last line, the most its unit
/// held, is in the journal.
fn script(patience: u32) -> String {
    let files = files();
    let put_back = files_put_back();
    let unread = format!("/{} could not be read", ETCD_CREDENTIALS[0].0);
    let reason = format!("{RESTART}/{WRITTEN_REASON}");
    // A run's lines by its main process (`_PID`, which journald takes from
    // the kernel), never by its unit's fields: a program that ended before
    // journald read its lines may leave them without (decision 0256 §1),
    // and the rejoin's did, read by its invocation (QEMU, 2026-12-27). Its
    // last line, the most its unit held, read again until journald has it,
    // or for `reading::LATE` seconds where the program never ran.
    let cursor = crate::expectations::reading::cursor();
    let ended = crate::expectations::reading::says(
        &format!("--after-cursor=\"$cursor\" \"_PID=$pid\" MESSAGE_ID={PEAK}"),
        &["\"$1\""],
        crate::expectations::reading::LATE,
    );
    let said =
        crate::expectations::reading::read("--output=cat --after-cursor=\"$cursor\" \"_PID=$pid\"");
    // Ready: the renewal and the rejoin of the boot ended -- a start of one
    // still running would be joined, not made -- and each of k3s's files
    // there.
    let ready = [RENEWAL, REJOIN]
        .iter()
        .map(|unit| format!("[ \"$(systemctl show -P ActiveState {unit})\" != activating ]"))
        .chain(
            ETCD_CREDENTIALS
                .iter()
                .map(|(_, file)| format!("[ -e {file} ]")),
        )
        .collect::<Vec<_>>()
        .join(" && ");
    format!(
        "files='{files}'; laid=; i=0; \
         until {ready}; do \
         [ $i -lt {patience} ] || {{ echo \"after {patience} s, {RENEWAL} is \
         $(systemctl show -P ActiveState {RENEWAL}), {REJOIN} \
         $(systemctl show -P ActiveState {REJOIN}), and k3s's client of etcd: \
         $(ls $files 2>&1 | tr '\\n' ' ')\"; exit 1; }}; sleep 1; i=$((i + 1)); done; \
         [ -z \"$(ls -A {RESTART} 2>/dev/null)\" ] || {{ echo \"{RESTART} holds a reason \
         already: $(ls {RESTART} | tr '\\n' ' ')\"; exit 1; }}; \
         put_back() {{ {put_back}; [ -z \"$laid\" ] || {{ rm -f {reason}; \
         if [ -e {ADMISSION_STANDING}{ASIDE} ]; then \
         mv -f {ADMISSION_STANDING}{ASIDE} {ADMISSION_STANDING}; \
         else rm -f {ADMISSION_STANDING}; fi; laid=; }}; }}; \
         trap 'put_back; systemctl reset-failed {ADMISSION} {RENEWAL} {REJOIN} >/dev/null 2>&1' \
         EXIT; trap 'exit 124' TERM INT HUP; \
         if [ -e {ADMISSION_STANDING} ]; then \
         cp -p {ADMISSION_STANDING} {ADMISSION_STANDING}{ASIDE} || exit 1; fi; \
         laid=1; mkdir -p {RESTART} && : > {reason} || exit 1; \
         for f in $files; do mv \"$f\" \"$f{ASIDE}\" || \
         {{ echo \"$f was not moved aside\"; exit 1; }}; done; \
         ran() {{ cursor=$({cursor}) || {{ echo \"the journal's cursor was not read before \
         $1\"; exit 1; }}; \
         systemctl start --job-mode=ignore-dependencies \"$1\" >/dev/null 2>&1; \
         started=$(systemctl show -P ConditionResult \"$1\"); \
         status=$(systemctl show -P ExecMainStatus \"$1\"); \
         pid=$(systemctl show -P ExecMainPID \"$1\"); {ended} >/dev/null 2>&1; \
         said=$({said} 2>/dev/null | tr '\\n' ' '); }}; \
         refused() {{ ran \"$1\"; [ \"$started\" = yes ] && [ \"$status\" = \"$2\" ] && \
         case $said in *\"$3\"*\"{unread}\"*) true ;; *) false ;; esac || \
         {{ echo \"$1 without k3s's client of etcd: status $status (its program refuses with \
         $2), its condition ${{started:-unread}}, said: ${{said:-nothing}}\"; exit 1; }}; }}; \
         refused {RENEWAL} 0 \"the cluster's turn was not renewed: no client of its etcd: \"; \
         refused {REJOIN} 0 \"no client of the cluster's etcd: \"; \
         refused {ADMISSION} 1 \"no client of the cluster's etcd: \"; \
         put_back; \
         handed() {{ ran \"$1\"; [ \"$status\" = 0 ] && [ -n \"$said\" ] && \
         case $said in *'{unread}'* | *'no client of'*) false ;; *) true ;; esac || \
         {{ echo \"$1 with k3s's client of etcd back: status $status, said: \
         ${{said:-nothing}}\"; exit 1; }}; }}; \
         handed {RENEWAL}; handed {REJOIN}"
    )
}

/// The drop-in the breaker lays over each unit: its credentials loaded as
/// they were until 2026-12-27, each by its path with an empty default
/// beside it -- the list the unit file says reset first.
fn former_form() -> String {
    ETCD_CREDENTIALS
        .iter()
        .fold("LoadCredential=\n".to_owned(), |lines, (name, file)| {
            format!("{lines}LoadCredential={name}:{file}\nSetCredential={name}:\n")
        })
}

/// The breaker: [`former_form`] laid over each of the three units, and
/// systemd told; mended by k3s's files put back where a check that was
/// stopped left them aside, and each drop-in taken away.
fn breaker() -> Breaker {
    let units = [RENEWAL, REJOIN, ADMISSION];
    let lines = former_form();
    let breaks: Vec<String> = units
        .iter()
        .map(|unit| DropIn::new(unit, BROKEN_DROP_IN).laid(&[(Section::Service, &lines)]))
        .collect();
    let mends: Vec<String> = units
        .iter()
        .map(|unit| DropIn::new(unit, BROKEN_DROP_IN).taken())
        .collect();
    Breaker::Commands {
        breaks: breaks.join(" && "),
        mends: format!("{}; {}", files_put_back(), mends.join(" && ")),
    }
}

/// The claim `updates:quorum_uncredentialed`, on a server of a site's
/// cluster that versions are pushed to, under a timeout the daemon waits
/// out.
pub(super) fn quorum_uncredentialed(origin: Origin) -> Expectation {
    Expectation {
        breaker: breaker(),
        id: ID.to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "timeout".to_owned(),
                format!("--kill-after={KILLED_AFTER}"),
                BOUND.to_string(),
                "bash".to_owned(),
                "-c".to_owned(),
                script(PATIENCE),
            ],
        },
    }
}

#[cfg(test)]
mod tests {
    //! The claim run by `bash` against stand-ins for what it asks -- systemd
    //! and the units it starts, the test daemon's read of the journal, k3s's
    //! files, the reasons' directory and the admission's standing -- in a
    //! directory of the test's own (technique: state transitions of k3s's
    //! files and of the units' credential lines, and fault injection: a
    //! unit that never ends; oracle: the claim's exit status, what it says,
    //! and what it leaves behind).

    use std::path::Path;

    use super::{
        ADMISSION, ADMISSION_STANDING, ASIDE, ETCD_CREDENTIALS, PEAK, REJOIN, RENEWAL, RESTART,
        WRITTEN_REASON, breaker, former_form, script,
    };
    use crate::expectations::Breaker;

    /// How the stand-in units start.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Units {
        /// As the image writes them: each credential by its name, left out
        /// where its link leads nowhere, the program saying so.
        ByName,
        /// In the form before: a credential's path that does not answer
        /// fails the unit before its program runs.
        Former,
        /// Never ending: the claim's bound runs out.
        Hung,
    }

    /// `text` with every absolute path the claim reads under `root`: k3s's
    /// files, `/run` and the test daemon.
    fn rooted(text: &str, root: &Path) -> String {
        let at = root.display();
        text.replace("/var/lib/rancher", &format!("{at}/var/lib/rancher"))
            .replace(" /run/", &format!(" {at}/run/"))
            .replace("'/run/", &format!("'{at}/run/"))
            .replace(
                crate::expectations::reading::TESTD,
                &format!("{at}/bin/atomos-testd"),
            )
    }

    /// k3s's files under `root`.
    fn files(root: &Path) -> Vec<std::path::PathBuf> {
        ETCD_CREDENTIALS
            .iter()
            .map(|(_, file)| root.join(&file[1..]))
            .collect()
    }

    /// The stand-ins under `root`: systemd, whose units start as `units`
    /// says, recording each start and what each said where the test daemon
    /// reads it; and k3s's files, made where `made`.
    fn laid(root: &Path, units: Units, made: bool) {
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).expect("bin");
        for file in files(root) {
            std::fs::create_dir_all(file.parent().expect("its directory")).expect("made");
            if made {
                std::fs::write(&file, "k3s's own").expect("written");
            }
        }
        let state = root.join("state");
        std::fs::create_dir_all(&state).expect("state");
        let authority = files(root).remove(0);
        let unread = format!(
            "/run/credentials/$2/{} could not be read: No such file or directory (os error 2)",
            ETCD_CREDENTIALS[0].0
        );
        let reason = root.join(format!("{}/{WRITTEN_REASON}", &RESTART[1..]));
        let started = match units {
            Units::Hung => "sleep 60".to_owned(),
            Units::Former => format!(
                "if [ -e {authority} ]; then status=0; said=read; else status=243; said=; fi",
                authority = authority.display()
            ),
            Units::ByName => format!(
                "if [ -e {authority} ]; then status=0; case $2 in \
                 {RENEWAL}) said='the cluster'\"'\"'s turn: none of this server'\"'\"'s' ;; \
                 *) said='back in the cluster, its quorum whole' ;; esac; \
                 else case $2 in \
                 {RENEWAL}) status=0; said=\"the cluster's turn was not renewed: no client of \
                 its etcd: {unread}\" ;; \
                 {REJOIN}) status=0; said=\"no client of the cluster's etcd: {unread}\" ;; \
                 *) status=1; said=\"no client of the cluster's etcd: {unread} -- the version \
                 stays written\" ;; esac; fi; \
                 [ $2 != {ADMISSION} ] || [ -e {reason} ] || {{ condition=no; status=0; said=; }}",
                authority = authority.display(),
                reason = reason.display(),
            ),
        };
        atomos_testkit::executable::write(
            bin.join("systemctl"),
            format!(
                "#!/bin/bash\nstate={state}\ncase \"$1\" in \
                 start) echo \"start $3\" >>$state/asked; set -- \"$1\" \"$3\"; condition=yes; {started}; \
                 echo $condition >$state/$2.condition; echo $status >$state/$2.status; \
                 printf %s \"$said\" >$state/$2.said; [ $status = 0 ] ;; \
                 show) case $3 in ActiveState) echo inactive ;; \
                 ConditionResult) cat $state/$4.condition ;; \
                 ExecMainStatus) cat $state/$4.status ;; ExecMainPID) echo $4 ;; esac ;; \
                 reset-failed) echo \"$*\" >>$state/asked ;; \
                 esac\n",
                state = state.display(),
            ),
            0o755,
        );
        // The test daemon's reads of the journal: its cursor, that the
        // unit's program ended, and what its process said -- each failing,
        // and the read saying nothing, where its program never ran.
        atomos_testkit::executable::write(
            bin.join("atomos-testd"),
            format!(
                "#!/bin/bash\n[ \"$1\" != journal-cursor ] || {{ echo s=1; exit 0; }}\n\
                 for word; do case $word in _PID=*) id=${{word#_PID=}} ;; esac; done\n\
                 echo \"$1 $id\" >>{state}/read\n\
                 [ -s {state}/$id.said ] || exit 1\n\
                 [ \"$1\" = journal-says ] || cat {state}/$id.said\n",
                state = state.display()
            ),
            0o755,
        );
    }

    /// What came of the claim run by the image's `bash` under `root`, with
    /// the tools Debian's, pinned (decision 0077): whether it held, what it
    /// said, and what the stand-in systemd was asked, in its order.
    fn asked(root: &Path, patience: u32, bound: Option<u32>) -> (bool, String, Vec<String>) {
        let script = rooted(&script(patience), root);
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
            .env(
                "PATH",
                format!(
                    "{}:/usr/sbin:/usr/bin:/sbin:/bin",
                    root.join("bin").display()
                ),
            )
            .output()
            .expect("bash runs");
        let asked = std::fs::read_to_string(root.join("state/asked")).unwrap_or_default();
        (
            ran.status.success(),
            String::from_utf8_lossy(&ran.stdout).into_owned(),
            asked.lines().map(str::to_owned).collect(),
        )
    }

    /// Whether everything the claim moves or lays is as it was: each of
    /// k3s's files where k3s keeps it and none aside, no reason left, and
    /// the admission's standing `standing` -- none where none.
    fn as_it_was(root: &Path, standing: Option<&str>) {
        for file in files(root) {
            assert!(file.exists(), "{} is not back", file.display());
            let aside = format!("{}{ASIDE}", file.display());
            assert!(!Path::new(&aside).exists(), "{aside} is left");
        }
        let restart = root.join(&RESTART[1..]);
        assert!(
            std::fs::read_dir(&restart)
                .ok()
                .is_none_or(|mut listed| listed.next().is_none()),
            "a reason is left in {}",
            restart.display()
        );
        let at = root.join(&ADMISSION_STANDING[1..]);
        assert_eq!(std::fs::read_to_string(&at).ok().as_deref(), standing);
        assert!(!Path::new(&format!("{}{ASIDE}", at.display())).exists());
    }

    /// Requirement: roadmap M5.244 -- the three units start without k3s's
    /// client of etcd and their program refuses, saying so; and handed it
    /// once it is there. The claim leaves the machine as it found it.
    #[test]
    #[ignore = "an oracle: needs the pinned bash, timeout, ls, mv, cp, rm, mkdir, tr, sleep and cat, and the mechanism stage runs it"]
    fn the_uncredentialed_claim_holds_where_the_units_start_by_name_and_leaves_all_as_it_was() {
        let root = tempfile::tempdir().expect("a directory");
        laid(root.path(), Units::ByName, true);
        let (held, said, starts) = asked(root.path(), 2, None);
        assert!(held, "{said}");
        assert_eq!(said, "");
        assert_eq!(
            starts,
            [
                format!("start {RENEWAL}"),
                format!("start {REJOIN}"),
                format!("start {ADMISSION}"),
                format!("start {RENEWAL}"),
                format!("start {REJOIN}"),
                format!("reset-failed {ADMISSION} {RENEWAL} {REJOIN}"),
            ]
        );
        // What each run said is read once its program's last line is
        // there, never before.
        let reads = std::fs::read_to_string(root.path().join("state/read")).expect("read");
        assert_eq!(
            reads.lines().collect::<Vec<_>>(),
            [RENEWAL, REJOIN, ADMISSION, RENEWAL, REJOIN]
                .iter()
                .flat_map(|unit| [
                    format!("journal-says {unit}"),
                    format!("read-journal {unit}")
                ])
                .collect::<Vec<_>>()
        );
        as_it_was(root.path(), None);
        // A standing the admission had before is its again.
        let root = tempfile::tempdir().expect("a directory");
        laid(root.path(), Units::ByName, true);
        let standing = root.path().join(&ADMISSION_STANDING[1..]);
        std::fs::create_dir_all(standing.parent().expect("its directory")).expect("made");
        std::fs::write(&standing, "admitted earlier\n").expect("written");
        assert!(asked(root.path(), 2, None).0);
        as_it_was(root.path(), Some("admitted earlier\n"));
    }

    /// Requirement: the same -- the form before, which systemd refused to
    /// start without k3s's files, fails the claim naming the unit and its
    /// status; and the files come back however the claim ends.
    #[test]
    #[ignore = "an oracle: needs the pinned bash, timeout, ls, mv, cp, rm, mkdir, tr, sleep and cat, and the mechanism stage runs it"]
    fn the_uncredentialed_claim_fails_on_the_former_form_and_puts_the_files_back_however_it_ends() {
        let root = tempfile::tempdir().expect("a directory");
        laid(root.path(), Units::Former, true);
        let (held, said, _) = asked(root.path(), 2, None);
        assert!(!held);
        assert!(
            said.starts_with(&format!(
                "{RENEWAL} without k3s's client of etcd: status 243 (its program refuses with 0)"
            )) && said.trim_end().ends_with("said: nothing"),
            "{said}"
        );
        as_it_was(root.path(), None);
        // A unit that never ends: the claim's bound runs out, and the
        // files are back all the same.
        let root = tempfile::tempdir().expect("a directory");
        laid(root.path(), Units::Hung, true);
        let (held, _, starts) = asked(root.path(), 2, Some(3));
        assert!(!held);
        assert_eq!(
            starts.first().map(String::as_str),
            Some(&*format!("start {RENEWAL}"))
        );
        as_it_was(root.path(), None);
        // Where k3s has not made its files, nothing is moved or laid, and
        // the claim says what it found.
        let root = tempfile::tempdir().expect("a directory");
        laid(root.path(), Units::ByName, false);
        let (held, said, starts) = asked(root.path(), 1, None);
        assert!(!held && starts.is_empty(), "{starts:?}");
        assert!(
            said.starts_with(&format!(
                "after 1 s, {RENEWAL} is inactive, {REJOIN} inactive, and k3s's client of \
                 etcd: "
            )),
            "{said}"
        );
    }

    /// Requirement: the breaker lays the form before over each unit, and
    /// its mend takes it away and puts back k3s's files a check that was
    /// stopped left aside.
    #[test]
    #[ignore = "an oracle: needs the pinned sh, mkdir, mv, rm, and the mechanism stage runs it"]
    fn the_uncredentialed_claim_s_breaker_lays_the_former_form_and_its_mend_puts_the_files_back() {
        let Breaker::Commands { breaks, mends } = breaker() else {
            panic!("the module's own commands");
        };
        let root = tempfile::tempdir().expect("a directory");
        laid(root.path(), Units::ByName, true);
        let sh = |script: &str| {
            atomos_testkit::run::pinned("sh")
                .args(["-c", &rooted(script, root.path())])
                .env(
                    "PATH",
                    format!(
                        "{}:/usr/sbin:/usr/bin:/sbin:/bin",
                        root.path().join("bin").display()
                    ),
                )
                .status()
                .expect("sh runs")
                .success()
        };
        assert!(sh(&breaks), "{breaks}");
        for unit in [RENEWAL, REJOIN, ADMISSION] {
            let laid = root
                .path()
                .join(format!("run/systemd/system/{unit}.d/atomos-broken.conf"));
            // The form before, its paths under the test's directory.
            assert_eq!(
                std::fs::read_to_string(&laid).expect("laid"),
                rooted(&format!("[Service]\n{}", former_form()), root.path()),
                "{unit}"
            );
        }
        // As a check stopped while they were aside leaves them.
        assert!(sh(&format!(
            "for f in {}; do mv \"$f\" \"$f{ASIDE}\"; done",
            super::files()
        )));
        assert!(sh(&mends), "{mends}");
        for file in files(root.path()) {
            assert!(file.exists(), "{} is not back", file.display());
        }
        for unit in [RENEWAL, REJOIN, ADMISSION] {
            assert!(
                !root
                    .path()
                    .join(format!("run/systemd/system/{unit}.d/atomos-broken.conf"))
                    .exists()
            );
        }
    }

    #[test]
    fn the_former_form_resets_the_list_and_loads_each_by_its_path_with_an_empty_default() {
        // Oracle: the units' lines until 2026-12-27, as the unit writer
        // wrote them, after an empty assignment that resets the list
        // (systemd.exec(5)).
        assert_eq!(
            former_form(),
            "LoadCredential=\n\
             LoadCredential=atomos.etcd-server-ca.crt:/var/lib/rancher/k3s/server/tls/etcd/server-ca.crt\n\
             SetCredential=atomos.etcd-server-ca.crt:\n\
             LoadCredential=atomos.etcd-client.crt:/var/lib/rancher/k3s/server/tls/etcd/client.crt\n\
             SetCredential=atomos.etcd-client.crt:\n\
             LoadCredential=atomos.etcd-client.key:/var/lib/rancher/k3s/server/tls/etcd/client.key\n\
             SetCredential=atomos.etcd-client.key:\n"
        );
        // And the check, which may not stop k3s, never does.
        assert!(!script(1).contains("k3s.service"));
        // The line it waits for is the catalogue's.
        assert_eq!(PEAK, atomos_journal::message::UNIT_MEMORY_PEAK.id());
    }
}

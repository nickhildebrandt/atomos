// SPDX-License-Identifier: Apache-2.0

//! Expectations of the state model (decision 0094, [`crate::state`]): that
//! each place a service keeps state in outlives a reboot where the machine
//! has a pool, and is in memory, as the build says, where it has none.
//!
//! Where each place's dataset is mounted, and whose its root is, the
//! storage claims hold, as for every dataset atomos makes
//! (`storage:owned<path>`). What they cannot see is time: a dataset mounted
//! at its place on this start is not yet one that kept what was there
//! before it. So **every kept place gets a reboot claim** (CONTRIBUTING
//! §7):
//!
//! - `state:outlived<path>`, on a machine with a pool: what the place held
//!   at the last asking of a boot before this one is there on this one.
//!   Each asking writes a witness into the place, [`WITNESS`] -- the boot's
//!   id, then what of the service's own the place holds
//!   ([`crate::state::Place::content`]) -- written beside itself and
//!   renamed, so it is bounded by what it witnesses; and says the boot's id
//!   in the journal, which the pool keeps as well. The claim holds where the
//!   witness holds the last boot the journal says it was asked in before
//!   this one -- the place outlived the reboot -- and, where the place says
//!   its content, every line of it the witness held that was still to be
//!   there now -- a lease not yet expired -- is there: so a service that
//!   wrote into memory a mount later hid fails it, though the place is the
//!   dataset. A place in memory fails it at the first asking after a
//!   reboot, the disturbance `atomos test` gives a machine. A boot the claim
//!   was not asked in -- a version that fell back before its daemon asked
//!   -- is no gap. Broken by a boot said that the witness never held,
//!   mended by the witness given back.
//! - `state:in_memory<path>`, on a machine without a pool: nothing is
//!   mounted at the place, which is in the writable layer in memory over
//!   the root, as the build says -- and warns where the place is one a pool
//!   is declared for. Broken by a filesystem laid over the place, its
//!   directory made first where its service has not started yet.
//!
//! The record of the last version marked good, the anchored class, is the
//! TPM's, and claimed with the minimum beside it (`updates:floor`).

use super::{Breaker, Check, Expectation, Level, Origin, quoted};
use crate::schema::Config;
use crate::state::Place;

/// The breaker of `state:in_memory<path>`: a filesystem laid over the
/// place, and taken away again. A place whose service a socket starts is
/// made by systemd only as the service starts (`StateDirectory=`), so the
/// place may not be there yet when it is broken: its directory is made
/// first, as systemd would make it, and left -- the service's start makes
/// it its own, as it does a directory it finds.
fn laid_over(path: &str) -> Breaker {
    let path = quoted(path);
    Breaker::Commands {
        breaks: format!("mkdir -p {path} && mount -t tmpfs atomos-broken {path}"),
        mends: format!("umount {path}"),
    }
}

/// The witness each asking of `state:outlived<path>` writes into the place.
const WITNESS: &str = ".atomos-outlived";

/// What the claim says in the journal, under the identifier of every
/// claim's own lines, before the place and the boot's id.
const SAID: &str = "outlived ";

/// The boot the breaker says, which no witness held.
const BROKEN: &str = "broken";

/// The claims of every place this machine's services keep state in.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let places = config.state_places();
    let Some(pool) = config.state_holder() else {
        return places
            .into_iter()
            .map(|place| Expectation {
                breaker: laid_over(place.path),
                id: format!("state:in_memory{}", place.path),
                level: Level::Three,
                origin: Origin::defaulted("pools"),
                check: Check::CommandSucceeds {
                    argv: vec![
                        "sh".to_owned(),
                        "-c".to_owned(),
                        format!("! findmnt --noheadings --mountpoint {}", quoted(place.path)),
                    ],
                },
            })
            .collect();
    };
    let origin = Origin::declared("pools.name", pool.name.defined.line());
    places
        .into_iter()
        .map(|place| {
            let witness = quoted(&format!("{}/{WITNESS}", place.path));
            let said = quoted(&format!("{SAID}{} ", place.path));
            let owner = as_its_owner(place);
            Expectation {
                // A boot said that the witness never held; mended by the
                // witness given back, and the boot it holds said.
                breaker: Breaker::Commands {
                    breaks: format!(
                        "{owner} sh -c {} && echo {said}{BROKEN} | systemd-cat -t atomos-claim \
                         && journalctl --sync",
                        quoted(&format!(
                            "cp -p {witness} {witness}.kept && sed -i '1s/.*/lost/' {witness}"
                        ))
                    ),
                    mends: format!(
                        "{owner} mv {witness}.kept {witness} && echo {said}\"$({owner} head -n 1 \
                         {witness})\" | systemd-cat -t atomos-claim && journalctl --sync"
                    ),
                },
                id: format!("state:outlived{}", place.path),
                level: Level::Three,
                origin: origin.clone(),
                check: Check::CommandSucceeds {
                    argv: vec!["sh".to_owned(), "-c".to_owned(), outlived(place)],
                },
            }
        })
        .collect()
}

/// What runs a command as the account that owns `place` -- its service's
/// -- rather than as root: whoever holds that account can lay a symbolic
/// link where the claim writes or reads in the place, and root would follow
/// it anywhere on the machine; the account itself reaches no further than
/// it already does.
fn as_its_owner(place: &Place) -> String {
    format!(
        "setpriv --reuid={} --regid={} --clear-groups",
        place.user, place.group
    )
}

/// The command `state:outlived<path>` runs for `place`: the last boot
/// before this one the journal says the claim was asked in, looked for in
/// the witness, and the content the witness held that is still to be there
/// looked for in the place -- unless the witness is this boot's already,
/// checked on an asking before; then this boot's id and the place's content
/// written into the witness, beside it in a file of a name nobody foresees
/// and renamed, and the boot said where it was not yet. Everything in the
/// place is read and written as the account that owns it
/// ([`as_its_owner`]); the journal is asked as root.
fn outlived(place: &Place) -> String {
    let path = place.path;
    let witness = quoted(&format!("{path}/{WITNESS}"));
    let said = format!("{SAID}{path} ");
    let content = place.content.unwrap_or(":");
    let said_now = format!("\"{said}$now\"");
    let inside = format!(
        "now=$1; asked=$2; \
         held=$(head -n 1 {witness} 2>/dev/null); \
         if [ -n \"$asked\" ] && [ \"$held\" != \"$now\" ]; then \
         [ \"$held\" = \"$asked\" ] || {{ echo \"the boot $asked was witnessed in {witness}, \
         which holds ${{held:-nothing}}: {path} did not outlive a boot\"; exit 1; }}; \
         lost=$({{ {content}; echo -; tail -n +2 {witness}; }} | awk -v t=\"$(date +%s)\" \
         '$0 == \"-\" {{ past = 1; next }} !past {{ have[$1]; next }} \
         $2 > t && !($1 in have) {{ print $1 }}'); \
         [ -z \"$lost\" ] || {{ echo \"{path} held $lost at the last asking of the boot \
         $asked, still to be there, and holds none of it now\"; exit 1; }}; \
         fi; \
         new=$(mktemp {}) || exit 1; \
         {{ {{ echo \"$now\"; {content}; }} >\"$new\" && mv -f \"$new\" {witness}; }} || \
         {{ rm -f \"$new\"; exit 1; }}",
        quoted(&format!("{path}/{WITNESS}.XXXXXX")),
    );
    format!(
        "now=$(cat /proc/sys/kernel/random/boot_id) || exit 1; \
         claimed=$({read}) || exit 1; \
         asked=$(printf '%s\\n' \"$claimed\" | sed -n {pattern} | grep -vxF \"$now\" | tail -n 1); \
         {owner} sh -c {inside} sh \"$now\" \"$asked\" || exit 1; \
         printf '%s\\n' \"$claimed\" | grep -qxF {said_now} || \
         {{ echo {said_now} | systemd-cat -t atomos-claim && journalctl --sync; }}",
        read = super::reading::read("--quiet --output=cat --identifier=atomos-claim"),
        pattern = quoted(&format!("s|^{said}||p")),
        owner = as_its_owner(place),
        inside = quoted(&inside),
    )
}

#[cfg(test)]
mod tests {

    use super::{SAID, WITNESS, outlived};
    use crate::state::{LEASES, Place};

    /// A place of the test's own under `at`: Kea's, its content what
    /// `content` prints.
    fn place(at: &std::path::Path, content: Option<&'static str>) -> Place {
        Place {
            path: Box::leak(at.join("place").display().to_string().into_boxed_str()),
            content,
            ..LEASES
        }
    }

    /// What the claim says of `place` where the boot's id is `now`, the
    /// journal says `said`, and the clock is `time`: whether it held, what
    /// the witness holds after, and what was said into the journal. The
    /// claim is run by the image's `sh`, with the image's tools, Debian's
    /// pinned (decision 0077); the journal, the clock and `setpriv` are the
    /// test's own stand-ins, first on its `PATH`.
    fn asked(
        at: &std::path::Path,
        place: &Place,
        (now, said, time): (&str, &str, u64),
    ) -> (bool, String, String) {
        std::fs::create_dir_all(place.path).expect("made");
        let journal = at.join("journal");
        std::fs::write(&journal, said).expect("written");
        let boot = at.join("boot_id");
        std::fs::write(&boot, format!("{now}\n")).expect("written");
        let bin = at.join("bin");
        std::fs::create_dir_all(&bin).expect("made");
        atomos_testkit::executable::write(
            bin.join("systemd-cat"),
            format!("#!/bin/sh\ncat >> {}\n", journal.display()),
            0o755,
        );
        // journald's sync, which writes nothing here; and the daemon's
        // whole read of the journal, which is the file.
        atomos_testkit::executable::write(
            bin.join("journalctl"),
            "#!/bin/sh\n[ \"$1\" = --sync ]\n",
            0o755,
        );
        let testd = bin.join("atomos-testd");
        atomos_testkit::executable::write(
            &testd,
            format!(
                "#!/bin/sh\n[ \"$1\" = read-journal ] && cat {}\n",
                journal.display()
            ),
            0o755,
        );
        atomos_testkit::executable::write(
            bin.join("date"),
            format!("#!/bin/sh\necho {time}\n"),
            0o755,
        );
        // The test's own account is the place's: setpriv's options taken
        // off, the command run as it is.
        atomos_testkit::executable::write(
            bin.join("setpriv"),
            "#!/bin/sh\nwhile case \"$1\" in --*) true;; *) false;; esac; do shift; done\n\
             exec \"$@\"\n",
            0o755,
        );
        let script = outlived(place)
            .replace(
                "/proc/sys/kernel/random/boot_id",
                &boot.display().to_string(),
            )
            .replace(super::super::reading::TESTD, &testd.display().to_string());
        let out = atomos_testkit::run::pinned("sh")
            .args(["-c", &script])
            .env(
                "PATH",
                format!("{}:/usr/sbin:/usr/bin:/sbin:/bin", bin.display()),
            )
            .output()
            .expect("sh runs");
        (
            out.status.success(),
            std::fs::read_to_string(format!("{}/{WITNESS}", place.path)).unwrap_or_default(),
            std::fs::read_to_string(&journal).expect("read"),
        )
    }

    #[test]
    #[ignore = "an oracle: needs the pinned sh, cat, grep, sed, tail, head, mktemp and mv, and awk, and the mechanism stage runs it"]
    fn the_command_holds_the_place_and_what_it_held_to_the_last_boot_asked_before_this_one() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        let leases = at.join("leases");
        std::fs::write(&leases, "10.0.0.5 2000\n10.0.0.6 1500\n").expect("written");
        let content: &'static str = Box::leak(format!("cat {}", leases.display()).into_boxed_str());
        let place = place(at, Some(content));
        let line = |boot: &str| format!("{SAID}{} {boot}\n", place.path);
        // The first asking ever: witnessed and said, nothing before it.
        let (held, witness, said) = asked(at, &place, ("b1", "", 1000));
        assert!(held);
        assert_eq!(witness, "b1\n10.0.0.5 2000\n10.0.0.6 1500\n");
        assert_eq!(said, line("b1"));
        // Asked again in the same boot: nothing said again.
        let (held, _, said) = asked(at, &place, ("b1", &line("b1"), 1000));
        assert!(held);
        assert_eq!(said, line("b1"));
        // The next boot, the place kept and its leases with it: held, and
        // this boot witnessed. A boot never asked in between is no gap.
        let before = format!("{}other\n", line("b1"));
        let (held, witness, said) = asked(at, &place, ("b2", &before, 1000));
        assert!(held);
        assert!(witness.starts_with("b2\n"), "{witness}");
        assert_eq!(said, format!("{before}{}", line("b2")));
        // A lease lost across the reboot, still to be there: failed. One
        // past its expiry by now: no gap.
        std::fs::write(&leases, "10.0.0.5 2000\n").expect("written");
        let after = format!("{}{}", line("b1"), line("b2"));
        assert!(!asked(at, &place, ("b3", &after, 1000)).0, "a lease lost");
        assert!(asked(at, &place, ("b3", &after, 1600)).0, "expired");
        // The place in memory, lost at the reboot: failed, and said.
        std::fs::remove_file(format!("{}/{WITNESS}", place.path)).expect("lost");
        let (held, witness, _) = asked(at, &place, ("b4", &line("b3"), 1600));
        assert!(!held);
        assert_eq!(witness, "", "witnessed what it did not hold");
        // A place with no content of its own: its witness alone.
        let bare = super::tests::place(&at.join("bare"), None);
        assert!(asked(at, &bare, ("b5", "", 1600)).0);
        let bare_line = format!("{SAID}{} b5\n", bare.path);
        assert!(asked(at, &bare, ("b6", &bare_line, 1600)).0);
        // The breaker's boot, never witnessed: failed.
        let broken = format!("{bare_line}{SAID}{} broken\n", bare.path);
        assert!(!asked(at, &bare, ("b7", &broken, 1600)).0);
    }
}

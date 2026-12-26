// SPDX-License-Identifier: Apache-2.0

//! The tone in the person's session, played and listened to by the driver
//! over SSH, judged by the harness (roadmap M22.400's laptop part,
//! measurement 0363; D-20261224-0540; decision 0263).
//!
//! The harness starts no program, so the driver plays: ALSA's
//! `speaker-test`, a sine of 1000 Hz at half the full scale without end
//! into PipeWire's ALSA device -- a stream with no target of its own, so
//! that where it plays is the session's choice, its default sink. It runs
//! as a transient unit of the system's service manager with the person as
//! its `User=`, in the person's slice and with the person's runtime
//! directory, as the person's programs are run (D-20261223-0802, roadmap
//! M22.238), never through a service manager of the person's own. Every
//! word the driver runs for the tone is the harness's `data/tone`
//! ([`words`]), which the QEMU claim `the_tone_plays_on_after_every_wake`
//! runs on its desktop first, so that none reaches the laptop untried.
//!
//! A listening ([`listened`]) asks the session, each time as the person
//! and through `systemd-run --pipe`, which sink is the default
//! (`wpctl inspect`), records a second of that sink's monitor -- never a
//! microphone -- with `pw-record` onto the connection itself, and asks its
//! volume (`wpctl get-volume`). The samples go straight on to the harness's
//! `tone` on the machine, which judges them with the kernel's own state of
//! the cards' playback streams ([`judged`]); where there was nothing to
//! record -- the player not running, no default sink, a step refused or
//! hung -- the harness is told why (`tone --unheard`), so that its record
//! says it. No recording is written to a file on either machine, and
//! nothing of it is kept but the record.
//!
//! `run tone` is one listening, `run suspend` one before the first sleep
//! and one after each wake: the harness holds each wake (`suspend --tone`)
//! and says so on its unit's status line ([`awake`]), the driver listens
//! and has the harness hand its record over to the held wake (`tone --wake
//! <n>`), then lets it go on with `SIGUSR1` -- the boundary the harness
//! itself says, no timer guessing it. The held `suspend` folds each wake's
//! record into its own, so that the machine's journal and the trend hold
//! the same record; `tone-played` ([`PLAYED`]) says which kind of run it
//! is, and no comparison mixes the two ([`super::compare`]).

use std::time::Duration;

use super::record::{self, Record, Verdict};
use super::remote::{CONNECT, Remote, command};
use super::{Fault, PROGRAM, STEP, refusal, step, text, tolerated};

/// The harness's word for the judgement of a listening, and the claim of
/// its record.
pub const CLAIM: &str = "tone";

/// What the tone traces to: the harness's own requirements of it.
pub const REQUIREMENTS: [&str; 3] = ["M22.400", "D-20261224-0540", "0263"];

/// What the harness's status line says of a held wake: the wake's number
/// follows it -- 0 before the first sleep, then the cycle's
/// (`atomos_hardware_harness::hold::AWAKE`).
pub const AWAKE: &str = "held for the tone at wake ";

/// The longest the harness holds a wake for a listening, in seconds: its
/// `data/bounds`' `tone-hold`, as a test holds it.
pub const HOLD: u32 = 300;

/// The signal that lets a held wake go on
/// (`atomos_hardware_harness::hold::LET_GO`).
pub const LET_GO: &str = "SIGUSR1";

/// The measure of a `suspend` record that says its kind: 1 where its wakes
/// were held for the tone, 0 where M22.400's check was not made
/// (`atomos_hardware_harness::claims::tone::PLAYED`).
pub const PLAYED: &str = "tone-played";

/// The longest a step of a listening may take: a second's recording, the
/// session's tools and the harness's judgement each take a fraction of it.
/// A step past it is a hung sound stack, the listening's fault; the five of
/// them stay well within a held wake ([`HOLD`]).
pub const LISTENED_WITHIN: Duration = Duration::from_secs(20);

/// The words of the tone, as the harness keeps them: a step a line, its
/// name, then each word after a tab.
const WORDS: &str = include_str!("../../../atomos-hardware-harness/data/tone");

/// What `wpctl inspect` writes before a node's name.
const NODE_NAME: &str = "node.name = \"";

/// The words of `step` in the harness's `data/tone`, each placeholder
/// filled from `filled` -- `("uid", "1000")` fills `{uid}`; none where the
/// file names no such step, which its tests hold never to be.
#[must_use]
pub fn words(step: &str, filled: &[(&str, &str)]) -> Vec<String> {
    WORDS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| {
            let mut fields = line.split('\t');
            (fields.next()? == step).then(|| {
                fields
                    .map(|word| {
                        filled.iter().fold(word.to_owned(), |word, (name, value)| {
                            word.replace(&format!("{{{name}}}"), value)
                        })
                    })
                    .collect()
            })
        })
        .unwrap_or_default()
}

/// `words` as the borrowed words a step runs.
fn borrowed(words: &[String]) -> Vec<&str> {
    words.iter().map(String::as_str).collect()
}

/// The person whose session plays the tone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// The account's name.
    pub name: String,
    /// Its user ID.
    pub uid: u32,
}

impl Person {
    /// The person the session's unit runs as, from what `systemctl show
    /// --property=User,UID` said of it; none where the unit runs as nobody
    /// -- it is not running, and `UID` is `[not set]` -- or as root.
    #[must_use]
    pub fn of(said: &str) -> Option<Self> {
        let value = |name: &str| {
            said.lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
                .map(str::trim)
        };
        let name = value("User").filter(|name| !name.is_empty())?;
        let uid = value("UID")?.parse().ok().filter(|uid| *uid != 0)?;
        Some(Self {
            name: name.to_owned(),
            uid,
        })
    }

    /// The words of `step` run as the person: a transient unit of the
    /// system's service manager in the person's slice and with the
    /// person's runtime directory, its output on the connection (`--pipe`)
    /// and waited for.
    #[must_use]
    pub fn piped(&self, step: &str, filled: &[(&str, &str)]) -> Vec<String> {
        let uid = self.uid.to_string();
        let mut piped = words("person", &[("uid", &uid)]);
        piped.extend(words(step, filled));
        piped
    }

    /// The tone's player as a transient unit of the person's, left to run
    /// for `lasting` at most -- a controller that is gone leaves no tone
    /// playing -- and started only where its program is (`Type=exec`).
    #[must_use]
    pub fn player(&self, lasting: Duration) -> Vec<String> {
        words(
            "player",
            &[
                ("uid", &self.uid.to_string()),
                ("seconds", &lasting.as_secs().to_string()),
            ],
        )
    }
}

/// The node name `wpctl inspect` said, `said`; none where it said none.
#[must_use]
pub fn sink(said: &str) -> Option<&str> {
    said.lines().find_map(|line| {
        let (_, name) = line.split_once(NODE_NAME)?;
        name.strip_suffix('"').filter(|name| !name.is_empty())
    })
}

/// The wake the harness's status line `status` says it holds -- 0 before
/// the first sleep; none where it holds none.
#[must_use]
pub fn awake(status: &str) -> Option<u32> {
    status
        .strip_prefix(AWAKE)?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// The status line of what `systemctl show --property=StatusText` said,
/// `said`; empty where it said none.
#[must_use]
pub fn status_text(said: &str) -> &str {
    said.lines()
        .find_map(|line| line.strip_prefix("StatusText="))
        .unwrap_or_default()
}

/// No person's session runs: the session's unit runs as nobody, or as
/// root.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no person's session runs: {unit} runs as {said:?}")]
pub struct Unattended {
    /// The session's unit.
    pub unit: &'static str,
    /// What `systemctl show` said of it, a line each after a comma.
    pub said: String,
}

/// The person whose session runs on `remote`, by the session's unit
/// ([`record::SESSION_UNIT`]); why not where none runs.
///
/// # Errors
///
/// [`Fault`] where the machine could not be asked; `Ok(Err(_))` where it
/// answered and no person's session runs.
pub fn person(remote: &Remote) -> Result<Result<Person, Unattended>, Fault> {
    let said = text(&step(
        remote,
        CONNECT,
        &[
            "systemctl",
            "show",
            "--property=User,UID",
            record::SESSION_UNIT,
        ],
        None,
        STEP,
    )?);
    Ok(Person::of(&said).ok_or_else(|| Unattended {
        unit: record::SESSION_UNIT,
        said: said.replace('\n', ", "),
    }))
}

/// The tone started playing on `remote` in `person`'s session for
/// `lasting` at most, any player a run before left taken away first.
///
/// # Errors
///
/// [`Fault`] where it did not start.
pub fn played(remote: &Remote, person: &Person, lasting: Duration) -> Result<(), Fault> {
    silenced(remote)?;
    step(
        remote,
        CONNECT,
        &borrowed(&person.player(lasting)),
        None,
        STEP,
    )
    .map(drop)
}

/// The tone's player stopped and forgotten on `remote`, where it is there.
///
/// # Errors
///
/// [`Fault`] where the machine could not be asked.
pub fn silenced(remote: &Remote) -> Result<(), Fault> {
    tolerated(remote, &borrowed(&words("silenced", &[])))?;
    tolerated(remote, &borrowed(&words("forgotten", &[])))
}

/// The words of `step` run as `person` on `remote`, their output on the
/// connection.
fn as_person(
    remote: &Remote,
    person: &Person,
    step_name: &str,
    filled: &[(&str, &str)],
) -> Result<Vec<u8>, Fault> {
    let piped = person.piped(step_name, filled);
    step(remote, CONNECT, &borrowed(&piped), None, LISTENED_WITHIN)
}

/// What a listening found to hand the harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard {
    /// A second of the default sink's monitor: the sink's name, what
    /// `wpctl get-volume` said of it, and the raw samples.
    Recorded {
        /// The default sink, by its name.
        sink: String,
        /// What `wpctl get-volume` said of it.
        volume: String,
        /// One channel of 16-bit samples at 48 kHz, little-endian.
        samples: Vec<u8>,
    },
    /// Nothing was there to record, and why.
    Unheard(String),
}

/// A second of the default sink's monitor on `remote` recorded in
/// `person`'s session; why not where the tone's player is not running, the
/// session has no default sink, or a step was refused or hung -- a sound
/// stack that hangs after a wake is the tone's failure.
///
/// # Errors
///
/// [`Fault`] where the machine did not answer, or is not the machine.
pub fn heard(remote: &Remote, person: &Person) -> Result<Heard, Fault> {
    match recorded(remote, person) {
        Err(fault @ (Fault::Unreachable { .. } | Fault::HostKey { .. })) => Err(fault),
        Err(fault) => Ok(Heard::Unheard(atomos_error::said(&fault))),
        Ok(heard) => Ok(heard),
    }
}

/// [`heard`]'s steps, each fault said.
fn recorded(remote: &Remote, person: &Person) -> Result<Heard, Fault> {
    let player = text(&step(
        remote,
        CONNECT,
        &borrowed(&words("playing", &[])),
        None,
        LISTENED_WITHIN,
    )?);
    if !player.lines().any(|line| line == "ActiveState=active") {
        return Ok(Heard::Unheard(format!(
            "the tone's player is not running: {}",
            player.replace('\n', ", ")
        )));
    }
    let inspected = text(&as_person(remote, person, "inspect", &[])?);
    let Some(name) = sink(&inspected).map(str::to_owned) else {
        return Ok(Heard::Unheard(format!(
            "the session has no default sink: wpctl said {inspected:?}"
        )));
    };
    let samples = as_person(remote, person, "record", &[("sink", &name)])?;
    let volume = text(&as_person(remote, person, "volume", &[])?);
    Ok(Heard::Recorded {
        sink: name,
        volume,
        samples,
    })
}

/// One listening on `remote` in `person`'s session ([`heard`]), judged by
/// the harness there ([`judged`]) and, for wake `wake` of a held
/// `suspend`, handed over to it: the status the harness ended with and its
/// `tone` record.
///
/// # Errors
///
/// [`Fault`] where the machine did not answer, the harness could not be
/// asked or said no record.
pub fn listened(
    remote: &Remote,
    person: &Person,
    wake: Option<u32>,
) -> Result<(i32, Record), Fault> {
    let heard = heard(remote, person)?;
    judged(remote, wake, heard)
}

/// The harness on `remote` asked to judge what was `heard` -- and, for
/// wake `wake` of a held `suspend`, to hand its record over to it: the
/// status the harness ended with, and its record, held or failed, the
/// status that record's.
///
/// # Errors
///
/// [`Fault`] where it could not be asked, said no record, or ended with
/// another status than its record ends with.
pub fn judged(remote: &Remote, wake: Option<u32>, heard: Heard) -> Result<(i32, Record), Fault> {
    let mut options: Vec<String> =
        wake.map_or_default(|wake| vec!["--wake".to_owned(), wake.to_string()]);
    let samples = match heard {
        Heard::Recorded {
            sink,
            volume,
            samples,
        } => {
            options.extend(["--sink".to_owned(), sink, "--volume".to_owned(), volume]);
            samples
        }
        Heard::Unheard(why) => {
            options.extend(["--unheard".to_owned(), why]);
            Vec::new()
        }
    };
    let mut words = vec![PROGRAM, CLAIM];
    words.extend(options.iter().map(String::as_str));
    let said = remote
        .ssh(CONNECT, &words)
        .input(samples)
        .output(LISTENED_WITHIN)?;
    // The harness ends 1 for a tone that did not play on: its record says
    // why, and is the answer as much as one that held.
    let status = said.exit.status();
    if !matches!(status, 0 | 1) {
        return Err(refusal(remote, &command(&words), &said));
    }
    let record = record::read(&String::from_utf8_lossy(&said.output)).map_err(|source| {
        Fault::Unrecorded {
            claim: CLAIM.to_owned(),
            status,
            errors: text(&said.errors),
            source,
        }
    })?;
    if status != i32::from(record.verdict.harness_status()) {
        return Err(refusal(remote, &command(&words), &said));
    }
    Ok((status, record))
}

/// The tone's record where it was not asked: unmet, `why` -- no person's
/// session runs.
#[must_use]
pub fn unasked(why: String) -> Record {
    Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict: Verdict::Unmet,
        measures: Vec::new(),
        evidence: vec![why],
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{HOLD, LISTENED_WITHIN, Person, Verdict, awake, sink, status_text, unasked, words};

    fn ada() -> Person {
        Person {
            name: "ada".to_owned(),
            uid: 1000,
        }
    }

    #[test]
    fn the_person_is_who_the_session_s_unit_runs_as() {
        assert_eq!(Person::of("User=ada\nUID=1000\n"), Some(ada()));
        assert_eq!(Person::of("UID=1000\nUser=ada"), Some(ada()));
        for nobody in [
            "User=ada\nUID=[not set]\n",
            "User=\nUID=1000\n",
            "User=root\nUID=0\n",
            "UID=1000\n",
            "",
        ] {
            assert_eq!(Person::of(nobody), None, "{nobody:?}");
        }
    }

    /// Every step the driver runs is in the harness's `data/tone`, which
    /// the QEMU claim runs first.
    #[test]
    fn every_step_the_driver_runs_is_the_harness_s() {
        for step in [
            "person",
            "player",
            "playing",
            "silenced",
            "forgotten",
            "inspect",
            "record",
            "volume",
        ] {
            assert!(!words(step, &[]).is_empty(), "{step} is in data/tone");
        }
        assert_eq!(words("sleep", &[]), Vec::<String>::new());
    }

    #[test]
    fn the_person_s_programs_are_units_of_the_system_s_manager_in_the_person_s_slice() {
        assert_eq!(
            ada().piped("volume", &[]),
            [
                "systemd-run",
                "--quiet",
                "--pipe",
                "--wait",
                "--collect",
                "--uid=1000",
                "--slice=user-1000.slice",
                "--setenv=XDG_RUNTIME_DIR=/run/user/1000",
                "--",
                "wpctl",
                "get-volume",
                "@DEFAULT_AUDIO_SINK@"
            ]
        );
        let player = ada().player(Duration::from_secs(HOLD.into()));
        assert_eq!(
            player[..10],
            [
                "systemd-run",
                "--quiet",
                "--collect",
                "--unit=atomos-hardware-harness-tone",
                "--property=Type=exec",
                "--property=RuntimeMaxSec=300",
                "--uid=1000",
                "--slice=user-1000.slice",
                "--setenv=XDG_RUNTIME_DIR=/run/user/1000",
                "--",
            ]
        );
        assert_eq!(
            player[10..].join(" "),
            "speaker-test --device=pipewire --channels=1 --rate=48000 --format=S16_LE \
             --test=sine --frequency=1000 --scale=50 --nloops=0"
        );
        // The monitor of the sink named, never a microphone: a capture
        // stream of the sink, `stream.capture.sink`.
        let recorded = ada()
            .piped(
                "record",
                &[("sink", "alsa_output.pci-0000_00_1f.3.analog-stereo")],
            )
            .join(" ");
        assert!(
            recorded.ends_with(
                "-- timeout --kill-after=1 --signal=INT --preserve-status 1 pw-record --target \
                 alsa_output.pci-0000_00_1f.3.analog-stereo --properties { stream.capture.sink = \
                 true } --rate 48000 --channels 1 --format s16 --raw -"
            ),
            "{recorded}"
        );
    }

    #[test]
    fn the_default_sink_is_the_node_wpctl_names() {
        let inspected = "id 52, type PipeWire:Interface:Node\n    alsa.card = \"0\"\n  * \
                         media.class = \"Audio/Sink\"\n  * node.description = \"Speaker\"\n  * \
                         node.name = \"alsa_output.pci-0000_00_1f.3-platform-skl_hda_dsp_generic.\
                         HiFi__Speaker__sink\"\n    node.nick = \"Speaker\"\n";
        assert_eq!(
            sink(inspected),
            Some("alsa_output.pci-0000_00_1f.3-platform-skl_hda_dsp_generic.HiFi__Speaker__sink")
        );
        assert_eq!(sink("Translate ID error: '@DEFAULT_AUDIO_SINK@'"), None);
        assert_eq!(sink("  * node.name = \"\"\n"), None);
    }

    #[test]
    fn a_held_wake_is_read_from_the_unit_s_status_line() {
        let said = "ActiveState=active\nSubState=running\nExecMainStatus=0\nStatusText=held \
                    for the tone at wake 12 of 200\n";
        assert_eq!(status_text(said), "held for the tone at wake 12 of 200");
        assert_eq!(awake(status_text(said)), Some(12));
        assert_eq!(awake("held for the tone at wake 0 of 200"), Some(0));
        assert_eq!(awake("going on after wake 12 of 200"), None);
        assert_eq!(awake("held for the tone at wake x of 2"), None);
        // A status line cut short after its words names no wake.
        assert_eq!(awake("held for the tone at wake "), None);
        assert_eq!(status_text("ActiveState=active\n"), "");
        assert_eq!(awake(""), None);
    }

    /// The hold's bound is the harness's, as its `data/bounds` says.
    #[test]
    fn the_hold_is_the_harness_s_bound() {
        let bound = include_str!("../../../atomos-hardware-harness/data/bounds")
            .lines()
            .find_map(|line| line.strip_prefix("tone-hold\t"))
            .and_then(|value| value.parse::<u32>().ok());
        assert_eq!(bound, Some(HOLD));
        // The words of the harness's status line and its signal, as its
        // own tests hold them (`hold`, `tests/program.rs`).
        assert_eq!(super::AWAKE, "held for the tone at wake ");
        assert_eq!(super::LET_GO, "SIGUSR1");
        // A listening's five steps -- the player's look, the sink, the
        // recording, the volume and the judgement -- each at its longest,
        // fit in a hold.
        assert!(LISTENED_WITHIN.saturating_mul(5) < Duration::from_secs(HOLD.into()));
    }

    #[test]
    fn a_tone_not_asked_is_unmet_with_its_reason() {
        let record = unasked("no person's session runs".to_owned());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(record.claim, "tone");
        assert_eq!(record.evidence, ["no person's session runs"]);
    }
}

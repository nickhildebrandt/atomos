// SPDX-License-Identifier: Apache-2.0

//! The program's parts, and which of them runs: its first argument says
//! (decision 0067). What each says goes to the journal, a line with its
//! priority on standard error (§5d rule 27); what the fetcher fetches goes
//! to its standard output, the socket, and what a device is linked by to
//! udev's.
//!
//! | Started as | By | It |
//! | --- | --- | --- |
//! | `atomos-update free <slot>` | the writer's instance for `<slot>`, as its first `ExecCondition=` -- the timer's unit asks systemd for both | exits 0 where `<slot>` is the free slot, 1 where it is the one the machine runs from, or none -- systemd then starts nothing -- and 255 where the machine runs from no slot |
//! | `atomos-update newer` | the writer's instance, as its second `ExecCondition=` | exits 0 where a newer version is signed for the machine; 1 where there is none, where the version that runs is on trial, where the newest one's writing failed and it waits to be tried again, where it is written already and another version was started over it, where the update address could not be reached or handed a file over in part -- a warning, tried again at the timer's next pass -- or where the manifest is past its day, a warning too; and 255 where the manifest is refused otherwise |
//! | `atomos-update write <slot>` | the writer's instance | writes it into `<slot>`, which has to be the free one, 0; 1 where nothing was written |
//! | `atomos-update fetch` | the fetcher's unit, once for each question | reads the question on its standard input, fetches the file onto its standard output; 1 where it could not |
//! | `atomos-update slot-of <device>` | udev, for each disk and partition the machine could start from | says `ATOMOS_SLOT=<link>` where the device is one of the slots' partitions of the disk the machine started from ([`Machine::linked`]), nothing for any other; 0 always |

use std::ffi::OsString;
use std::io::{BufRead, Read as _, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_journal::Priority;
use atomos_vault::administrator::Day;

use crate::fetch::{self, Request};
use crate::machine::{Machine, SlotName};
use crate::source::{self, Fetcher};
use crate::written::{self, Newest};

/// What a run is given beside its arguments: on a machine, its root, the
/// HTTPS client, today and how long the fetcher may be silent; in a test,
/// what the test stands in for.
#[derive(Debug, Clone)]
pub struct Context {
    /// The machine's root: `/`.
    pub root: PathBuf,
    /// What the fetcher asks with.
    pub agent: ureq::Agent,
    /// The day a signature is judged on.
    pub today: Day,
    /// How long the writer waits on a fetcher that says nothing.
    pub idle: Duration,
}

/// The program's run with `arguments`, its first the name it was started
/// under, on the machine whose root is `root`: its exit status.
pub fn run(arguments: impl IntoIterator<Item = OsString>, root: &Path) -> u8 {
    let context = Context {
        root: root.to_path_buf(),
        agent: fetch::agent(),
        today: Day::of(std::time::SystemTime::now()),
        idle: source::IDLE,
    };
    run_with(
        arguments,
        &context,
        &mut std::io::stdin().lock(),
        &mut std::io::stdout().lock(),
    )
}

/// [`run`], given its context, its standard input and its standard output.
pub fn run_with(
    arguments: impl IntoIterator<Item = OsString>,
    context: &Context,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> u8 {
    let rest: Vec<OsString> = arguments.into_iter().skip(1).collect();
    let machine = Machine::under(&context.root);
    let fetcher = Fetcher::at(&context.root.join(source::SOCKET), context.idle);
    match rest
        .iter()
        .map(|argument| argument.to_str())
        .collect::<Vec<_>>()[..]
    {
        [Some("free"), Some(slot)] => free(&machine, slot),
        [Some("newer")] => newer(&machine, &fetcher, context.today),
        [Some("write"), Some(slot)] => write(&machine, &fetcher, context.today, slot),
        [Some("fetch")] => fetched(&machine, &context.agent, input, output),
        [Some("slot-of"), Some(device)] => slot_of(&machine, device, output),
        _ => {
            say(
                Priority::Error,
                format_args!(
                    "asked {rest:?}: atomos-update is started as `free <slot>`, `newer`, \
                     `write <slot>` or `fetch` by its units, and as `slot-of <device>` by udev"
                ),
            );
            2
        }
    }
}

/// Says `text` to the journal at `priority`, on standard error, which
/// journald reads: the one place the program writes a line (§5d rule 27).
fn say(priority: Priority, text: impl std::fmt::Display) {
    eprintln!("{priority}atomos-update: {text}");
}

/// `free <slot>`: whether `slot` is the free slot -- the condition systemd
/// starts the writer's instance for it on, so that of the two instances the
/// timer's unit asks for, the free slot's alone runs.
fn free(machine: &Machine, slot: &str) -> u8 {
    let free = match machine.free_slot() {
        Ok(free) => free,
        Err(error) => {
            say(Priority::Error, atomos_journal::said(&error));
            return 255;
        }
    };
    if SlotName::read(slot) == Some(free) {
        return 0;
    }
    say(
        Priority::Info,
        format_args!(
            "slot {slot:?} is not the free one, {free}: its writer writes nothing, and the \
             slot the machine runs from is never written"
        ),
    );
    1
}

/// `newer`: whether a newer version is signed for the machine.
fn newer(machine: &Machine, fetcher: &Fetcher, today: Day) -> u8 {
    match written::newest(machine, fetcher, today) {
        Ok(Newest::Newer { manifest, signer }) => {
            say(
                Priority::Notice,
                format_args!(
                    "{} is newer than the version that runs, signed by {signer}: it is written \
                     into the free slot",
                    manifest.version
                ),
            );
            0
        }
        Ok(Newest::Running { version }) => {
            say(
                Priority::Info,
                format_args!("nothing newer than {version}, which runs"),
            );
            1
        }
        Ok(Newest::Failed { version }) => {
            say(
                Priority::Warning,
                format_args!(
                    "{version} is the newest version, and it did not start here three times, or \
                     its bytes were not what it was signed as: it is not tried again, and the \
                     machine stays on the version that runs"
                ),
            );
            1
        }
        Ok(Newest::Passed {
            version,
            running,
            tried: true,
        }) => {
            say(
                Priority::Notice,
                format_args!(
                    "{version} is written and in place, was started, and {running} was started \
                     after it -- a choice at the boot menu: it is not written again, nor the \
                     machine started again for it"
                ),
            );
            1
        }
        Ok(Newest::Passed {
            version,
            running,
            tried: false,
        }) => {
            say(
                Priority::Warning,
                format_args!(
                    "{version} is written and in place, and was never started: the machine was \
                     not started again after it was written, or the boot loader started \
                     {running} instead -- a choice at its menu: it is not written again, nor the \
                     machine started again for it"
                ),
            );
            1
        }
        Ok(Newest::Waiting { version, until }) => {
            say(
                Priority::Notice,
                format_args!(
                    "{version} is the newest version, and writing it failed for what was no \
                     fault of its: it is tried again on {until}"
                ),
            );
            1
        }
        // The version that runs on trial: written once it is marked good.
        Err(error @ written::Error::OnTrial { .. }) => {
            say(Priority::Info, atomos_journal::said(&error));
            1
        }
        // Nothing wrong on the machine: the address unreachable for now, or
        // offering nothing signed for a month. Said, and the unit not
        // failed for it.
        Err(
            error @ (written::Error::Asked { .. }
            | written::Error::Refused(crate::judged::Refusal::Expired { .. })),
        ) => {
            say(Priority::Warning, atomos_journal::said(&error));
            1
        }
        Err(error) => {
            say(Priority::Error, atomos_journal::said(&error));
            255
        }
    }
}

/// `write <slot>`: the newest version written into `slot`, the free one.
fn write(machine: &Machine, fetcher: &Fetcher, today: Day, slot: &str) -> u8 {
    let Some(slot) = SlotName::read(slot) else {
        say(
            Priority::Error,
            format_args!("asked to write into {slot:?}, which is no slot: nothing is written"),
        );
        return 1;
    };
    match written::written(machine, fetcher, today, slot) {
        Ok(written) => {
            for untidy in &written.untidy {
                say(Priority::Warning, untidy);
            }
            say(
                Priority::Notice,
                format_args!(
                    "{}, signed by {}, is written into {} and {}: the machine starts it next, and \
                     keeps it once it starts with no unit failed",
                    written.version,
                    written.signer,
                    written.system.display(),
                    written.uki.display()
                ),
            );
            0
        }
        Err(error) => {
            say(Priority::Error, atomos_journal::said(&error));
            1
        }
    }
}

/// `fetch`: the file the writer asks for on `input`, fetched with `agent`
/// onto `output`.
fn fetched(
    machine: &Machine,
    agent: &ureq::Agent,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> u8 {
    let mut asked = || -> Result<(String, u64), fetch::Error> {
        let settings = machine.settings()?;
        let mut line = String::new();
        input
            .take(256)
            .read_line(&mut line)
            .map_err(fetch::Error::Asked)?;
        let request = Request::read(&line)?;
        let copied = fetch::fetched(agent, &settings, &request, output)?;
        Ok((settings.url(&request.file()), copied))
    };
    match asked() {
        Ok((url, copied)) => {
            say(
                Priority::Info,
                format_args!("{url}: {copied} bytes handed on"),
            );
            0
        }
        Err(error) => {
            say(Priority::Error, atomos_journal::said(&error));
            1
        }
    }
}

/// `slot-of <device>`: what udev links the device the kernel names `device`
/// by, said on `output` as udev imports it -- nothing for a device that is
/// neither the disk the machine started from nor one of its slots'.
fn slot_of(machine: &Machine, device: &str, output: &mut dyn Write) -> u8 {
    match machine.linked(device) {
        Ok(Some(link)) => {
            if let Err(error) = writeln!(output, "ATOMOS_SLOT={link}") {
                say(
                    Priority::Error,
                    format_args!("saying {device}'s link: {error}"),
                );
            }
        }
        Ok(None) => {}
        Err(error) => say(Priority::Info, atomos_journal::said(&error)),
    }
    0
}

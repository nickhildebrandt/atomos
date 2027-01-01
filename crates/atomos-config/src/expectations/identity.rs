// SPDX-License-Identifier: Apache-2.0

//! What every machine claims of its identity: the ID it runs with, its
//! system's statement (`os-release`), its name and description, and the
//! greeting of an SSH login -- claims of no one block's, read from the
//! machine's own fields.

use atomos_test_world::answer::Outcome;

use super::{Breaker, Check, Expectation, Level, Origin, ssh};
use crate::schema::Config;

/// That the machine runs with the ID `atomos-init` kept on the ESP it booted
/// from (Q-149).
pub(super) fn machine_id(config: &Config) -> Expectation {
    Expectation {
        breaker: Breaker::OfItsKind,
        id: "boot:machine_id_kept".to_owned(),
        // What the machine's own init did, read back from the running machine.
        level: Level::Three,
        origin: Origin::placed("target", &config.target),
        check: Check::MachineIdKept,
    }
}

/// What breaks the system's statement on a running machine: an
/// `os-release` naming Debian bound over its own -- where every reader looks
/// first -- and `systemd-hostnamed`, which keeps what it read, stopped, so
/// that the next question starts it again on the file bound.
const UNNAMED: &str = "printf 'NAME=\"Debian GNU/Linux\"\\nID=debian\\nVERSION_ID=\"13\"\\n\
                       PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\\n' \
                       > /run/atomos-broken-os-release \
                       && mount --bind /run/atomos-broken-os-release /etc/os-release \
                       && systemctl stop systemd-hostnamed.service";

/// What mends [`UNNAMED`].
const NAMED_AGAIN: &str = "umount /etc/os-release && rm -f /run/atomos-broken-os-release \
                           && systemctl stop systemd-hostnamed.service";

/// What an SSH login is greeted with (`motd(5)`), which the identity module
/// writes and a copy may replace.
const GREETING: &str = "/etc/motd";

/// What breaks the greeting on a running machine: the text it replaced --
/// Debian's, which every login opened with before roadmap M18.55 -- bound
/// over it.
const UNGREETED: &str = "printf 'The programs included with the Debian GNU/Linux system are \
                         free software;\\n' > /run/atomos-broken-motd \
                         && mount --bind /run/atomos-broken-motd /etc/motd";

/// What mends [`UNGREETED`].
const GREETED_AGAIN: &str = "umount /etc/motd && rm -f /run/atomos-broken-motd";

/// Whether the project greets a login with a text of its own: a copy that
/// replaces atomos's greeting, `/etc/motd`, saying so (roadmap M18.55,
/// Q-099). The claims of the greeting are then not made, and the build
/// adds no line to the copy (`atomos_engine::deliver::greeted`).
#[must_use]
pub fn greets_with_its_own(config: &Config) -> bool {
    config
        .files
        .iter()
        .any(|file| file.to.value == GREETING && file.replaces_atomos())
}

/// The command that holds the greeting's last line to the image's
/// `os-release` (roadmap M18.55): `greeting`'s lines are the machine's,
/// and below them the system's line names the version `IMAGE_VERSION`
/// says ([`crate::os_release::system_line`]) -- the shell's variable, as
/// `os-release` sets it, written where the version stands. It says what
/// it found where they differ.
fn greeting_versioned(greeting: &str) -> String {
    let line = crate::os_release::system_line(greeting, "$IMAGE_VERSION");
    let line = line.trim_end_matches('\n');
    format!(
        "{{ . /usr/lib/os-release && [ -n \"$IMAGE_VERSION\" ]; }} || \
         {{ echo '/usr/lib/os-release names no IMAGE_VERSION'; exit 1; }}; \
         grep -Fqx -- \"{line}\" {GREETING} || \
         {{ echo \"{GREETING} holds no line '{line}':\"; cat {GREETING}; exit 1; }}"
    )
}

/// What breaks the greeting's version on a running machine: the release
/// of atomos put back where the image's version stands -- what the line
/// said before the build wrote it -- in a copy bound over the greeting.
fn unversioned_greeting() -> String {
    format!(
        "sed 's/^\\( *{label}: {name} \\).*/\\1{version}/' {GREETING} > /run/atomos-broken-motd \
         && mount --bind /run/atomos-broken-motd {GREETING}",
        label = crate::os_release::SYSTEM,
        name = crate::os_release::NAME,
        version = crate::os_release::VERSION,
    )
}

/// The system's statement as a shell reads it, `os-release(5)`'s own way
/// for one: sourced in a shell of its own, which fails on a line it cannot
/// read, and its three fields said.
const STATED: &str = ". /etc/os-release && printf 'NAME=%s ID=%s VERSION_ID=%s\\n' \
                      \"$NAME\" \"$ID\" \"$VERSION_ID\"";

/// The claims of the greeting of a login (roadmap M18.55), of `origin`:
/// what a login shows, and the version its last line names.
fn greeted(config: &Config, origin: &Origin) -> Vec<Expectation> {
    let mut out = Vec::new();
    // What an SSH login is greeted with, asked as a person logs in -- on a
    // terminal, as the first account with a key the build made it, from the
    // first network SSH answers on -- where no copy replaces the greeting
    // (roadmap M18.55). A machine nobody logs in to that way is greeted by
    // nobody the test could stand for.
    let greeting = crate::os_release::greeting(
        &config.name.value.to_string(),
        config
            .description
            .as_ref()
            .map(|description| description.value.as_str()),
    );
    let replaced = greets_with_its_own(config);
    if let (false, Some((network, account))) = (replaced, ssh::first_login(config)) {
        out.push(Expectation {
            breaker: Breaker::Commands {
                breaks: UNGREETED.to_owned(),
                mends: GREETED_AGAIN.to_owned(),
                outcome: Outcome::Otherwise,
            },
            id: "identity:greeting".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::Greets {
                network,
                account,
                greeting: greeting.clone(),
            },
        });
    }
    // And the greeting's last line says the system as the image's own
    // `os-release` does, the version the build stamped there: the file
    // read against the file, on the machine, whoever logs in to it.
    if !replaced {
        out.push(Expectation {
            breaker: Breaker::Commands {
                breaks: unversioned_greeting(),
                mends: GREETED_AGAIN.to_owned(),
                outcome: Outcome::Otherwise,
            },
            id: "identity:greeting_version".to_owned(),
            level: Level::Two,
            origin: origin.clone(),
            check: Check::CommandSucceeds {
                argv: ["sh", "-c", &greeting_versioned(&greeting)]
                    .map(str::to_owned)
                    .to_vec(),
            },
        });
    }
    out
}

/// `name` and `description` reach the machine, and the system names itself
/// atomos with the release of atomos that built it (M24.56): in
/// `os-release`, which every tool reads, in `hostnamectl`, and in what an
/// SSH login is greeted with (M18.55) -- and `/etc/os-release` is the
/// image's link to it, so that what every tool reads is what the signed
/// image says, the version among it, which the build stamps there and
/// nothing writes at start (decision 0078).
pub(super) fn derive_identity(config: &Config) -> Vec<Expectation> {
    let pretty = crate::os_release::pretty_name(crate::os_release::VERSION);
    let name = Origin::placed("name", &config.name);
    let unnamed = || Breaker::Commands {
        breaks: UNNAMED.to_owned(),
        mends: NAMED_AGAIN.to_owned(),
        outcome: Outcome::Otherwise,
    };
    let mut out = vec![
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "identity:image_id".to_owned(),
            // The file the module wrote, read back: the image's own name,
            // which only this file says.
            level: Level::One,
            origin: name.clone(),
            check: Check::FileContains {
                path: "/usr/lib/os-release".to_owned(),
                needle: format!("IMAGE_ID={}", config.name.value),
            },
        },
        // What the running machine says it is, read as a shell reads it:
        // the image's own file, through its link.
        Expectation {
            breaker: unnamed(),
            id: "identity:named".to_owned(),
            level: Level::Two,
            origin: name.clone(),
            check: Check::CommandOutputContains {
                argv: ["sh", "-c", STATED].map(str::to_owned).to_vec(),
                needle: format!(
                    "NAME={0} ID={0} VERSION_ID={1}",
                    crate::os_release::NAME,
                    crate::os_release::VERSION
                ),
            },
        },
        // What systemd says the operating system is, asked over the bus as
        // every tool that shows it asks: `PRETTY_NAME`, as hostnamed read it.
        Expectation {
            breaker: unnamed(),
            id: "identity:hostnamectl".to_owned(),
            level: Level::Three,
            origin: name.clone(),
            check: Check::CommandOutputContains {
                argv: vec!["hostnamectl".to_owned()],
                needle: format!("Operating System: {pretty}"),
            },
        },
    ];

    out.extend(greeted(config, &name));

    if let Some(description) = &config.description {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: "identity:pretty_hostname".to_owned(),
            level: Level::One,
            origin: Origin::placed("description", description),
            check: Check::FileContains {
                path: "/etc/machine-info".to_owned(),
                needle: format!(
                    "PRETTY_HOSTNAME={}",
                    atomos_composition::key_value_quoted(&description.value)
                ),
            },
        });
    }
    out.push(Expectation {
        breaker: Breaker::OfItsKind,
        id: "identity:os_release".to_owned(),
        // The link, read back from the running machine.
        level: Level::One,
        origin: Origin::placed("name", &config.name),
        check: Check::SymlinkTargetEndsWith {
            path: "/etc/os-release".to_owned(),
            suffix: "usr/lib/os-release".to_owned(),
        },
    });
    out
}

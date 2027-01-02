// SPDX-License-Identifier: Apache-2.0

//! The machine's consoles, and what each carries: no text login on any of
//! them -- a virtual terminal, the serial line of a virtual machine or a
//! server, a hypervisor's console -- on any image; what stays there is the
//! kernel's and PID 1's messages, the vault's passphrase prompt, and what a
//! machine says when it does not come up. A machine is administered by SSH
//! (the owner, 2026-12-26 17:15, D-20261226-1715).
//!
//! Each way systemd 257 starts a login on a console is closed by the one
//! facility systemd gives for it:
//!
//! - the login on the first virtual terminal, which Debian's script enables
//!   (`systemctl enable getty@tty1.service || true` in its `postinst`): its
//!   unit is not unpacked, so the script's `systemctl` finds none to enable,
//!   which the script lets pass, and no link is made;
//! - the serial line's, a hypervisor console's and a container's, which
//!   `systemd-getty-generator` starts from `console=`, from the credentials
//!   `getty.ttys.serial` and `getty.ttys.container` and in a container
//!   (`src/getty-generator/getty-generator.c`, `run()` and its table of
//!   credentials, at v257.13): masked, as systemd.generator(7) disables a
//!   generator ([`super::MASKED_GENERATORS`]);
//! - logind's, on every virtual terminal a person switches to and on the
//!   one it reserves (`NAutoVTs=` and `ReserveVT=`, both 6 by default,
//!   `src/login/logind-core.c:37-38`; `manager_spawn_autovt()` starts
//!   `autovt@ttyN.service` for neither once both are 0,
//!   `logind-core.c:560-562`, and no terminal is allocated ahead,
//!   `src/login/logind-seat.c:186`): [`CONSOLES_LOGIND_SAYS`];
//! - and the units themselves -- `getty@.service`, its alias
//!   `autovt@.service`, `serial-getty@.service`, `console-getty.service`,
//!   `container-getty@.service` and `getty-static.service` -- are not
//!   unpacked: nothing else needs them (the apt module's dpkg settings);
//!   nor is the target they are ordered before, `getty.target` ("Login
//!   Prompts", which a boot would announce reached), with `getty-pre.target`,
//!   the link that pulls it in and its directory of wants: in systemd 257's
//!   units only the logins name it, and a target nothing reaches would say
//!   a login was there ([`LOGIN_PROMPTS`]).
//!
//! Nor are systemd's two other units that would hold a console and that no
//! atomos machine runs: `systemd-firstboot`, which would ask for root's
//! password were its condition ever met, and `systemd-storagetm`,
//! which exports every disk over NVMe-TCP without authentication once
//! anything reaches its target -- left out with their programs.
//!
//! What is left on a console is one declared set, [`CONSOLES`], and the
//! sessions the unit builder writes, exactly [`CONSOLE_SESSIONS`] --
//! systemd opens such a session through PAM without asking anything
//! (`PAMName=` runs no authentication). The build holds
//! every image to it (`atomos_engine::audit`): each unit that holds a
//! terminal is one of them, running what it is declared to run, and each of
//! systemd's own that every image has is there.

use super::super::{AddedUnit, Argv, Section};
use super::{Breaker, Check, Expectation, Level, Origin, Outcome};

/// systemd's target of the logins on a console, "Login Prompts", which no
/// image carries: no login on a console is there to reach it
/// (D-20261226-1715; roadmap M4.235).
pub const LOGIN_PROMPTS: &str = "getty.target";

/// The keyring's password agent on the serial line, systemd's own program
/// run by a unit of the keyring's where a person opens the vault by a
/// passphrase: the name of its program and unit.
pub const SERIAL_PASSWORD_AGENT: &str = "atomos-ask-password-serial";

/// What [`SERIAL_PASSWORD_AGENT`] runs: systemd's password agent on the
/// first serial line, answering the questions there are and ending
/// (`--query`), started while a question is there.
pub const SERIAL_PASSWORD_AGENT_RUNS: &[&str] = &[
    "/usr/bin/systemd-tty-ask-password-agent",
    "--query",
    "--console=/dev/ttyS0",
];

/// Where logind reads that it starts no login on a virtual terminal.
pub const CONSOLES_LOGIND: &str = "/etc/systemd/logind.conf.d/atomos-consoles.conf";

/// What [`CONSOLES_LOGIND`] says (logind.conf(5)): no virtual terminal is
/// given a login when a person switches to it, and none is reserved for
/// one.
pub const CONSOLES_LOGIND_SAYS: &str = "[Login]\nNAutoVTs=0\nReserveVT=0\n";

/// What a login session on a console is for: the kind of each of
/// [`CONSOLE_SESSIONS`], which the image's audit holds it to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    /// A kiosk's, on the console or as its compositor
    /// (`atomos_config::schema::kiosk::UNIT`).
    Kiosk,
    /// A person's session of the desktop, each person's an instance of one
    /// template's.
    Desktop,
    /// The login screen's compositor's (roadmap M22.366), which logs nobody
    /// in: held to [`GREETER_SESSION_CLASS`], [`GREETER_SESSION_RUNS`], an
    /// account of its own without a shell and a PAM service that
    /// authenticates nobody -- the login daemon alone authenticates.
    Greeter,
}

/// A unit the unit builder writes a login session on a console for, and
/// its kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleSession {
    /// The unit, as systemd names it: a template's name,
    /// `<stem>@.service`, for each of its instances ([`console_session`]).
    pub unit: &'static str,
    /// What it is for.
    pub kind: SessionKind,
}

/// The units the unit builder writes a login session on a console for, and
/// no other, each with its kind. systemd opens each through PAM without
/// asking anything. The builder refuses a session for any other unit, and
/// the image's audit lets exactly these hold a virtual terminal as a
/// session -- a unit of another name shaped like one is refused -- and
/// holds the login screen's to what makes it log nobody in.
pub const CONSOLE_SESSIONS: &[ConsoleSession] = &[
    ConsoleSession {
        unit: "atomos-kiosk.service",
        kind: SessionKind::Kiosk,
    },
    ConsoleSession {
        unit: "atomos-desktop@.service",
        kind: SessionKind::Desktop,
    },
    ConsoleSession {
        unit: super::GREETER_SESSION_UNIT,
        kind: SessionKind::Greeter,
    },
];

/// The one of [`CONSOLE_SESSIONS`] named `unit`, or whose template `unit`
/// is an instance of ([`template_of`]), if it is one.
#[must_use]
pub fn console_session(unit: &str) -> Option<&'static ConsoleSession> {
    let template = template_of(unit);
    CONSOLE_SESSIONS
        .iter()
        .find(|session| session.unit == unit || template.as_deref() == Some(session.unit))
}

/// The one of [`CONSOLES`] named `unit`, or whose template `unit` is an
/// instance of ([`template_of`]), if it is one.
#[must_use]
pub fn console(unit: &str) -> Option<&'static Console> {
    let template = template_of(unit);
    CONSOLES
        .iter()
        .find(|console| console.unit == unit || template.as_deref() == Some(console.unit))
}

/// The template `unit` is an instance of, as systemd.unit(5) names it:
/// `<stem>@.<type>` of `<stem>@<instance>.<type>`, its instance not empty;
/// `None` for a unit that is no instance.
#[must_use]
pub fn template_of(unit: &str) -> Option<String> {
    let (stem, rest) = unit.split_once('@')?;
    let (instance, kind) = rest.rsplit_once('.')?;
    (!stem.is_empty() && !instance.is_empty() && !kind.is_empty())
        .then(|| format!("{stem}@.{kind}"))
}

/// The unit that holds the console of the compositor's session `session`,
/// named without its type (decision 0293, rule 2): `<session>-console`,
/// and for an instance of a template, `<stem>@<instance>`, the same
/// instance of the holders' own template, `<stem>-console@<instance>` --
/// a name of the session's template would be one of its instances. The
/// one writer of the name, which the unit builder lays the holder by and
/// the image's audit finds it by.
#[must_use]
pub fn holder_of(session: &str) -> String {
    match session.split_once('@') {
        Some((stem, instance)) => format!("{stem}-console@{instance}"),
        None => format!("{session}-console"),
    }
}

/// The login session class (`XDG_SESSION_CLASS=`, `pam_systemd(8)`) the
/// login screen's session is of: logind's greeter class, which no person's
/// account is.
pub const GREETER_SESSION_CLASS: &str = "greeter";

/// What the login screen's session runs, and nothing else: the compositor,
/// serving the login screen's unit alone (`--greeter`); the login screen
/// itself is a unit of the system manager's bound to it.
pub const GREETER_SESSION_RUNS: &[&str] = &["/usr/lib/atomos/atomos-compositor", "--greeter"];

/// A unit of an image that holds a terminal -- its input, its output, or
/// the console its own program opens -- and what it carries there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Console {
    /// The unit, as systemd names it.
    pub unit: &'static str,
    /// What a person at the console sees of it.
    pub carries: &'static str,
    /// What it runs: its `ExecStart=`'s words, as systemd reads them once
    /// every drop-in over it is read -- so that what it carries is what the
    /// image's unit starts, not only a name.
    pub runs: &'static [&'static str],
    /// Whether every image has it: systemd's own, which comes with every
    /// image, rather than a unit a module writes where its configuration
    /// asks for it.
    pub every_image: bool,
}

/// What the holder of a compositor's session's console runs (decision
/// 0293, rule 2): `atomos-init`, holding the console as the controlling
/// terminal of a session of its own for as long as the session lives, and
/// nothing else on it.
pub const CONSOLE_HOLDER_RUNS: &[&str] = &[atomos_programs::INIT.path, "hold-the-console"];

/// What the holder of the login screen's console runs: as
/// [`CONSOLE_HOLDER_RUNS`], and the console brought to the front once it
/// is held -- the login screen starts while another session's console is
/// still in front, the one the machine opened as it started and that
/// failed for good (D-20270102-0530-24), and nothing else switches to it
/// (decision 0269).
pub const GREETER_HOLDER_RUNS: &[&str] = &[atomos_programs::INIT.path, "hold-the-console-in-front"];

/// What emergency mode runs in place of systemd's `systemd-sulogin-shell`,
/// whose words invite a login no console has and whose `sulogin` opens
/// none (D-20261226-1715): `atomos-init`, which every image carries in its
/// root, saying the mode (`atomos_init::emergency`) -- laid over systemd's
/// `emergency.service` by the drop-in [`MESSAGE_DROP_IN`] of every image's.
/// Its word is `atomos_init::emergency::Mode::Emergency`'s, held equal to
/// it by the engine's test.
pub const EMERGENCY_RUNS: &[&str] = &[atomos_programs::INIT.path, "emergency"];

/// What rescue mode runs, as [`EMERGENCY_RUNS`] for emergency mode.
pub const RESCUE_RUNS: &[&str] = &[atomos_programs::INIT.path, "rescue"];

/// The drop-in, without `.conf`, over `emergency.service` and
/// `rescue.service` that runs [`EMERGENCY_RUNS`] and [`RESCUE_RUNS`]: the
/// hardening module's, on every image. A desktop machine's
/// `20-atomos-consoles` before it puts the consoles on the screen first
/// (decision 0269).
pub const MESSAGE_DROP_IN: &str = "30-atomos-message";

/// What a person at the console sees of a session's holder.
const HELD_FOR_ITS_SESSION: &str = "the console of a compositor's session, held for it by \
                                    atomos-init, which opens no login there and shows nothing: \
                                    what a person sees is the session's compositor";

/// Every unit of an image that holds a terminal, beside the sessions the
/// unit builder writes: no text login among them.
pub const CONSOLES: &[Console] = &[
    Console {
        unit: "emergency.service",
        carries: "emergency mode, in atomos-init's words on the screen and every console the \
                  kernel writes to: the version that runs, the units that failed and the step \
                  a person can take -- the boot menu's version before or its atomos Setup -- \
                  with no login and no shell; and, on Enter, the machine's start again, or on \
                  a version on trial the machine started again",
        runs: EMERGENCY_RUNS,
        every_image: true,
    },
    Console {
        unit: "rescue.service",
        carries: "rescue mode, which only a request starts, in atomos-init's words on the \
                  screen and every console the kernel writes to: that it was asked for, the \
                  version that runs and the units that failed, with no login and no shell; and, \
                  on Enter, the machine's start again",
        runs: RESCUE_RUNS,
        every_image: true,
    },
    Console {
        unit: "systemd-ask-password-console.service",
        carries: "the vault's passphrase prompt on the kernel's console, by systemd's password \
                  agent",
        runs: &["systemd-tty-ask-password-agent", "--watch", "--console"],
        every_image: true,
    },
    Console {
        unit: "atomos-kiosk-console.service",
        carries: HELD_FOR_ITS_SESSION,
        runs: CONSOLE_HOLDER_RUNS,
        every_image: false,
    },
    Console {
        unit: "atomos-desktop-console@.service",
        carries: HELD_FOR_ITS_SESSION,
        runs: CONSOLE_HOLDER_RUNS,
        every_image: false,
    },
    Console {
        unit: "atomos-greeter-session-console.service",
        carries: HELD_FOR_ITS_SESSION,
        runs: GREETER_HOLDER_RUNS,
        every_image: false,
    },
    Console {
        unit: "atomos-ask-password-serial.service",
        carries: "the vault's passphrase prompt on the serial line, where the kernel's console \
                  is not it: the keyring's, on a machine a person opens by a passphrase",
        runs: SERIAL_PASSWORD_AGENT_RUNS,
        every_image: false,
    },
    Console {
        unit: "atomos-setup.service",
        carries: "atomos Setup's install program, in Setup alone: what it finds on the disks it \
                  is to write, said on the kernel's console, and, where they hold anything, the \
                  machine's name read from it, typed out to erase it -- no login, and no shell",
        runs: &[atomos_programs::SETUP.path],
        every_image: false,
    },
];

/// The claims of the consoles on the running machine: logind's file, and
/// what logind itself holds, read from it; that systemd knows no target of
/// the logins, [`LOGIN_PROMPTS`]; and what emergency and rescue mode run,
/// as the manager holds it with every drop-in read -- a generator's in
/// `/run` too, which no audit of the image sees. The generator's mask is
/// [`super::MASKED_GENERATORS`]'s claim; that no prompt comes on the serial
/// line is the QEMU acceptance's.
pub(super) fn consoles() -> Vec<Expectation> {
    let prompts = AddedUnit::new(LOGIN_PROMPTS);
    let mut claims = vec![
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "hardening:consoles/logind-file".to_owned(),
            level: Level::One,
            origin: Origin::defaulted("hardening"),
            check: Check::FileContains {
                path: CONSOLES_LOGIND.to_owned(),
                needle: CONSOLES_LOGIND_SAYS.to_owned(),
            },
        },
        // What logind holds, which is what it starts when a person
        // switches: read from it, not from the file. Its file moved aside
        // and logind told to read its configuration again, and back.
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!(
                    "mv {CONSOLES_LOGIND} /run/atomos-broken-consoles && systemctl reload \
                     systemd-logind"
                ),
                mends: format!(
                    "mv /run/atomos-broken-consoles {CONSOLES_LOGIND} && systemctl reload \
                     systemd-logind"
                ),
                outcome: Outcome::Otherwise,
            },
            id: "hardening:consoles/logind".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandOutputContains {
                argv: Argv::new([
                    "busctl",
                    "get-property",
                    "org.freedesktop.login1",
                    "/org/freedesktop/login1",
                    "org.freedesktop.login1.Manager",
                    "NAutoVTs",
                ]),
                needle: "u 0".to_owned(),
            },
        },
        // systemd knows no target of the logins, so no boot says it reached
        // one. Broken by a target of its name and its description added,
        // which systemd then knows, and taken away again.
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!(
                    "{} && systemctl daemon-reload",
                    prompts.laid(&[(Section::Unit, "Description=Login Prompts")])
                ),
                mends: format!("rm {} && systemctl daemon-reload", prompts.file()),
                outcome: Outcome::Otherwise,
            },
            id: "hardening:consoles/login-prompts".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandOutputContains {
                argv: Argv::new(["systemctl", "show", "--property=LoadState", LOGIN_PROMPTS]),
                needle: "LoadState=not-found".to_owned(),
            },
        },
    ];
    claims.extend(
        [("emergency", EMERGENCY_RUNS), ("rescue", RESCUE_RUNS)]
            .map(|(mode, runs)| mode_runs(mode, runs)),
    );
    claims
}

/// Where a breaker of a mode's claim lays its drop-in: the manager's own
/// runtime directory, which a generator's output is read beside.
const BROKEN_MODES: &str = "/run/systemd/system";

/// The claim that `mode`'s unit runs `runs` as the manager holds it
/// (`systemctl show -p ExecStart`, which writes each command's `argv[]`
/// whole and ends it with ` ;`). Broken by a drop-in in `/run` that runs
/// `systemd-sulogin-shell` again, as a generator's could, the manager told
/// to read its units again, and mended by taking it away.
fn mode_runs(mode: &str, runs: &[&str]) -> Expectation {
    let unit = format!("{mode}.service");
    let drop_in = format!("{BROKEN_MODES}/{unit}.d/99-atomos-broken.conf");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "mkdir -p {BROKEN_MODES}/{unit}.d && printf '[Service]\\nExecStart=\\n\
                 ExecStart=-/usr/lib/systemd/systemd-sulogin-shell {mode}\\n' > {drop_in} && \
                 systemctl daemon-reload"
            ),
            mends: format!("rm {drop_in} && systemctl daemon-reload"),
            outcome: Outcome::Otherwise,
        },
        id: format!("hardening:consoles/{mode}"),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandOutputContains {
            argv: Argv::new(["systemctl", "show", "--property=ExecStart", unit.as_str()]),
            needle: format!("argv[]={} ;", runs.join(" ")),
        },
    }
}

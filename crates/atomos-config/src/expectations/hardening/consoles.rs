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

use super::super::{AddedUnit, Section};
use super::{Breaker, Check, Expectation, Level, Origin};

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
    /// The desktop's person's session.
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
    /// The unit, as systemd names it.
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
        unit: "atomos-desktop.service",
        kind: SessionKind::Desktop,
    },
    ConsoleSession {
        unit: super::GREETER_SESSION_UNIT,
        kind: SessionKind::Greeter,
    },
];

/// The one of [`CONSOLE_SESSIONS`] named `unit`, if it is one.
#[must_use]
pub fn console_session(unit: &str) -> Option<&'static ConsoleSession> {
    CONSOLE_SESSIONS.iter().find(|session| session.unit == unit)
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

/// What a person at the console sees of a session's holder.
const HELD_FOR_ITS_SESSION: &str = "the console of a compositor's session, held for it by \
                                    atomos-init, which opens no login there and shows nothing: \
                                    what a person sees is the session's compositor";

/// Every unit of an image that holds a terminal, beside the sessions the
/// unit builder writes: no text login among them.
pub const CONSOLES: &[Console] = &[
    Console {
        unit: "emergency.service",
        carries: "emergency mode: systemd's words for it, then sulogin's refusal -- root's \
                  account is locked, so no shell opens -- and, on Enter, the machine's own \
                  start again",
        runs: &["-/usr/lib/systemd/systemd-sulogin-shell", "emergency"],
        every_image: true,
    },
    Console {
        unit: "rescue.service",
        carries: "rescue mode, as emergency mode: systemd's words, sulogin's refusal and the \
                  start again",
        runs: &["-/usr/lib/systemd/systemd-sulogin-shell", "rescue"],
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
        unit: "atomos-desktop-console.service",
        carries: HELD_FOR_ITS_SESSION,
        runs: CONSOLE_HOLDER_RUNS,
        every_image: false,
    },
    Console {
        unit: "atomos-greeter-session-console.service",
        carries: HELD_FOR_ITS_SESSION,
        runs: CONSOLE_HOLDER_RUNS,
        every_image: false,
    },
    Console {
        unit: "atomos-ask-password-serial.service",
        carries: "the vault's passphrase prompt on the serial line, where the kernel's console \
                  is not it: the keyring's, on a machine a person opens by a passphrase",
        runs: SERIAL_PASSWORD_AGENT_RUNS,
        every_image: false,
    },
];

/// The claims of the consoles on the running machine: logind's file, what
/// logind itself holds, read from it, and that systemd knows no target of
/// the logins, [`LOGIN_PROMPTS`]. The generator's mask is
/// [`super::MASKED_GENERATORS`]'s claim; that no prompt comes on the serial
/// line is the QEMU acceptance's.
pub(super) fn consoles() -> Vec<Expectation> {
    let prompts = AddedUnit::new(LOGIN_PROMPTS);
    vec![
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
            },
            id: "hardening:consoles/logind".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandOutputContains {
                argv: [
                    "busctl",
                    "get-property",
                    "org.freedesktop.login1",
                    "/org/freedesktop/login1",
                    "org.freedesktop.login1.Manager",
                    "NAutoVTs",
                ]
                .map(str::to_owned)
                .to_vec(),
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
            },
            id: "hardening:consoles/login-prompts".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandOutputContains {
                argv: ["systemctl", "show", "--property=LoadState", LOGIN_PROMPTS]
                    .map(str::to_owned)
                    .to_vec(),
                needle: "LoadState=not-found".to_owned(),
            },
        },
    ]
}

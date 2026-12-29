// SPDX-License-Identifier: Apache-2.0

//! A session of logind's, as logind keeps it in
//! `/run/systemd/sessions/<id>`: the lines sd-login's `sd_session_get_*(3)`
//! read -- whose session it is (`UID=`), of which class (`CLASS=`), opened
//! through which PAM service (`SERVICE=`), its scope (`SCOPE=`, where it
//! has one), the process that opened it (`LEADER=`), how far it is
//! (`STATE=`), the seat it is on (`SEAT=`, where it is on one) and whether
//! it was opened from another machine (`REMOTE=`). The file's other lines
//! are logind's business and are not read.
//!
//! **The format is systemd's**, the one atomos builds (the newest stable,
//! compiled by atomos: Nick, 2026-12-23 07:20, D-20261223-0720; systemd
//! 263): logind writes the file in `session_save()`
//! (`src/login/logind-session.c` :363-412 -- `UID=`, `ACTIVE=`, `STATE=`
//! and `REMOTE=` always, `REMOTE=` as `1` or `0`; `CLASS=`, `SCOPE=`,
//! `SEAT=`, `SERVICE=` and `LEADER=` where the session has them), and
//! sd-login reads each line as here (`src/libsystemd/sd-login/sd-login.c`:
//! `sd_session_get_uid` :851, `sd_session_is_remote` :781,
//! `sd_session_get_state` :830, `sd_session_get_seat` :897,
//! `sd_session_get_service` :935, `sd_session_get_class` :943,
//! `sd_session_get_leader` :963).
//!
//! A system service that opens a session through PAM (`PAMName=`) does not
//! keep its processes: `pam_systemd` moves the one that opened it into the
//! session's scope, `session-<id>.scope` in the person's slice, and every
//! process it starts is born there (measurement 0042, and the DQ-3 spike:
//! the kiosk's main process is the session's leader, its whole tree in
//! `session-c1.scope`, none in the unit's own group; the scope is not
//! delegated, so none of them can make a group of its own beneath it).
//! The session, not the unit, is what such a process is.

/// The object of logind's that is its caller's own session, whichever it
/// is: logind finds it from the caller's control group, which the kernel
/// keeps, and no process of a person's leaves one session's scope for
/// another's (`org.freedesktop.login1(5)`, "self"; the scope is root's and
/// not delegated). Never `auto`, which is the person's graphical session
/// to a caller in none -- an app's unit, a service of the person's own. The
/// one object a session's control is asked on (decision 0365, amended
/// 2026-12-28): the system bus lets `TakeControl` reach logind on it
/// alone, and the compositor asks there.
pub const OWN_SESSION: &str = "/org/freedesktop/login1/session/self";

/// The system bus's policy of a session's control (decision 0365, amended
/// 2026-12-28; roadmap M22.109), a file of `/etc/dbus-1/system.d/` read
/// after logind's own, which lets everyone send it: logind's `TakeControl`
/// reaches logind on [`OWN_SESSION`] alone, so that a process takes control
/// of the session it is in and of no other. logind itself lets any process
/// of a session's person take control of a session nobody controls, and at
/// a restart of a session's compositor the session is a new one that nobody
/// controls until the compositor asks: a program of the person's that
/// watched for it asked first (measured on a desktop machine, 0.4 s after
/// it killed the compositor, and was given the card after it). The
/// compositor runs in its session's scope, which holds what its session's
/// unit started alone. Every other method of a session's control
/// (`ReleaseControl`, `TakeDevice`, `SetType`, ...) logind answers its
/// controller alone.
///
/// Said here, beside the object it names, so that the image's `bus` module
/// writes it and the tests' system buses judge by it, the one text. No
/// document type: `dbus-daemon` reads none, and it would be a host's
/// address in an image that never fetches it.
#[must_use]
pub fn control_policy() -> String {
    const LOGIND: &str = "org.freedesktop.login1";
    const SESSION: &str = "org.freedesktop.login1.Session";
    const TAKE_CONTROL: &str = "TakeControl";
    format!(
        "<?xml version=\"1.0\"?>\n\
         <!-- Written by atomos: a session's control is taken by a process in that session \
         alone (decision 0365). -->\n\
         <busconfig>\n  \
         <policy context=\"default\">\n    \
         <deny send_destination=\"{LOGIND}\" send_interface=\"{SESSION}\" \
         send_member=\"{TAKE_CONTROL}\"/>\n    \
         <allow send_destination=\"{LOGIND}\" send_interface=\"{SESSION}\" \
         send_member=\"{TAKE_CONTROL}\" send_path=\"{OWN_SESSION}\"/>\n  \
         </policy>\n\
         </busconfig>"
    )
}

/// How far a session is, as `sd_session_get_state(3)` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Being opened: its processes not yet all in place.
    Opening,
    /// Logged in, not in the foreground of its seat.
    Online,
    /// Logged in, in the foreground of its seat.
    Active,
    /// Logging out.
    Closing,
}

impl State {
    /// Every state.
    pub const ALL: [Self; 4] = [Self::Opening, Self::Online, Self::Active, Self::Closing];

    /// The word logind writes for it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Opening => "opening",
            Self::Online => "online",
            Self::Active => "active",
            Self::Closing => "closing",
        }
    }

    /// Whether the session is open: logged in, neither on its way in nor
    /// out.
    #[must_use]
    pub fn open(self) -> bool {
        matches!(self, Self::Online | Self::Active)
    }
}

/// What logind says of one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Whose session it is.
    pub uid: u32,
    /// Its class: `user`, `greeter`, `lock-screen`, ...
    pub class: String,
    /// The PAM service it was opened through.
    pub service: String,
    /// Its scope's unit, `session-<id>.scope`: one component of a path.
    /// None for a session no process is in -- the one logind opens for a
    /// person's service manager (class `manager-early`), whose processes
    /// are the manager's own unit's (the DQ-3 spike).
    pub scope: Option<String>,
    /// The process that opened it.
    pub leader: u32,
    /// How far it is.
    pub state: State,
    /// The seat it is on, as `seat0`; none for a session on no seat, as
    /// one opened over SSH or by a service.
    pub seat: Option<String>,
    /// Whether it was opened from another machine: `None` where the record
    /// says neither, which logind 263 never writes.
    pub remote: Option<bool>,
}

impl Record {
    /// Whether the session is in front of the person on a seat of this
    /// machine: in the foreground of its seat (`STATE=active`, which
    /// logind writes only for a session that is active and neither being
    /// opened nor logging out), on a seat, and opened at the machine rather
    /// than from another (`REMOTE=0`) -- what polkit's `allow_active` asks
    /// of a subject's session, and the remote session ruled out besides.
    #[must_use]
    pub fn in_front(&self) -> bool {
        self.state == State::Active && self.seat.is_some() && self.remote == Some(false)
    }

    /// The control group of the session's scope, from the hierarchy's root:
    /// in the slice logind keeps for the session's person; none for a
    /// session without a scope.
    #[must_use]
    pub fn group(&self) -> Option<String> {
        let scope = self.scope.as_ref()?;
        Some(format!("/user.slice/user-{}.slice/{scope}", self.uid))
    }
}

/// Why a session's record does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line it must have is not there.
    #[error("logind's record of the session has no {0} line")]
    Missing(&'static str),
    /// A line that says what logind does not write there.
    #[error("logind's record of the session says {field}={value:?}, which logind does not write")]
    Malformed {
        /// The line's name.
        field: &'static str,
        /// What it said, its first characters.
        value: String,
    },
}

/// The characters of a value an error repeats at most.
const QUOTED: usize = 32;

/// The session logind's record `text` describes.
///
/// # Errors
///
/// [`Error`] for a record without one of the lines read, or with one whose
/// value logind does not write: a user or a process that is no number, a
/// state of none of [`State::ALL`], a scope that is not one
/// `session-*.scope` component.
pub fn read(text: &str) -> Result<Record, Error> {
    let field = |name: &'static str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .ok_or(Error::Missing(name))
    };
    let malformed = |name: &'static str, value: &str| Error::Malformed {
        field: name,
        value: value.chars().take(QUOTED).collect(),
    };
    let number = |name: &'static str| {
        let value = field(name)?;
        value
            .parse::<u32>()
            .ok()
            .filter(|number| *number > 0 || name == "UID")
            .ok_or_else(|| malformed(name, value))
    };
    let state = field("STATE")?;
    // A session without a scope has no `SCOPE=` line at all.
    let scope = field("SCOPE").ok();
    // `session-<id>.scope`, the ID one or more characters of no path's.
    let one_scope = |scope: &str| {
        scope
            .strip_prefix("session-")
            .and_then(|rest| rest.strip_suffix(".scope"))
            .is_some_and(|id| !id.is_empty() && !id.contains(['/', '\0']))
    };
    if let Some(scope) = scope.filter(|scope| !one_scope(scope)) {
        return Err(malformed("SCOPE", scope));
    }
    // logind writes `one_zero()`; a record without the line says neither.
    let remote = match field("REMOTE").ok() {
        None => None,
        Some("0") => Some(false),
        Some("1") => Some(true),
        Some(other) => return Err(malformed("REMOTE", other)),
    };
    // A seat's name is `seat` and letters, digits, `-` and `_`, as `seat0`
    // (sd-login's `seat_name_is_valid`); an empty value is no seat
    // (`sd_session_get_seat` answers none for it).
    let seat = field("SEAT").ok().filter(|seat| !seat.is_empty());
    let seat_name = |seat: &str| {
        seat.strip_prefix("seat").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
    };
    if let Some(seat) = seat.filter(|seat| !seat_name(seat)) {
        return Err(malformed("SEAT", seat));
    }
    Ok(Record {
        uid: number("UID")?,
        class: field("CLASS")?.to_owned(),
        service: field("SERVICE")?.to_owned(),
        scope: scope.map(str::to_owned),
        leader: number("LEADER")?,
        state: State::ALL
            .into_iter()
            .find(|known| known.word() == state)
            .ok_or_else(|| malformed("STATE", state))?,
        seat: seat.map(str::to_owned),
        remote,
    })
}

#[cfg(test)]
mod tests {
    use super::{Error, Record, State, read};

    /// A record as systemd 263's `session_save()` writes it, its lines in
    /// that order (`src/login/logind-session.c` :363-412).
    const WRITTEN: &str = "# This is private data. Do not parse.\nUID=1000\n\
        ACTIVE=1\nIS_DISPLAY=1\nSTATE=active\nREMOTE=0\nLEADER_FD_SAVED=1\nUSER=ada\n\
        TYPE=wayland\nORIGINAL_TYPE=wayland\nCLASS=user\nSCOPE=session-c1.scope\n\
        SEAT=seat0\nTTY=tty1\nTTY_VALIDITY=from-pam\nSERVICE=atomos-desktop\nVTNR=1\n\
        LEADER=812\nLEADER_PIDFDID=4021\nAUDIT=1\nREALTIME=1\nMONOTONIC=1\n";

    #[test]
    fn the_lines_sd_login_reads_are_read_and_only_they() {
        let record = read(WRITTEN).expect("read");
        assert_eq!(
            record,
            Record {
                uid: 1000,
                class: "user".to_owned(),
                service: "atomos-desktop".to_owned(),
                scope: Some("session-c1.scope".to_owned()),
                leader: 812,
                state: State::Active,
                seat: Some("seat0".to_owned()),
                remote: Some(false),
            }
        );
        assert!(record.in_front());
        assert_eq!(
            record.group().as_deref(),
            Some("/user.slice/user-1000.slice/session-c1.scope")
        );
        for state in State::ALL {
            let text = WRITTEN.replace("STATE=active", &format!("STATE={}", state.word()));
            assert_eq!(read(&text).map(|record| record.state), Ok(state));
        }
        // Open are only the sessions logged in: not one being opened, nor
        // one logging out.
        let open: Vec<State> = State::ALL
            .into_iter()
            .filter(|state| state.open())
            .collect();
        assert_eq!(open, [State::Online, State::Active]);
        // A line whose name only begins as one read is another line.
        let text = format!("UIDX=7\n{WRITTEN}");
        assert_eq!(read(&text).map(|record| record.uid), Ok(1000));
    }

    #[test]
    fn a_record_without_a_line_read_is_refused() {
        for name in ["UID", "CLASS", "SERVICE", "LEADER", "STATE"] {
            let mut text = WRITTEN
                .lines()
                .filter(|line| !line.starts_with(&format!("{name}=")))
                .collect::<Vec<&str>>()
                .join("\n");
            text.push('\n');
            assert_eq!(read(&text), Err(Error::Missing(name)), "{name}");
        }
        assert_eq!(
            Error::Missing("SCOPE").to_string(),
            "logind's record of the session has no SCOPE line"
        );
    }

    /// Verifies: REQ-PERM-170, REQ-PERM-171. Technique: decision-table. Oracle: specification.
    ///
    /// A session is in front of its person only in the foreground of a
    /// seat, opened at the machine (decision 0202 as amended 2026-12-23):
    /// each line that makes it so changed one at a time, judged by
    /// logind's `session_save()` and sd-login's readers in systemd 263.
    #[test]
    fn a_session_is_in_front_only_active_on_a_seat_and_opened_at_the_machine() {
        let in_front = |text: &str| read(text).map(|record| record.in_front());
        assert_eq!(in_front(WRITTEN), Ok(true));
        for state in ["online", "opening", "closing"] {
            let text = WRITTEN.replace("STATE=active", &format!("STATE={state}"));
            assert_eq!(in_front(&text), Ok(false), "{state}");
        }
        // Opened over SSH: remote, and on no seat (as logind writes it).
        let remote = WRITTEN.replace("REMOTE=0", "REMOTE=1");
        assert_eq!(read(&remote).map(|record| record.remote), Ok(Some(true)));
        assert_eq!(in_front(&remote), Ok(false));
        let seatless = WRITTEN.replace("SEAT=seat0\n", "");
        assert_eq!(read(&seatless).map(|record| record.seat), Ok(None));
        assert_eq!(in_front(&seatless), Ok(false));
        // An empty seat is none, as `sd_session_get_seat` answers.
        // Another seat's name, as logind makes one.
        let other = WRITTEN.replace("SEAT=seat0", "SEAT=seat-usb_1");
        assert_eq!(in_front(&other), Ok(true));
        let empty = WRITTEN.replace("SEAT=seat0", "SEAT=");
        assert_eq!(read(&empty).map(|record| record.seat), Ok(None));
        // A record that says neither remote nor local is not in front.
        let unsaid = WRITTEN.replace("REMOTE=0\n", "");
        assert_eq!(read(&unsaid).map(|record| record.remote), Ok(None));
        assert_eq!(in_front(&unsaid), Ok(false));
    }

    #[test]
    fn a_session_without_a_scope_is_one_no_process_is_in() {
        // As logind writes the one it opens for a person's service manager
        // (the DQ-3 spike: session `1`, beside the kiosk's `c1`).
        let manager = "UID=763\nUSER=kiosk\nACTIVE=0\nSTATE=online\nREMOTE=0\n\
                       CLASS=manager-early\nSERVICE=systemd-user\nLEADER=659\n";
        let record = read(manager).expect("read");
        assert_eq!(record.scope, None);
        assert_eq!(record.group(), None);
        assert_eq!(record.class, "manager-early");
        assert_eq!(record.seat, None);
    }

    #[test]
    fn a_value_logind_does_not_write_is_refused_and_said() {
        let cases = [
            ("UID=1000", "UID=ada", "UID", "ada"),
            ("LEADER=812", "LEADER=0", "LEADER", "0"),
            ("LEADER=812", "LEADER=-1", "LEADER", "-1"),
            ("STATE=active", "STATE=asleep", "STATE", "asleep"),
            (
                "SCOPE=session-c1.scope",
                "SCOPE=../system.slice/x.service",
                "SCOPE",
                "../system.slice/x.service",
            ),
            (
                "SCOPE=session-c1.scope",
                "SCOPE=user@1000.service",
                "SCOPE",
                "user@1000.service",
            ),
            (
                "SCOPE=session-c1.scope",
                "SCOPE=session-c1.service",
                "SCOPE",
                "session-c1.service",
            ),
            (
                "SCOPE=session-c1.scope",
                "SCOPE=session-/a.scope",
                "SCOPE",
                "session-/a.scope",
            ),
            ("REMOTE=0", "REMOTE=yes", "REMOTE", "yes"),
            ("SEAT=seat0", "SEAT=../seat0", "SEAT", "../seat0"),
            ("SEAT=seat0", "SEAT=..", "SEAT", ".."),
            ("SEAT=seat0", "SEAT=.", "SEAT", "."),
            ("SEAT=seat0", "SEAT=a\0b", "SEAT", "a\0b"),
            ("SEAT=seat0", "SEAT=seat", "SEAT", "seat"),
            ("SEAT=seat0", "SEAT=desk0", "SEAT", "desk0"),
            ("SEAT=seat0", "SEAT=seat 0", "SEAT", "seat 0"),
        ];
        for (line, instead, field, value) in cases {
            assert_eq!(
                read(&WRITTEN.replace(line, instead)),
                Err(Error::Malformed {
                    field,
                    value: value.to_owned()
                }),
                "{instead}"
            );
        }
        // The root's sessions are numbers too: user 0 is one.
        assert_eq!(
            read(&WRITTEN.replace("UID=1000", "UID=0")).map(|record| record.uid),
            Ok(0)
        );
        assert_eq!(
            Error::Malformed {
                field: "STATE",
                value: "x".repeat(40).chars().take(32).collect()
            }
            .to_string(),
            format!(
                "logind's record of the session says STATE={:?}, which logind does not write",
                "x".repeat(32)
            )
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Who sits at the machine: the user of the session in front on its first
//! seat, as systemd-logind writes it for `sd_seat_get_active(3)` --
//! `ACTIVE_UID=` in `/run/systemd/seats/seat0`, the file sd-login itself
//! reads. That user, and root, may change the profile (decision 0202): as
//! power-profiles-daemon's polkit actions allow the active session and no
//! one else (`allow_active=yes`, `allow_any=no`).

use std::path::{Path, PathBuf};

/// Where logind says who sits at the first seat.
pub const SEAT: &str = "/run/systemd/seats/seat0";

/// The user `text` -- a seat's file -- says is in front; none where it
/// says none, as on a machine nobody sits at.
#[must_use]
pub fn active_user(text: &str) -> Option<u32> {
    text.lines()
        .find_map(|line| line.strip_prefix("ACTIVE_UID="))
        .and_then(|uid| uid.trim().parse().ok())
}

/// The seat whose user may change the profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seat {
    /// Its file.
    pub file: PathBuf,
}

impl Seat {
    /// The seat whose file is `file`.
    #[must_use]
    pub fn at(file: &Path) -> Self {
        Self {
            file: file.to_owned(),
        }
    }

    /// Whether `uid` may change the profile now: root, or the user in
    /// front.
    #[must_use]
    pub fn permits(&self, uid: u32) -> bool {
        uid == 0
            || std::fs::read_to_string(&self.file)
                .ok()
                .and_then(|text| active_user(&text))
                == Some(uid)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Seat, active_user};

    #[test]
    fn the_active_user_is_read_from_the_seat_s_file() {
        let seat = "# This is private data. Do not parse.\nIS_SEAT0=1\nACTIVE=2\nACTIVE_UID=1000\n\
                    SESSIONS=2 c1\nUIDS=1000 112\n";
        assert_eq!(active_user(seat), Some(1000));
        assert_eq!(active_user("IS_SEAT0=1\n"), None);
        assert_eq!(active_user("ACTIVE_UID=nobody\n"), None);
    }

    #[test]
    fn root_is_permitted_where_nobody_sits_at_the_machine() {
        let nobody = Seat::at(Path::new("/nonexistent/seat0"));
        assert!(nobody.permits(0));
        assert!(!nobody.permits(1000));
    }
}

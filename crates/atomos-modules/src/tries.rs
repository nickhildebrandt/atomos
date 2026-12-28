// SPDX-License-Identifier: Apache-2.0

//! How a start of a service that says it is up is tried, and how the
//! service is stopped so that its tries' window stays minutes (the
//! coordinator's brief sessionhang; CONTRIBUTING §11d, "A start that hangs
//! ends"; measurement 0477): the desktop's services' and the power
//! service's, one measure for each.

use std::time::Duration;

use atomos_program_manifest::{Stopped, Tries};

/// How a start of a service that says it is up is tried ([`Tries`]) -- the
/// desktop's session's, the login screen's compositor's, the session
/// manager's, the scan service's and the power service's: thirty seconds
/// each, five in a row, and then the unit fails for good. Each of them is stopped within
/// seconds ([`SESSION_STOPPED`], [`STOPPED`]), so that a try the kernel
/// holds past its kill waits seconds, not minutes: the window of the two
/// compositors' tries is 385 s, the others' 235 s ([`Tries::window`]). A
/// session whose compositor hangs before it serves is so given up about
/// two and a half minutes after the start that opens the window -- six
/// and a half at most, where the kernel holds each try; where a start a
/// little before -- a crash, a restart by hand -- opened it, within two
/// windows and a try, 847 s, about fourteen minutes, at most --, and its
/// failure puts the consoles on the screen (`OnFailure=`, decision 0269);
/// systemd's own limit never counted its starts, ninety seconds apart,
/// and started it again for ever before a black screen (laptopround7's
/// QEMU run, 17 timeouts in a row).
///
/// Measured (measurement 0477): of 1,933 starts of the session's unit in
/// the QEMU runs kept on 2026-12-28 -- the processor drawing, on loaded
/// build machines --, the longest took 2.32 s to the compositor's word
/// that it serves, 1.49 s at the 99th percentile of the first start of a
/// boot; the session manager's longest start took 0.45 s, the power
/// service's 1.28 s of 462 -- one hung 88.9 s on a machine a fork bomb had
/// starved for minutes --; the test laptop's compositor draws its first frame
/// 0.19 to 0.42 s after its unit's start (measurement 0237). Thirty
/// seconds is thirteen times the slowest start, and three times the
/// longest wait the compositor's start holds, ten seconds for a card
/// while the machine boots (`atomos_compositor::drawing::AWAITED`): a
/// start that is only slow still comes. The windows, replayed over the
/// same runs' starts -- any from 235 s to 610 s alike --, refuse none but
/// in a run whose compositor failed at every start, in two whose stand-in
/// never served, which they are there to end, and in a test that started
/// the session again 36 times in 340 s on purpose; a scan service ended
/// after its minute unasked is started again a minute apart at least,
/// five of which never fill its window.
pub const TRIED: Tries = Tries {
    each: Duration::from_secs(30),
    count: 5,
};

/// How the session -- and the login screen's compositor, the same program
/// -- is stopped: its compositor's own stop bounded, and what
/// is left of it killed after fifteen seconds (`TimeoutStopSec=15s`). The
/// compositor's stop takes 10.2 s at most -- its content concealed within
/// 3.2 s (`atomos_compositor::session::STOP_BOUND_US`), the person's
/// graphical session asked to end within twice a second
/// (`atomos_compositor::ending::ASKING`), its apps waited for 5 s at most
/// (`ending::ENDING`) --, and then gives its screen back; the 423 stops of
/// measurement 0477, whose apps left at once, took 1.71 s at most. Fifteen
/// seconds leaves the screen's give-back five more, and keeps the window
/// of the session's tries ([`TRIED`]) at 385 s, where systemd's ninety
/// would make it 25 minutes.
pub const SESSION_STOPPED: Stopped = Stopped::Within(Duration::from_secs(15));

/// How the other services whose starts are tried ([`TRIED`]) are stopped:
/// within five seconds (`TimeoutStopSec=5s`), fifty times their slowest
/// stop measured -- the power service's 0.10 s of 38, the session
/// manager's 0.07 s of 50 (measurement 0477) --; the scan service handles
/// no `SIGTERM`, which ends it at once (signal(7)).
pub const STOPPED: Stopped = Stopped::Within(Duration::from_secs(5));

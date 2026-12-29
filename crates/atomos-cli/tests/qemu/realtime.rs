// SPDX-License-Identifier: Apache-2.0

//! Realtime scheduling on a desktop session's machine (decision 0253,
//! R22.47, M22.150): granted by `atomos-realtime` to the sound server of
//! the person at the screen, and to nobody else.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, plain, workspace};

use crate::acceptance::desktop;
use crate::acceptance::realtime::{
    a_person_at_no_screen_is_granted_nothing, a_seated_desktop, the_grant_holds_one_capability,
    the_sound_server_s_data_thread_runs_realtime, whoever_else_asks_is_refused,
};
use crate::nothing_failed_to_start;

#[test]
fn a_desktop_session_s_sound_server_is_granted_realtime_and_nobody_else() {
    // Decision 0253, R22.47, M22.150: the grant of realtime scheduling,
    // started by the system bus for RealtimeKit's name, holds CAP_SYS_NICE
    // alone and no RealtimeKit is on the image, its canary at nice -20 and
    // its watchdog at SCHED_FIFO 21; PipeWire and its server of
    // PulseAudio's protocol, started with ada's first login as the machine
    // starts and never started again, bound their own realtime time and
    // ask for their data threads -- one each, as measurement 0188 found --
    // which, once her session is at the screen, run SCHED_RR within the
    // bounds with SCHED_RESET_ON_FORK, as the grant says of those very
    // threads.
    // Then the breakers: WirePlumber, and busctl run by ada's shell over
    // SSH and by root's, ask and are refused, said in the grant's journal;
    // and with ada's desktop session ended, ada logged in over SSH alone
    // in a session held open, ada's sound server started again is refused
    // as at no seat's screen and its threads run as any thread does. The
    // canary is never found starved throughout.
    let _machines = qemu::declared(Machines::of(1, desktop::MEMORY, Display::Vga));
    let at = workspace();
    let seated = a_seated_desktop(&at);
    the_grant_holds_one_capability(&seated);
    the_sound_server_s_data_thread_runs_realtime(&seated);
    whoever_else_asks_is_refused(&seated);
    a_person_at_no_screen_is_granted_nothing(&seated);
    nothing_failed_to_start(&plain(&seated.machine.said()), &seated.machine);
}

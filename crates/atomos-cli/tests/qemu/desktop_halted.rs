// SPDX-License-Identifier: Apache-2.0

//! A desktop machine as it halts or powers off, booted under QEMU (decision
//! 0269 point 3, as amended 2026-12-28, and the coordinator's ruling (b')
//! of 2026-12-29): a unit whose failure halts it -- the barrier at
//! sysinit, the early key halting nothing since decision 0152 §7 as
//! amended 2026-12-30 -- puts the consoles back on its screen before it
//! stops, and an ordinary power-off puts none there past a session's stop
//! time. Kept apart from the session's own tests of
//! `desktop_session.rs`, whose start, sessions and apps fill its file.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::desktop::MEMORY;

#[test]
fn a_desktop_machine_powered_off_puts_no_console_on_its_screen_past_a_session_s_stop_time() {
    // Decision 0269 point 3, as amended 2026-12-28, and the coordinator's
    // ruling (b') of 2026-12-29: the consoles' unit a shutdown waits for,
    // `atomos-consoles-halted.service`, is started only by a unit whose
    // failure halts the machine, never by an ordinary power-off -- the
    // power button pressed with the person's session running -- and where
    // that session is made to outlive its stop time, killed and failed,
    // the start its failure queues of `atomos-consoles.service`
    // (`OnFailure=`) is one the shutdown ends: nothing is printed on the
    // way.
    use crate::acceptance::desktop::a_desktop_built;
    use crate::acceptance::powered_off::a_desktop_powered_off;

    // The desktop on its hardware, powered off, then started again.
    let _machines = qemu::declared(Machines::of(1, MEMORY, Display::OF_A_MACHINE));
    let at = workspace();
    let key = a_desktop_built(&at);
    a_desktop_powered_off(&at, &key, false).put_no_consoles_on_the_screen();
    a_desktop_powered_off(&at, &key, true).put_no_consoles_on_the_screen();
}

#[test]
fn a_desktop_machine_a_failed_unit_halts_puts_the_consoles_back_before_it_stops() {
    // Decision 0269 point 3, as amended 2026-12-28, and the coordinator's
    // ruling (b') of 2026-12-29: a unit whose failure halts the machine
    // puts the consoles back on the screen before it stops, by
    // `atomos-consoles-halted.service` alone. The one such unit left before
    // the local filesystems is decision 0065's barrier at sysinit: the early
    // key fails as the vault's gate does and halts nothing (decision 0152
    // §7 as amended 2026-12-30, Q-499, attack-r20-1). A desktop machine
    // that seals its SSH host key, so that its SSH step lays the barrier,
    // the barrier made to fail by the test image's drop-in: the consoles,
    // their text on them, take the screen from the firmware's logo before
    // the kernel says it halted -- the consoles' unit under its `AppArmor`
    // profile, enforced, loaded by the one loader of the enforced profiles
    // before it, as the halt waits for both (roadmap M4.9, the
    // coordinator's ruling of 2026-12-30 14:45), and nothing refused: any
    // refusal fails the machine. Then the breakers: the same machine,
    // every start of the consoles' unit skipped by a drop-in over it, halts
    // with the logo on the screen; and so does the machine whose profile of
    // that unit lacks the one rule of the framebuffer, the kernel refusing
    // it -- the refusal the test provokes, wanted. Which unit starts the
    // consoles the unit builder's tests hold, and every example's units
    // with them.
    use crate::acceptance::halted::{
        a_desktop_sealing_its_host_key, consoles_profile, halted_by_its_barrier,
        without_the_consoles, without_the_screen_in_its_profile,
    };

    // The desktop on its hardware, halted, then started again, one at a time.
    let _machines = qemu::declared(Machines::of(1, MEMORY, Display::OF_A_MACHINE));
    let at = workspace();
    let configuration = a_desktop_sealing_its_host_key(&at);
    halted_by_its_barrier(&at, &configuration, (&[], &|_| ()), "halted")
        .the_consoles_shown_before_the_halt();
    halted_by_its_barrier(
        &at,
        &configuration,
        (&[without_the_consoles()], &|_| ()),
        "logo-kept",
    )
    .the_logo_kept_to_the_halt();
    halted_by_its_barrier(
        &at,
        &configuration,
        (&[without_the_screen_in_its_profile(&at)], &|machine| {
            machine.provoking(consoles_profile());
        }),
        "screen-refused",
    )
    .the_screen_refused_by_the_profile();
}

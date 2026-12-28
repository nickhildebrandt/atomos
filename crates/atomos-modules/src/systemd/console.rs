// SPDX-License-Identifier: Apache-2.0

//! The holder of a compositor's session's console (decision 0293, rule 2):
//! the unit of root's beside the session's unit that holds the console as
//! the controlling terminal of a session of its own, for as long as the
//! session lives.

use atomos_config::layers::Layer;
use atomos_program_manifest::{Kind, ProgramManifest, Restart, Root, Screen, User};

use super::Service;

/// The word `atomos-init` holds a console by (`atomos_init::boot`'s
/// `HOLD_THE_CONSOLE`): the program the holder runs is the init, which the
/// root of every machine with a compositor carries.
pub(super) const HOLD_THE_CONSOLE: &str = "hold-the-console";

/// The unit that sets the consoles' font: what every unit that hangs up a
/// console starts after ([`after_the_consoles_are_set_up`]). Debian's
/// console-setup's, which the keyboard module enables under this name; it
/// goes as the keymap's does ([`super::KEYMAP_LOADED`]).
pub const CONSOLES_SET_UP: &str = "console-setup.service";

/// Why the holder's program is one blocking wait, watched for no sign of
/// life ([`Kind::Waiting`]): it holds the console's descriptor and nothing
/// else, with no socket, and reads its signals once until its stop.
pub(super) const HELD_ALONE: &str = "decision 0293, rule 2";

/// The units whose program is one blocking wait, each a case of root's by
/// the decision that says so ([`Kind::Waiting`]): today a console's holder
/// alone. A unit of another case, or naming another decision, is refused
/// until a decision of its own is written here (the coordinator,
/// 2026-12-28).
pub(super) const ONE_WAIT: [(Root, &str); 1] = [(Root::ConsoleHolder, HELD_ALONE)];

/// How the kernel weighs the holder when it picks what to kill for memory:
/// never (`oom_score_adj` -1000 of proc(5)), so that root alone can end it
/// ([`atomos_program_manifest::UNKILLED`]).
const UNKILLED_WEIGHT: i16 = -1000;

/// The holder of the console of a compositor's session, which `service`'s
/// unit is bound to: `None` for any other service.
///
/// A compositor holds no terminal (decision 0293, rule 2). Were it the
/// leader of its console's session, its end -- or its giving the console up
/// -- would leave the console to no session, and the kernel hands such a
/// console to the first leader of a session without one that opens it:
/// one of the person's processes, to which logind made the console's file
/// the person's, and which could then switch the machine's consoles. So
/// the console is held by a unit of root's ([`Root::ConsoleHolder`]),
/// `atomos-init`'s word, the leader of a session of its own whose
/// controlling terminal it is, for as long as the session lives: it holds
/// the console's descriptor and nothing else -- no device of the seat, no
/// input, no socket, no answer to anyone. The session's unit is bound to
/// it (`BindsTo=`): the holder gone, the session ends; and it follows a
/// stop or restart of the session's unit asked for (`PartOf=`), which it
/// outlives by its order. An end of the session's own -- a logout, which
/// the compositor says to systemd (`STOPPING=1`), or a crash -- that the
/// session's restart answers leaves it holding the console:
/// `StopPropagatedFrom=` stopped it at such an end as well, and its stop,
/// through `BindsTo=`, put a stop job on the session's unit, which no
/// restart then answers (the desktop session's QEMU test, logged out and
/// never in again). Its unit
/// resets and hangs up the console, which the session's unit leaves
/// alone. It stands in the agent's layer (decision 0152), beside the
/// logins it keeps a way in for, and not in the workload's with its
/// session: a workload killed whole by its slice -- the kiosk's browser,
/// the session's unit -- took it along, and its failure put the consoles
/// back on the screen (`OnFailure=`), where they stayed after the session
/// came back (the memory test's `desktop:screen/console`, and the kiosk's
/// restart).
pub(super) fn console_holder(service: &Service) -> Option<Service> {
    let session = service
        .program
        .session
        .as_ref()
        .filter(|session| session.screen == Screen::NodesFromLogind)?;
    let mut program = ProgramManifest::new(
        holder_name(&service.program.name),
        format!(
            "Hold tty{} for the session of {}",
            session.console, service.program.name
        ),
    )
    .program(&atomos_programs::INIT, &[HOLD_THE_CONSOLE]);
    // Started once its terminal is its own: before that, systemd's child
    // has taken it. One read of its signals until its stop: no loop.
    program.kind = Kind::Waiting(HELD_ALONE);
    program.user = User::Root(Root::ConsoleHolder);
    // Its end is the session's: a holder started again would hold a
    // console that was some other session's for a while.
    program.restart = Restart::Never;
    program.console = Some(session.console);
    program.oom_score_adjust = Some(UNKILLED_WEIGHT);
    let mut holder = Service::declared(program).in_layer(Layer::Agent);
    holder.part_of = vec![format!("{}.service", service.program.name)];
    holder.on_failure.clone_from(&service.on_failure);
    Some(holder)
}

/// Whether the unit of `program` hangs up a console as it starts
/// (`TTYVHangup=`): a console's holder, and a session that draws in text and
/// holds its console itself.
fn hangs_up_a_console(program: &ProgramManifest) -> bool {
    program.console.is_some()
        || program
            .session
            .as_ref()
            .is_some_and(|session| session.screen == Screen::Text)
}

/// `after`, a unit's `After=`, with [`CONSOLES_SET_UP`] behind it, once,
/// where `program`'s unit hangs up a console ([`hangs_up_a_console`]),
/// whatever its caller said: the hang-up sends `SIGHUP` to whoever has the
/// console open, and the script that sets the consoles' font has each open
/// in turn. Started side by side with it, the holder killed it, and the
/// machine started with a failed unit. The order alone, never a `Wants=`:
/// where nothing starts that unit, nothing is waited for; and one that
/// failed holds no session back. The compositor's session waits for it
/// through its holder alone, whose hang-up is to be over before the session
/// takes the console.
pub(super) fn after_the_consoles_are_set_up(
    program: &ProgramManifest,
    mut after: Vec<String>,
) -> Vec<String> {
    if hangs_up_a_console(program) && !after.iter().any(|unit| unit == CONSOLES_SET_UP) {
        after.push(CONSOLES_SET_UP.to_owned());
    }
    after
}

/// The name of the unit that holds the console of `session`'s unit.
pub(super) fn holder_name(session: &str) -> String {
    format!("{session}-console")
}

#[cfg(test)]
mod tests {
    /// The word the holder's unit runs the init with is the init's own.
    #[test]
    fn the_holder_s_word_is_the_init_s() {
        assert_eq!(super::HOLD_THE_CONSOLE, atomos_init::boot::HOLD_THE_CONSOLE);
    }
}

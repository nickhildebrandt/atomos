// SPDX-License-Identifier: Apache-2.0

//! What a person types at the machine's console, read only once the
//! console's keymap is loaded.
//!
//! The kernel's own keymap is a US keyboard's. A passphrase typed on a
//! German keyboard before the machine's keymap is loaded is another string
//! -- `y` and `z` change places, `-` types `/` -- and a person with the
//! right secret is refused. So every unit whose program takes what is
//! typed at a console starts after the unit that loads the keymap
//! ([`KEYMAP_LOADED`]): an edge of the unit builder's, derived from the
//! program's walls ([`takes_what_is_typed`]) and written into its unit
//! whatever its caller said, so that no unit that can ask at a console is
//! written without it. And systemd's own agent that asks on the console is
//! ordered after it by a drop-in ([`AGENT_AFTER_THE_KEYMAP`]), laid with
//! each unit that asks the password agents and named by it.
//!
//! A serial line takes no keymap of the machine's: the terminal at its
//! other end sends what its own layout types. Its agent is ordered all the
//! same -- one rule for every reader of a question, which costs nothing,
//! since the question itself waits for the keymap -- and what is asked
//! says which layout applies where (`atomos-keyring`'s prompt).

use atomos_modulekit::effects::Place;
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;
use atomos_program_manifest::{Device, PASSWORD_QUESTIONS, ProgramManifest, Screen};

use super::{Changed, DIRECTORY};

/// The unit that loads the console's keymap: what every unit that takes
/// what is typed at a console starts after. Debian's console-setup's, which
/// loads the keymap it compiled at the build; console keymaps are to be
/// made at the build by kbd from the XKB layouts and loaded by
/// `systemd-vconsole-setup.service` ([decision 0434], the coordinator's
/// D-20261227-1347-3; roadmap M24.21), and that move changes this line for
/// every unit that asks. The keyboard module enables the unit under this
/// name as console-setup's own, a use that goes with console-setup in the
/// same move.
///
/// [decision 0434]: ../../../../docs/decisions/0434-console-keymaps-from-the-xkb-layouts-loaded-by-systemd-vconsole-setup.md
pub const KEYMAP_LOADED: &str = "keyboard-setup.service";

/// systemd's agent that asks on the machine's console, `/dev/console`,
/// started by its path unit whenever a question is there.
pub const CONSOLE_AGENT: &str = "systemd-ask-password-console.service";

/// How the drop-ins that order [`CONSOLE_AGENT`] after the keymap begin:
/// each is this, a `-` and the name of the service that asks, as
/// `20-atomos-keymap-atomos-keyring.conf`. One a service, not one for the
/// image: a file has one writer (§11c), and two modules that each install a
/// service that asks would otherwise both write it. systemd reads every
/// drop-in, and their lines are the same. systemd's own unit orders the
/// agent after `systemd-vconsole-setup`, which Debian's systemd does not
/// ship (roadmap M24.21).
pub const AGENT_AFTER_THE_KEYMAP: &str = "20-atomos-keymap";

/// Whether `program` takes what a person types at a console, as its walls
/// let it: it may write a question for the password agents into
/// [`PASSWORD_QUESTIONS`] or a directory above it, it reads the serial line
/// a passphrase is asked on ([`Device::SerialLine`]), or it is a session
/// that draws in text on a console and reads its keys from it
/// ([`Screen::Text`]).
/// A program whose walls allow none of these cannot read a keystroke of the
/// console's; a compositor's session reads its keyboard by its own layout,
/// never the console's keymap.
#[must_use]
pub fn takes_what_is_typed(program: &ProgramManifest) -> bool {
    let reads_a_line = program.devices.contains(&Device::SerialLine);
    let reads_a_console = program
        .session
        .as_ref()
        .is_some_and(|session| session.screen == Screen::Text);
    asks_the_agents(program) || reads_a_line || reads_a_console
}

/// `units` -- a unit's `Wants=` or `After=`, as its caller listed them --
/// with the keymap's loader ([`KEYMAP_LOADED`]) after them, once, where
/// `program` takes what is typed at a console ([`takes_what_is_typed`]),
/// whatever the caller said: the loader wanted, so that the keymap is loaded
/// where nothing else started it, and waited for.
pub(super) fn with_the_keymap(program: &ProgramManifest, units: &[String]) -> Vec<String> {
    let keymap = (takes_what_is_typed(program) && !units.iter().any(|unit| unit == KEYMAP_LOADED))
        .then(|| KEYMAP_LOADED.to_owned());
    units.iter().cloned().chain(keymap).collect()
}

/// Whether `program` may write a question for the password agents, into
/// [`PASSWORD_QUESTIONS`] or a directory above it -- among the paths it may
/// write on the machine's `/run`, or shown to write into a `/run` of its own
/// (decision 0327) -- whose console agent is then ordered after the keymap
/// too ([`agent_after_the_keymap`]). A path below it is no question: a
/// question is a file of its own, made there; and one shown to read is no
/// question either.
pub(super) fn asks_the_agents(program: &ProgramManifest) -> bool {
    let holds_the_questions = |path: &str| {
        let path = path.strip_prefix('-').unwrap_or(path).trim_end_matches('/');
        PASSWORD_QUESTIONS == path
            || PASSWORD_QUESTIONS
                .strip_prefix(path)
                .is_some_and(|below| below.starts_with('/'))
    };
    program
        .writable
        .iter()
        .any(|path| holds_the_questions(path))
        || program
            .own_run
            .iter()
            .flatten()
            .any(|shown| shown.writable && holds_the_questions(&shown.path))
}

/// The drop-in, without `.conf`, that `program`'s service lays over the
/// console agent ([`AGENT_AFTER_THE_KEYMAP`]).
fn drop_in_name(program: &ProgramManifest) -> String {
    format!("{AGENT_AFTER_THE_KEYMAP}-{}", program.name)
}

/// Where [`agent_after_the_keymap`] writes for `program`'s service.
pub(super) fn agent_drop_in(program: &ProgramManifest) -> Place {
    Place::path(format!(
        "{DIRECTORY}/{CONSOLE_AGENT}.d/{}.conf",
        drop_in_name(program)
    ))
}

/// systemd's console agent ordered after the keymap, by a drop-in over its
/// packaged unit: laid with every unit that asks the password agents, one
/// each, named by `program`.
pub(super) fn agent_after_the_keymap(
    rootfs: &mut Rootfs,
    program: &ProgramManifest,
) -> Result<(), Error> {
    super::change(
        rootfs,
        &Changed {
            unit: CONSOLE_AGENT,
            name: &drop_in_name(program),
            layer: None,
            because: &[
                "What a person types at the console is read once its keymap is loaded:",
                "systemd's own unit waits only for systemd-vconsole-setup.",
            ],
            description: None,
            requires: &[],
            after: &[KEYMAP_LOADED],
            bound_to: &[],
            wants: &[KEYMAP_LOADED],
            part_of: &[],
            start_before: &[],
            start: &[],
            then: &[],
            credentials: &[],
            environment: &[],
            groups: &[],
            stop: &[],
            reloaded: &[],
            reload_cleared: false,
            logs: None,
        },
    )
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::module::ModuleId;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_program_manifest::{
        Device, PASSWORD_QUESTIONS, ProgramManifest, Screen, Session, Shown,
    };

    use super::super::{Service, install, render, written_by};
    use super::{KEYMAP_LOADED, agent_drop_in, asks_the_agents, takes_what_is_typed};

    fn program() -> ProgramManifest {
        let mut program = ProgramManifest::new("asker", "Ask").running(&["/usr/bin/asker"]);
        program.leaves_nothing = Some("a question is taken away by its agent".to_owned());
        program
    }

    /// Verifies: REQ-VAULT-352. Technique: partition. Oracle: specification.
    /// The walls that let a program read a keystroke of the console's, each
    /// alone, and none: the questions' directory, with systemd's `-`, a
    /// directory above it, the directory shown to write into a `/run` of the
    /// program's own, the serial line and a text session on a console.
    #[test]
    fn what_is_typed_is_taken_by_the_walls_that_let_a_program_read_it() {
        for writable in [
            PASSWORD_QUESTIONS,
            "-/run/systemd/ask-password",
            "/run/systemd/",
            "/run",
        ] {
            let mut asking = program();
            asking.writable = vec![writable.to_owned()];
            assert!(takes_what_is_typed(&asking), "{writable}");
            assert!(asks_the_agents(&asking), "{writable}");
        }
        // Shown to write into a `/run` of its own (decision 0327), as the
        // keyring is shown it; shown to read, as the serial line's agent
        // is, it writes no question.
        let mut shown = program();
        shown.own_run = Some(vec![Shown {
            needed: true,
            ..Shown::written(PASSWORD_QUESTIONS)
        }]);
        assert!(takes_what_is_typed(&shown) && asks_the_agents(&shown));
        let mut read = program();
        read.own_run = Some(vec![Shown::read(PASSWORD_QUESTIONS)]);
        assert!(!takes_what_is_typed(&read) && !asks_the_agents(&read));
        let mut line = program();
        line.devices = vec![Device::SerialLine];
        assert!(takes_what_is_typed(&line) && !asks_the_agents(&line));
        let mut text = program();
        text.session = Some(Session {
            pam: "atomos-kiosk".to_owned(),
            console: 1,
            screen: Screen::Text,
        });
        assert!(takes_what_is_typed(&text) && !asks_the_agents(&text));
        // What reads no keystroke of the console's: a neighbour of the
        // directory, a path below it -- a question's file is a new one --,
        // another device, and a compositor, which reads its keyboard by its
        // own layout.
        for writable in [
            "/run/systemd/ask-password-block",
            "/run/systemd/ask-password/x",
        ] {
            let mut beside = program();
            beside.writable = vec![writable.to_owned()];
            assert!(!takes_what_is_typed(&beside), "{writable}");
        }
        let mut tpm = program();
        tpm.devices = vec![Device::Tpm];
        assert!(!takes_what_is_typed(&tpm));
        let mut compositor = program();
        compositor.session = Some(Session {
            pam: "atomos-kiosk".to_owned(),
            console: 1,
            screen: Screen::NodesFromLogind,
        });
        assert!(!takes_what_is_typed(&compositor));
        assert!(!takes_what_is_typed(&program()));
    }

    /// The text of `service`'s unit.
    fn unit_text(service: &Service) -> String {
        render(service).text().expect("a unit's text")
    }

    /// The `After=` lines of `service`'s unit.
    fn after(service: &Service) -> Vec<String> {
        unit_text(service)
            .lines()
            .filter(|line| line.starts_with("After="))
            .map(str::to_owned)
            .collect()
    }

    /// Verifies: REQ-VAULT-352. Technique: partition. Oracle: specification.
    /// S9 of the clarity review's fifth round -- a unit that asks at a
    /// console is ordered after the keymap's loader
    /// by the unit builder, whatever its caller said: once, beside the
    /// caller's own order, and not twice where the caller named it. And
    /// systemd's console agent is ordered so with it, by a drop-in the
    /// builder lays and declares. Technique: equivalence partitioning over
    /// the walls that let a program read what is typed, the caller's order
    /// with and without the loader. Oracle: systemd.unit(5) -- `After=`
    /// names each unit once -- and the image the builder wrote.
    #[test]
    fn the_builder_orders_a_unit_that_asks_after_the_keymap_whatever_its_caller_said() {
        let mut asking = program();
        asking.writable = vec![PASSWORD_QUESTIONS.to_owned()];
        asking.reason(
            PASSWORD_QUESTIONS,
            "it leaves its question there for the console's agent",
        );
        let mut service = Service::declared(asking);
        assert_eq!(after(&service), [format!("After={KEYMAP_LOADED}")]);
        // Its loader wanted as well, so that the keymap is loaded where
        // nothing else started it.
        assert!(
            unit_text(&service)
                .lines()
                .any(|line| line == format!("Wants={KEYMAP_LOADED}")),
            "{}",
            unit_text(&service)
        );
        service.after = vec!["dbus.service".to_owned()];
        assert_eq!(
            after(&service),
            [format!("After=dbus.service {KEYMAP_LOADED}")]
        );
        service.after.push(KEYMAP_LOADED.to_owned());
        assert_eq!(
            after(&service),
            [format!("After=dbus.service {KEYMAP_LOADED}")]
        );
        // The console agent's drop-in, declared and written with the unit.
        assert!(written_by(&service).contains(&agent_drop_in(&service.program)));
        let mut image = Rootfs::new();
        install(&mut image, ModuleId::new("asking"), &service).expect("installed");
        let drop_in = "/etc/systemd/system/systemd-ask-password-console.service.d/\
                       20-atomos-keymap-asker.conf";
        let laid = String::from_utf8_lossy(image.read(drop_in).expect("laid")).into_owned();
        assert!(
            laid.ends_with(&format!(
                "[Unit]\nWants={KEYMAP_LOADED}\nAfter={KEYMAP_LOADED}\n"
            )),
            "{laid}"
        );
        // A unit that reads no keystroke is ordered by its caller alone, and
        // lays nothing over the agent.
        let quiet = Service::declared(program());
        assert_eq!(after(&quiet), Vec::<String>::new());
        assert!(!written_by(&quiet).contains(&agent_drop_in(&quiet.program)));
        // A serial line's agent: ordered, and no drop-in of the console's.
        let mut line = program();
        line.devices = vec![Device::SerialLine];
        let line = Service::declared(line);
        assert_eq!(after(&line), [format!("After={KEYMAP_LOADED}")]);
        assert!(!written_by(&line).contains(&agent_drop_in(&line.program)));
    }
}

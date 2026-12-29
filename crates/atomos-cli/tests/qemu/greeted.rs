// SPDX-License-Identifier: Apache-2.0

//! A login greeted by the project's own text where its copy replaces
//! atomos's greeting (roadmap M18.55, Q-099): a person's and root's.

use atomos_qemu::machine;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::login::{MEMORY, a_machine_of_its_project_to_log_in_to, greeted};

#[test]
fn a_login_is_greeted_by_the_project_s_own_text_where_its_copy_replaces_atomos_s() {
    // M18.55 and Q-099: a project that greets with a text of its own copies
    // it over the identity module's /etc/motd, saying so with
    // `replaces_atomos: true`, and a login on a terminal -- a person's and
    // root's -- is greeted with that text from its first line. The oracle is
    // the copy's source in the project, as the build read it.
    const OWN: &str = "The test bench's machine, built by atomos.\nAsk its keeper before \
                       changing it.\n";
    // The machine to log in to, given what it is booted with, or what its
    // image needs where that is more.
    let _machines = qemu::declared(Machines::of(
        1,
        MEMORY.max(image_at_most()),
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let (_machine, port, key) = a_machine_of_its_project_to_log_in_to(&at, MEMORY, |project| {
        std::fs::write(project.join("motd"), OWN).expect("the project's greeting");
        let file = project.join("bounded.atomos.yaml");
        let mut text = std::fs::read_to_string(&file).expect("the machine's file");
        text.push_str("files:\n  - from: ./motd\n    to: /etc/motd\n    replaces_atomos: true\n");
        std::fs::write(&file, text).expect("written");
    });
    let copied = std::fs::read_to_string(at.join("motd")).expect("the copy's source");
    for (account, key) in [("ada", key), ("root", at.join("keys/ssh-root"))] {
        let greeting = greeted(account, port, &key, &copied);
        assert!(
            greeting.starts_with(&copied),
            "{account}'s login on a terminal did not begin with the project's greeting:\n--- \
             copied\n{copied}\n--- shown\n{greeting}"
        );
    }
}

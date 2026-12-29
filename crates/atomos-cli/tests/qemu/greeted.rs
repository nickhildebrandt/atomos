// SPDX-License-Identifier: Apache-2.0

//! A login greeted by the project's own text where its copy replaces
//! atomos's greeting (roadmap M18.55, Q-099): a person's and root's.

use std::path::Path;

use atomos_qemu::machine;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::building::atomos_build;
use crate::acceptance::login::{MEMORY, a_machine_of_its_project_to_log_in_to, greeted};

/// What the build says of a copy that takes a file over from atomos: held
/// until the machine's file acknowledges it (1738bfafa1b).
const HELD: &str = "warning[conflict-displacement] holds the build until it is acknowledged";

#[test]
fn a_login_is_greeted_by_the_project_s_own_text_where_its_copy_replaces_atomos_s() {
    // M18.55 and Q-099: a project that greets with a text of its own copies
    // it over the identity module's /etc/motd, saying so with
    // `replaces_atomos: true`, and a login on a terminal -- a person's and
    // root's -- is greeted with that text from its first line. The take-over
    // is held until the machine's file acknowledges it: first the build
    // without the acknowledgement is refused, then the acknowledgement its
    // refusal says to copy is written, and the machine built. The oracle is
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
    let (_machine, port, key) =
        a_machine_of_its_project_to_log_in_to(&at, MEMORY, |project| {
            std::fs::write(project.join("motd"), OWN).expect("the project's greeting");
            let file = project.join("bounded.atomos.yaml");
            let mut text = std::fs::read_to_string(&file).expect("the machine's file");
            text.push_str(
                "files:\n  - from: ./motd\n    to: /etc/motd\n    replaces_atomos: true\n",
            );
            std::fs::write(&file, text).expect("written");
            acknowledged_as_refused(project, &file);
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

/// The machine's file `file`, of the project at `at`, built without an
/// acknowledgement of its take-over of /etc/motd and refused, then
/// acknowledging it as the refusal says to copy -- the digest of the
/// finding's facts among it -- beside what it acknowledges already.
///
/// # Panics
///
/// Where the build is not refused for the take-over, or its refusal says no
/// acknowledgement of it to copy.
fn acknowledged_as_refused(at: &Path, file: &Path) {
    let out = atomos_build(at, &file.display().to_string(), None)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success() && said.contains(HELD) && said.contains("path:/etc/motd"),
        "the take-over of /etc/motd was not held without an acknowledgement:\n{said}"
    );
    let item = to_copy(&said).unwrap_or_else(|| panic!("no acknowledgement to copy:\n{said}"));
    assert!(
        item.contains("subject: path:/etc/motd\n") && item.contains("digest: "),
        "{item}"
    );
    let item = item.replace(
        "<why it is right anyway>",
        "the machine greets with its own words, the file its build copies",
    );
    let text = std::fs::read_to_string(file).expect("the machine's file");
    let (before, after) = text
        .split_once("\nacknowledge:\n")
        .unwrap_or_else(|| panic!("the machine's file acknowledges nothing yet:\n{text}"));
    std::fs::write(file, format!("{before}\nacknowledge:\n{item}{after}"))
        .expect("the machine's file acknowledges");
}

/// The item of an `acknowledge:` list the refusal `said` says to copy, as
/// the list holds it: each of its lines after the refusal's `acknowledge:`
/// that stands further in, with the refusal's own indentation taken away.
fn to_copy(said: &str) -> Option<String> {
    let mut lines = said
        .lines()
        .skip_while(|line| line.trim() != "acknowledge:");
    let head = lines.next()?;
    let margin = head.len() - head.trim_start().len();
    let item: String = lines
        .take_while(|line| line.len() - line.trim_start().len() > margin)
        .filter_map(|line| line.get(margin..))
        .fold(String::new(), |mut item, line| {
            item.push_str(line);
            item.push('\n');
            item
        });
    (!item.is_empty()).then_some(item)
}

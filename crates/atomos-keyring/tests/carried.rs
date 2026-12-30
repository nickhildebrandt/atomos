// SPDX-License-Identifier: Apache-2.0

//! The carrier of an administrator's give-up of a device vault,
//! `atomos-keyring given-up`, as its unit runs it, the receiver's connection
//! its standard input and output (decision 0033 as amended 2026-12-28): off
//! the image, where no keyring answers at its socket, the receiver is told a
//! refusal and the carrier fails, said in its journal.

use std::path::Path;

use atomos_journal::message::keyring::KEYRING_DEVICE_VAULT_UNCARRIED;
use atomos_keyring::decided;
use atomos_testkit::run::Run;

/// Verifies: decision 0033 as amended 2026-12-28, REQ-VAULT-348. Technique:
/// state transition, the program started by its unit's one word with the
/// keyring not there. Oracle: specification: the receiver is answered a
/// refusal naming the keyring's socket, and the carrier fails, said at the
/// error level.
#[test]
fn a_give_up_no_keyring_answers_is_refused_to_the_receiver_and_fails_the_carrier() {
    assert!(
        !Path::new(decided::SOCKET).exists(),
        "{} on the machine that runs the test",
        decided::SOCKET
    );
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-keyring"))
        .args([decided::CARRY])
        .stdin(b"statement ada\n".to_vec())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!out.status.success(), "{out:?}");
    let answered = String::from_utf8_lossy(&out.stdout);
    assert!(
        answered.starts_with(&format!(
            "refused: the keyring at {} did not answer: ",
            decided::SOCKET
        )),
        "{answered}"
    );
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.starts_with(&format!("<3>[{}] ", KEYRING_DEVICE_VAULT_UNCARRIED.name)),
        "{said}"
    );
}

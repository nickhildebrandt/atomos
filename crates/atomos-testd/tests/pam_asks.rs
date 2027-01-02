// SPDX-License-Identifier: Apache-2.0

//! `atomos-testd pam-asks`, run as the QEMU test of PAM's fallback runs it:
//! a password longer than PAM's modules take is refused before any
//! transaction starts -- the machine's own PAM is never asked by a test
//! (CONTRIBUTING.md §7) -- and said as the command's own, with nothing on
//! its standard output. Its transactions are the module's tests, over
//! stacks of the tests' own; on a machine, the QEMU test's.

use atomos_testkit::run::Run;

/// Verifies: REQ-LOGIN-192. Technique: boundary value analysis -- one
/// byte more than the longest password, with and without its newline.
/// Oracle: specification (`PAM_MAX_RESP_SIZE`, 512; the command's refusal
/// with the failure status).
#[test]
fn a_password_longer_than_pam_takes_is_refused_before_pam_is_asked() {
    let longer = vec![b'a'; 513];
    let mut line = longer.clone();
    line.push(b'\n');
    for input in [longer, line] {
        let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
            .args([
                "pam-asks",
                "--service=atomos-no-such-service",
                "--account=ada",
            ])
            .stdin(input)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "pam-asks: the password is longer than the 512 bytes PAM's modules take\n"
        );
    }
}

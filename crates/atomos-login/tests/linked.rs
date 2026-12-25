// SPDX-License-Identifier: Apache-2.0

//! What `atomos-login` is linked against: Debian's libraries, as shared
//! objects, by the names decision 0039 gives them -- PAM's among them
//! (DQ-12) -- and nothing else; and which list of compromised passwords it
//! carries: the common one every machine has, of the three
//! `atomos-password-policy` ships (decision 0270's amendment of
//! 2026-12-23).

/// The lists `atomos-password-policy` ships, by their files.
const LISTS: [&str; 3] = ["common", "extensive", "extensive-standard"];

/// Verifies: REQ-DEP-6. Technique: scenario. Oracle: observation (the program's dynamic section).
#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let linked =
        atomos_testkit::linked::read(env!("CARGO_BIN_EXE_atomos-login")).expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    assert_eq!(linked.libraries, atomos_login::LINKED);
}

#[test]
fn it_carries_the_common_list_of_compromised_passwords_alone() {
    // A list is known by its first 40 bytes, its magic and its SHA-256; the
    // linker keeps the one list the daemon calls.
    let program = std::fs::read(env!("CARGO_BIN_EXE_atomos-login")).expect("the program");
    let carried: Vec<&str> = LISTS
        .into_iter()
        .filter(|name| {
            let list = std::fs::read(format!(
                "{}/../atomos-password-policy/data/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("the list");
            program.windows(40).any(|window| *window == list[..40])
        })
        .collect();
    assert_eq!(carried, ["common"]);
}

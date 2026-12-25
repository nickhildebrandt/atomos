// SPDX-License-Identifier: Apache-2.0

//! A project's file: its machines, sites and networks, and its
//! administrators -- each key, its days, its mail address and the rights it
//! holds where (decision 0096), the admission over them and every renewal,
//! verified link by link back to the first administrator -- and its
//! recovery key: vouched for, each replacement linked to the next by an
//! administrator's signature over the uses it covers, each use and each
//! acknowledgement signed. A project's file is anyone's who commits to the
//! repository, and the list of who is an administrator is in it.
//!
//! Pure, as `check_machine` is: no file, no clock, no network -- a crash is
//! reproducible from the input alone. Its seeds are a project of one machine
//! and the schema's reference without its comments: administrators of every
//! right, scoped by machines and by sites, one external, one whose key was
//! renewed, and a recovery key that admitted an administrator, whose use
//! was acknowledged, and that replaced another; and a shop's workloads and
//! the entries that keep their data (roadmap M5.87). Read, the project's
//! own choices are gathered, and every one missing said; what `validate`
//! prints of its workloads is derived and said.
//!
//! Checksums: none.

/// One run: the bytes as a project's file.
fn exercise(data: &[u8]) {
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    // Read, its own choices gathered as `validate` gathers them, every one
    // missing said with the line to copy (decision 0100).
    let Ok(project) = atomos_config::project::read("fuzz.yaml", source) else {
        return;
    };
    if let Err(atomos_config::error::Error::Unwritten(unwritten)) =
        atomos_config::choices::settle(&project, "fuzz.yaml", &[])
    {
        let _ = unwritten.to_string();
    }
    // What `validate` prints of the workloads, every line formed.
    if let Ok(shown) = atomos_config::workload::shown::of(&project, "fuzz.yaml", &[]) {
        for said in &shown.said {
            let _ = said.to_string();
        }
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_project: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

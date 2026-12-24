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
//! was acknowledged, and that replaced another. Read, the project's own
//! choices are gathered, and every one missing said.

/// One run: the bytes as a project's file.
fn exercise(data: &[u8]) {
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    // Read, its own choices gathered as `validate` gathers them, every one
    // missing said with the line to copy (decision 0100).
    if let Ok(project) = atomos_config::project::read("fuzz.yaml", source)
        && let Err(atomos_config::error::Error::Unwritten(unwritten)) =
            atomos_config::choices::settle(&project, "fuzz.yaml", &[])
    {
        let _ = unwritten.to_string();
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

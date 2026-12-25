// SPDX-License-Identifier: Apache-2.0

//! A kernel module's `.modinfo`, which the kernel step reads from every
//! module of the image's kernel to prove that no module that stayed needs
//! one the blocklist kept out, and from which a module's firmware, aliases
//! and soft dependencies are read (§7: every parser boundary; roadmap
//! M15.71). Whatever the object holds -- headers that point past its end, a
//! count of sections that lies, a `.modinfo` that is no text -- the reading
//! ends in what the module says or in a message, never in a panic. Its seeds
//! are relocatable objects for x86-64 at the format's margins and Linux
//! 7.3's own modules' `.modinfo`.
//!
//! Checksums: none.

/// One run: the input read as a module's object.
fn exercise(data: &[u8]) {
    match atomos_kernel_modules::modinfo::read(data) {
        Ok(modinfo) => {
            assert!(modinfo.depends.iter().all(|name| !name.is_empty()));
            assert!(modinfo.firmware.iter().all(|file| !file.is_empty()));
            assert!(modinfo.alias.iter().all(|pattern| !pattern.is_empty()));
            assert!(modinfo.weakdep.iter().all(|name| !name.is_empty()));
        }
        Err(error) => {
            let _ = error.to_string();
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

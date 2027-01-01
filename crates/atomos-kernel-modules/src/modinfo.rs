// SPDX-License-Identifier: Apache-2.0

//! `.modinfo` -- what a kernel module says of itself: the section of its ELF
//! object that Kbuild's `modpost` fills with `key=value` strings, each ended
//! by a zero byte, as `modinfo(8)` prints them. Among them `depends`, the
//! modules whose symbols this one uses, worked out when the kernel was built
//! -- which is how a module tree is held to carrying everything a module in
//! it needs, without asking `depmod`, whose `modules.dep` lists only what is
//! there --; its `alias`es, which `depmod` lists in `modules.alias`; its
//! `softdep` and `weakdep`, read as `modules.softdep` and
//! `modules.weakdep` are ([`crate::soft`]); and its `firmware`, each file it
//! may ask the kernel to load (`MODULE_FIRMWARE`), by its name beneath the
//! firmware directory -- which `depmod` lists nowhere.
//!
//! Read from the object itself, never from a list made of it: a relocatable
//! ELF64 object for x86-64, as every module of atomos's kernel is, whose
//! section is found by its name by the one reader of ELF
//! ([`atomos_elf::section`]), its section headers' extended numbering for
//! more than 65,279 sections included.

use crate::soft::Placement;

/// What a module says of itself, as far as the build needs it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Modinfo {
    /// Its name, as `modpost` wrote it, where it did.
    pub name: Option<String>,
    /// The modules whose symbols it uses, by their names, in the order
    /// written.
    pub depends: Vec<String>,
    /// The names and devices it answers to, as patterns, in the order
    /// written: what `depmod` lists in `modules.alias`.
    pub alias: Vec<String>,
    /// Its soft dependencies, one an entry, in the order written.
    pub softdep: Vec<Placement>,
    /// What it may ask the kernel for while it binds a device, in the
    /// order written.
    pub weakdep: Vec<String>,
    /// The firmware files it may ask the kernel to load, by their names
    /// beneath the firmware directory, in the order written.
    pub firmware: Vec<String>,
}

atomos_error::error! {
    /// Why an object is not a module whose `.modinfo` can be read.
    #[derive(Debug)]
    pub enum Error {
        /// It is no ELF object for this machine whose sections can be read.
        #[error("its ELF object cannot be read")]
        Object(#[source] atomos_elf::Error),
        /// No section of it is named `.modinfo`.
        #[error("it has no .modinfo section")]
        NoModinfo,
        /// An entry of its `.modinfo` is not text.
        #[error("an entry of its .modinfo is not UTF-8")]
        NotText,
    }
}

/// The section whose strings this reads.
const SECTION: &[u8] = b".modinfo";

/// Read the `.modinfo` of `input`, a kernel module's ELF object,
/// decompressed.
///
/// # Errors
///
/// [`Error`] where `input` is no ELF object for x86-64 whose sections can
/// be read, has no `.modinfo`, or holds an entry there that is not text.
pub fn read(input: &[u8]) -> Result<Modinfo, Error> {
    let section = atomos_elf::section(input, SECTION)
        .map_err(Error::Object)?
        .ok_or(Error::NoModinfo)?;
    entries(section)
}

/// The entries of a `.modinfo` section's bytes.
fn entries(section: &[u8]) -> Result<Modinfo, Error> {
    let mut modinfo = Modinfo::default();
    for entry in section.split(|byte| *byte == 0) {
        let entry = std::str::from_utf8(entry).map_err(|_| Error::NotText)?;
        match entry.split_once('=') {
            Some(("name", name)) => modinfo.name = Some(name.to_owned()),
            Some(("depends", depends)) => modinfo.depends.extend(
                depends
                    .split(',')
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned),
            ),
            Some(("alias", pattern)) if !pattern.is_empty() => {
                modinfo.alias.push(pattern.to_owned());
            }
            Some(("softdep", words)) => modinfo.softdep.push(Placement::of(words)),
            Some(("weakdep", name)) if !name.is_empty() => modinfo.weakdep.push(name.to_owned()),
            Some(("firmware", file)) if !file.is_empty() => modinfo.firmware.push(file.to_owned()),
            _ => {}
        }
    }
    Ok(modinfo)
}

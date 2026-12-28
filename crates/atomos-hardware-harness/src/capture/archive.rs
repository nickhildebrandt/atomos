// SPDX-License-Identifier: Apache-2.0

//! A capture's archive: its members by name, written as one tar by
//! atomos's own writer (decision 0135) -- ustar, a pax header where a
//! name is longer than ustar holds, every member a regular file of mode
//! 0644 owned by root and dated the epoch, in the order of their names --
//! so that the same files are the same bytes, whatever the machine's clock
//! or the order the kernel listed them in.
//!
//! A member that is one of the machine's files is named by its absolute
//! path without the leading slash (`sys/class/dmi/id/bios_version`), so
//! that the archive unpacked is a [`crate::machine::Machine`]'s root; what
//! the harness derives goes under `capture/<topic>/`.

use std::collections::BTreeMap;

use atomos_archive::tar::{Format, Header, Writer};

use crate::machine::Machine;

/// A capture's archive, before it is written.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Archive {
    members: BTreeMap<String, Vec<u8>>,
}

impl Archive {
    /// `bytes` as the member `name`, in place of any before.
    pub fn put(&mut self, name: impl Into<String>, bytes: Vec<u8>) {
        self.members.insert(name.into(), bytes);
    }

    /// The machine's file `absolute` as a member of its path, where it can
    /// be read; whether it was.
    pub fn copied(&mut self, machine: &Machine, absolute: &str) -> bool {
        std::fs::read(machine.path(absolute)).is_ok_and(|bytes| {
            self.put(absolute.trim_start_matches('/'), bytes);
            true
        })
    }

    /// Each of `names` in the machine's directory `directory` copied in, as
    /// [`Archive::copied`]: how many were.
    pub fn copied_all(&mut self, machine: &Machine, directory: &str, names: &[&str]) -> usize {
        names
            .iter()
            .filter(|name| self.copied(machine, &format!("{directory}/{name}")))
            .count()
    }

    /// Every file of the machine's directory `directory` copied in, as
    /// [`Archive::copied`] -- its files only, not what its directories
    /// hold: how many were.
    pub fn copied_directory(&mut self, machine: &Machine, directory: &str) -> usize {
        machine
            .names(directory)
            .into_iter()
            .map(|name| format!("{directory}/{name}"))
            .filter(|path| machine.path(path).is_file() && self.copied(machine, path))
            .count()
    }

    /// The member `name` taken out: its bytes, where it was one.
    pub fn remove(&mut self, name: &str) -> Option<Vec<u8>> {
        self.members.remove(name)
    }

    /// The members, by name, in the order of their names.
    pub fn members(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.members
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
    }

    /// How many members it has.
    #[must_use]
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Whether it has none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// The archive written.
    ///
    /// # Errors
    ///
    /// What the writer refused: a name with a NUL in it, or one ending in a
    /// slash, which is a directory's.
    pub fn written(&self) -> Result<Vec<u8>, atomos_archive::tar::Error> {
        let mut writer = Writer::new(Vec::new(), Format::Pax);
        for (name, bytes) in &self.members {
            let header = Header::file(name.as_bytes(), bytes.len() as u64);
            writer.put(&header, &mut bytes.as_slice())?;
        }
        writer.finish()
    }
}

#[cfg(test)]
mod tests {
    use atomos_archive_read::tar::Reader;

    use super::Archive;
    use crate::machine::Machine;

    #[test]
    fn the_same_members_are_the_same_bytes_in_the_order_of_their_names() {
        let mut one = Archive::default();
        one.put("sys/b", b"second".to_vec());
        one.put("sys/a", b"first".to_vec());
        let mut other = Archive::default();
        other.put("sys/a", b"first".to_vec());
        other.put("sys/b", b"second".to_vec());
        assert_eq!(
            one.written().expect("written"),
            other.written().expect("written")
        );
        let long = format!("capture/{}far", "deep/".repeat(40));
        one.put(long.clone(), b"far down".to_vec());
        let written = one.written().expect("written");
        let mut reader = Reader::new(written.as_slice());
        let mut read = Vec::new();
        while let Some(member) = reader.next_member().expect("a member") {
            let mut data = Vec::new();
            std::io::Read::read_to_end(&mut reader.data(), &mut data).expect("its data");
            assert_eq!(member.mode, 0o644);
            assert_eq!(member.mtime, 0);
            read.push((String::from_utf8_lossy(&member.name).into_owned(), data));
        }
        assert_eq!(
            read,
            [
                (long, b"far down".to_vec()),
                ("sys/a".to_owned(), b"first".to_vec()),
                ("sys/b".to_owned(), b"second".to_vec()),
            ]
        );
        assert_eq!(one.len(), 3);
        assert!(!one.is_empty());
        assert!(Archive::default().is_empty());
        let names: Vec<&str> = one.members().map(|(name, _)| name).collect();
        assert_eq!(names.len(), 3);
        assert_eq!(one.remove("sys/b"), Some(b"second".to_vec()));
        assert_eq!(one.remove("sys/b"), None);
        assert_eq!(one.len(), 2);
        one.put("bad\0name", Vec::new());
        assert!(one.written().is_err());
        let mut slashed = Archive::default();
        slashed.put("capture/topic/", Vec::new());
        assert!(matches!(
            slashed.written(),
            Err(atomos_archive::tar::Error::Slashed { name }) if name == "capture/topic/"
        ));
    }

    #[test]
    fn a_machine_s_file_is_copied_in_under_its_path_and_a_missing_one_is_not() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/sys/class/dmi/id")).expect("laid out");
        machine
            .write("/sys/class/dmi/id/bios_version", "V82 Ver. 01.04.00\n")
            .expect("written");
        let mut archive = Archive::default();
        assert_eq!(
            archive.copied_all(
                &machine,
                "/sys/class/dmi/id",
                &["bios_version", "bios_date"]
            ),
            1
        );
        assert_eq!(
            archive.members().collect::<Vec<_>>(),
            [("sys/class/dmi/id/bios_version", &b"V82 Ver. 01.04.00\n"[..])]
        );
    }
}

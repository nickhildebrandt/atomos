// SPDX-License-Identifier: Apache-2.0

//! The way `atomos publish` reaches a machine (decision 0098): two
//! conversations, one with its report and one with its free slot's writer,
//! each admitted as an administrator's for this machine alone. What carries
//! them is the machine's receiver, over mutual TLS ([`super::receiver`]);
//! the tests stand a machine of their own behind this seam.

use std::io::{Read, Seek as _};

use anyhow::{Context as _, Error};
use atomos_output::Output;
use atomos_update::manifest::Part;
use atomos_update::push::{Files, OnQuorum, Verdict};

use super::store::Store;

/// A machine, reached.
pub(crate) trait Link {
    /// What the machine says of itself: its report, as it wrote it.
    ///
    /// # Errors
    ///
    /// The machine could not be reached, or said nothing.
    fn report(&self) -> Result<Vec<u8>, Error>;

    /// `files` handed to the machine's writer of its free slot, as it asks
    /// for each, until it says what it did.
    ///
    /// # Errors
    ///
    /// The machine could not be reached, or the connection ended before the
    /// writer said what it did.
    fn push(&self, files: &dyn Files) -> Result<Verdict, Error>;
}

/// A version kept in a [`Store`], under the manifest signed for this push,
/// and the approvals of the velocity brake kept beside (decision 0097).
pub(crate) struct Kept<'a> {
    /// The store.
    pub(crate) store: &'a Store,
    /// The version.
    pub(crate) version: &'a str,
    /// Its manifest, as signed.
    pub(crate) signed: Vec<u8>,
    /// The administrator's word on a cluster's quorum (roadmap M5.244).
    pub(crate) on_quorum: OnQuorum,
    /// The machine it is pushed to.
    pub(crate) machine: &'a str,
    /// Where the administrator is told what is handed over.
    pub(crate) output: &'a Output,
}

impl Files for Kept<'_> {
    fn version(&self) -> &str {
        self.version
    }

    fn manifest(&self) -> &[u8] {
        &self.signed
    }

    /// The part's file from `from`: past its start where the machine holds
    /// its beginning already, which a push cut short left
    /// (`atomos_update::prefix`) -- said, with how much of it is left.
    fn part(&self, part: Part, from: u64) -> Result<Box<dyn Read>, std::io::Error> {
        let mut file = std::fs::File::open(self.store.part(self.version, part))?;
        let length = file.metadata()?.len();
        if from > length {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("asked from byte {from}, past its end at {length}"),
            ));
        }
        if from > 0 {
            file.seek(std::io::SeekFrom::Start(from))?;
            self.output.note(&format!(
                "{} holds the first {from} of the {length} bytes of {}: the {} left alone are \
                 handed over",
                self.machine,
                part.file(self.version),
                length - from
            ));
        }
        Ok(Box::new(file))
    }

    fn approval(&self, statement: &[u8; 32]) -> Option<Vec<u8>> {
        let file = atomos_update::source::Request::Approval {
            statement: *statement,
        }
        .file();
        std::fs::read(self.store.root().join(file)).ok()
    }

    fn on_quorum(&self) -> OnQuorum {
        self.on_quorum
    }
}

/// The report the machine at `link` says, read.
///
/// # Errors
///
/// The machine could not be reached, or what it said is no report.
pub(crate) fn reported(link: &dyn Link) -> Result<atomos_update::report::Report, Error> {
    let said = link.report()?;
    atomos_update::report::read(&said).context("reading the machine's report")
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use atomos_update::manifest::Part;
    use atomos_update::push::{Files as _, OnQuorum};

    use super::Kept;
    use crate::publish::store::Store;

    /// Verifies: REQ-UPDATE-219. Technique: boundary. Oracle: specification.
    #[test]
    fn a_part_is_handed_from_where_the_machine_asks_and_never_past_its_end() {
        let directory = tempfile::tempdir().expect("a directory");
        let store = Store::at(
            directory.path().join("published"),
            std::time::Duration::ZERO,
            &atomos_monotonic::Moved::new(),
        )
        .expect("the store");
        let version = "20240101t0000z";
        let path = store.part(version, Part::System);
        std::fs::create_dir_all(path.parent().expect("its version's")).expect("made");
        std::fs::write(&path, b"the system").expect("written");
        let (output, _kept) = atomos_output::Output::kept(false);
        let kept = Kept {
            store: &store,
            version,
            signed: Vec::new(),
            on_quorum: OnQuorum::Kept,
            machine: "gw",
            output: &output,
        };
        let read = |from| {
            let mut read = Vec::new();
            kept.part(Part::System, from)
                .and_then(|mut reader| reader.read_to_end(&mut read))
                .map(|_| read)
        };
        assert_eq!(read(0).expect("whole"), b"the system");
        // Where the machine holds its beginning: the rest alone, to its end
        // and to nothing past it.
        assert_eq!(read(4).expect("the rest"), b"system");
        assert_eq!(read(10).expect("nothing left"), b"");
        let past = read(11).expect_err("past its end");
        assert_eq!(past.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(past.to_string(), "asked from byte 11, past its end at 10");
        // A part the store does not hold.
        assert_eq!(
            kept.part(Part::Uki, 0).err().map(|error| error.kind()),
            Some(std::io::ErrorKind::NotFound)
        );
    }
}

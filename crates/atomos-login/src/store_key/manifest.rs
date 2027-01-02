// SPDX-License-Identifier: Apache-2.0

//! The persons' records held to their anchor in the TPM (decision 0316 as
//! amended 2026-12-31; attack-r21-3): the manifest beside the records,
//! read under the records' key and taken only where its anchor takes it; a
//! record opened only in a state the manifest lists; every change listed
//! before and after it, each list anchored as it is written; and the
//! records kept anew by the act that names a recovery's cause.

use std::sync::PoisonError;

use atomos_secret::Key;
use atomos_syscall_process::replacement::Existing;
use atomos_tpm::anchor::{Anew, Next, Unheld};
use atomos_tpm::person::{self, Manifest};

use super::{Anchored, Error, Keys, MANIFEST};

/// The records' key and their anchor, and a raise the TPM did not do for
/// a manifest written whole: done before the manifest is read again, so
/// that a TPM that refused once -- the first record's begin among it --
/// leaves no record refused while the daemon runs.
pub(super) struct Held {
    /// The records' key and the anchor's holder.
    pub(super) anchored: Anchored,
    /// The raise owed, where one is.
    pub(super) owed: Option<Next>,
}

impl Keys {
    /// The records the manifest lists.
    ///
    /// # Errors
    ///
    /// As [`Keys::manifest`].
    pub(super) fn listed_records(&self) -> Result<Vec<String>, Error> {
        let mut held = self.anchored.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(self.manifest(&mut held)?.records.into_keys().collect())
    }

    /// The manifest as it is kept -- none where there is none yet --, its
    /// MAC checked under the records' key and held to its anchor, a raise
    /// an earlier change left undone done first.
    ///
    /// # Errors
    ///
    /// [`Error::Unanchored`] where the key was not handed, the manifest's
    /// MAC is not the key's, or it is behind its anchor or the anchor does
    /// not read; [`Error::Kept`] where it could not be read.
    pub(super) fn manifest(&self, held: &mut Held) -> Result<Manifest, Error> {
        if let Some(owed) = held.owed {
            atomos_tpm::anchor::raised(held.anchored.anchor.as_mut(), owed)
                .map_err(|why| self.unanchored(&atomos_error::said(&Unheld::from(why))))?;
            held.owed = None;
        }
        let manifest = self.manifest_read(held)?;
        atomos_tpm::anchor::taken(held.anchored.anchor.as_mut(), manifest.anchored)
            .map_err(|why| self.unanchored(&atomos_error::said(&why)))?;
        Ok(manifest)
    }

    /// The records' key, `key`, where it was handed.
    ///
    /// # Errors
    ///
    /// [`Error::Unanchored`] where it was not, and why.
    fn records_key<'key>(&self, key: &'key Result<Key, String>) -> Result<&'key Key, Error> {
        key.as_ref().map_err(|why| self.unanchored(why))
    }

    /// The manifest as it is kept, its MAC checked under the records' key
    /// -- none where there is none yet --, not held to its anchor.
    ///
    /// # Errors
    ///
    /// As [`Keys::manifest`], but for its anchor.
    pub(super) fn manifest_read(&self, held: &Held) -> Result<Manifest, Error> {
        let key = self.records_key(&held.anchored.key)?;
        match self.kept_within(MANIFEST, Manifest::LARGEST)? {
            None => Ok(Manifest::default()),
            Some(text) => {
                Manifest::read(&text, key).map_err(|why| self.unanchored(&atomos_error::said(&why)))
            }
        }
    }

    /// The records kept anew where they are behind their anchor -- the
    /// TPM cleared, or the records brought to a new one --, by the act that
    /// names `cause`: the manifest as it is, its MAC checked under the
    /// records' key, anchored at its anchor's next count as
    /// [`atomos_tpm::anchor::next`] takes a store behind by a cause, and
    /// the anchor begun or raised to it. The act that recovers the machine
    /// under the administrator's key calls it (05-recovervault on its own
    /// chip, 06-recoverchip on a new one), and says what it did; nothing
    /// else does -- a daemon that finds the records behind refuses them.
    ///
    /// # Errors
    ///
    /// [`Error::Unanchored`] where the key was not handed, the manifest's
    /// MAC is not the key's, or the anchor does not read or is not begun or
    /// raised; [`Error::Kept`] where the manifest could not be read or
    /// written.
    pub fn anew(&self, cause: &Anew) -> Result<(), Error> {
        let mut held = self.anchored.lock().unwrap_or_else(PoisonError::into_inner);
        let manifest = self.manifest_read(&held)?;
        self.anchored_written(&mut held, manifest, Some(cause))
            .map(drop)
    }

    /// The text of the record `name`, where the manifest takes its file as
    /// it is; none where there is no file. A file gone is no copy put back
    /// -- nothing is opened with a password of before --, and is taken as
    /// gone, as it was before records were held to their anchor: a new
    /// record is made (REQ-SECRETS-80). A record the manifest lists in two
    /// states -- a change cut off, or one whose write failed after it --
    /// is listed in the state its file is in, before it is opened, so that
    /// the other is never taken again.
    ///
    /// # Errors
    ///
    /// [`Error::Unlisted`] where the manifest takes the file in no state it
    /// is in; as [`Keys::manifest`].
    pub(super) fn listed(&self, name: &str) -> Result<Option<String>, Error> {
        let mut held = self.anchored.lock().unwrap_or_else(PoisonError::into_inner);
        let mut manifest = self.manifest(&mut held)?;
        let Some(kept) = self.kept(name)? else {
            return Ok(None);
        };
        let state = Some(person::record_digest(&kept));
        if !manifest.takes(name, state) {
            return Err(Error::Unlisted {
                place: self.directory.join(name),
            });
        }
        if manifest
            .records
            .get(name)
            .is_some_and(|states| states.len() > 1)
        {
            manifest.records.insert(name.to_owned(), vec![state]);
            self.anchored_written(&mut held, manifest, None)?;
        }
        Ok(Some(kept))
    }

    /// What `act` does -- each of `changes`, a record's name and its
    /// file's text after it, none for no file -- listed in the manifest
    /// before it, the file's state as it is and the one after for each,
    /// and after it, the one after alone; each list anchored at its
    /// anchor's next count as it is written and the anchor raised after it.
    /// Cut off anywhere, the manifest takes what the files are; and nothing
    /// put back. A file's state before is read here, under the lock of the
    /// manifest, and held to it: a file another daemon wrote since this one
    /// read it is listed as the manifest lists it, and a copy put back is
    /// refused.
    ///
    /// # Errors
    ///
    /// [`Error::Unlisted`] where the manifest takes a file in no state it
    /// is in; as [`Keys::manifest`]; what `act` said, the manifest then
    /// listing both states until the next change.
    pub(super) fn changed<T>(
        &self,
        changes: &[(&str, Option<&str>)],
        act: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut held = self.anchored.lock().unwrap_or_else(PoisonError::into_inner);
        let mut manifest = self.manifest(&mut held)?;
        for (name, after) in changes {
            let before = self.kept(name)?.as_deref().map(person::record_digest);
            if before.is_some() && !manifest.takes(name, before) {
                return Err(Error::Unlisted {
                    place: self.directory.join(name),
                });
            }
            let after = after.map(person::record_digest);
            manifest.records.insert(
                (*name).to_owned(),
                if before == after {
                    vec![after]
                } else {
                    vec![before, after]
                },
            );
        }
        if manifest.records.len() > person::MOST_RECORDS {
            return Err(self.unanchored(&format!(
                "the manifest would list more than the {} records it holds",
                person::MOST_RECORDS
            )));
        }
        let mut manifest = self.anchored_written(&mut held, manifest, None)?;
        let done = act()?;
        for (name, after) in changes {
            match after.map(person::record_digest) {
                Some(after) => manifest
                    .records
                    .insert((*name).to_owned(), vec![Some(after)]),
                None => manifest.records.remove(*name),
            };
        }
        self.anchored_written(&mut held, manifest, None)?;
        Ok(done)
    }

    /// `manifest` anchored at its anchor's next count -- kept behind it
    /// where an act names the cause `anew` --, written whole, and the anchor
    /// raised to it: only once the manifest is written whole, its directory
    /// synced, so that no counter goes past a manifest a power cut could
    /// still take back; a raise the TPM did not do owed, and done before
    /// the manifest is read again.
    pub(super) fn anchored_written(
        &self,
        held: &mut Held,
        mut manifest: Manifest,
        anew: Option<&Anew>,
    ) -> Result<Manifest, Error> {
        let key = self.records_key(&held.anchored.key)?;
        let unheld = |why: Unheld| self.unanchored(&atomos_error::said(&why));
        let next = atomos_tpm::anchor::next(held.anchored.anchor.as_mut(), manifest.anchored, anew)
            .map_err(unheld)?;
        manifest.anchored = Some(next.count);
        self.write(MANIFEST, &manifest.written(key)?, Existing::Replaced)?;
        atomos_tpm::anchor::raised(held.anchored.anchor.as_mut(), next).map_err(|why| {
            held.owed = Some(next);
            self.unanchored(&atomos_error::said(&Unheld::from(why)))
        })?;
        Ok(manifest)
    }

    /// That the records are not held to their anchor, for `why`.
    pub(super) fn unanchored(&self, why: &str) -> Error {
        Error::Unanchored {
            place: self.directory.clone(),
            why: why.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use atomos_ledger::anchor::{Asked, Reading};
    use atomos_tpm::anchor::{Anchor, Anew, Chip, Holder, Unanchored};
    use atomos_tpm::person;

    use super::super::tests::{
        Done, NOW, StandIn, anchored, guessed, key, keys, lines, opened, password, record,
        resealed, signed_in,
    };
    use super::super::{Anchored, Error, Keys, MANIFEST};

    /// A directory's anchor ([`anchored`]) whose begins and raises the TPM
    /// refuses while `refuses` holds.
    struct Refusing {
        anchor: Box<dyn Holder>,
        refuses: Arc<AtomicBool>,
    }

    impl Holder for Refusing {
        fn read(&mut self) -> Result<Reading, atomos_tpm::Error> {
            self.anchor.read()
        }

        fn asked(&mut self, asked: Asked) -> Result<(), Unanchored> {
            if self.refuses.load(Ordering::SeqCst) {
                return Err(Unanchored::Unbegun(Anchor::PERSONS));
            }
            self.anchor.asked(asked)
        }
    }

    /// A directory's anchor the TPM does not read.
    struct Unread;

    impl Holder for Unread {
        fn read(&mut self) -> Result<Reading, atomos_tpm::Error> {
            Err(atomos_tpm::Error::Missing(Anchor::PERSONS.counter.index()))
        }

        fn asked(&mut self, _: Asked) -> Result<(), Unanchored> {
            Ok(())
        }
    }

    /// Verifies: REQ-VAULT-363. Technique: fault-injection -- a raise the
    /// TPM refuses, and refuses again. Oracle: specification: the raise
    /// left undone is done before the manifest is read again, every record
    /// refused while it cannot be, and the records open as the files are
    /// once it is.
    #[test]
    fn a_raise_the_tpm_refused_is_done_before_the_manifest_is_read_again() {
        let directory = tempfile::tempdir().expect("a directory");
        let place = directory.path();
        let first = opened(&keys(place), "before");
        let refusing = Arc::new(AtomicBool::new(true));
        let held = Keys::new(
            place.to_path_buf(),
            lines(place),
            Box::new(StandIn::default()),
            Anchored {
                anchor: Box::new(Refusing {
                    anchor: anchored(place).anchor,
                    refuses: Arc::clone(&refusing),
                }),
                ..anchored(place)
            },
        );
        let unraised = guessed(&held, 1000, &password("before"), &password("after"), NOW);
        assert!(matches!(unraised, Err(Error::Unanchored { .. })));
        let refused = signed_in(&held, 1000, "before");
        assert!(matches!(refused, Err(Error::Unanchored { .. })));
        refusing.store(false, Ordering::SeqCst);
        assert_eq!(opened(&held, "before"), first);
        assert_eq!(
            format!("{:?}", anchored(place)),
            "Anchored { keyed: true, .. }"
        );
        // The recovery's act, its anchor unread: refused, nothing kept anew.
        assert!(Unread.asked(Asked::Nothing).is_ok());
        let unread = Keys::new(
            place.to_path_buf(),
            lines(place),
            Box::new(StandIn::default()),
            Anchored {
                anchor: Box::new(Unread),
                ..anchored(place)
            },
        );
        let cause = Anew::Recovered {
            chip: Chip::Known,
            by: "SHA256:administrator".to_owned(),
        };
        assert!(matches!(unread.anew(&cause), Err(Error::Unanchored { .. })));
    }

    /// Verifies: REQ-VAULT-363. Technique: boundary -- a file the manifest
    /// does not list, changed; one record past the most. Oracle:
    /// specification: a change of a file in no state the manifest lists is
    /// refused before it is listed, and the manifest never lists more than
    /// it holds.
    #[test]
    fn a_change_of_a_file_put_back_or_past_the_most_records_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let place = directory.path();
        let keys = keys(place);
        opened(&keys, "right");
        let file = record(place, 1000);
        let name = file
            .file_name()
            .and_then(|name| name.to_str())
            .expect("a name");
        std::fs::write(&file, "planted").expect("planted");
        let refused = keys.changed(&[(name, Some("changed"))], || Ok::<(), Error>(()));
        assert!(matches!(refused, Err(Error::Unlisted { place }) if place == file));
        let names: Vec<String> = (0..=person::MOST_RECORDS)
            .map(|n| format!("{n:064x}"))
            .collect();
        let changes: Vec<(&str, Option<&str>)> =
            names.iter().map(|name| (name.as_str(), None)).collect();
        let refused = keys.changed(&changes, || Ok::<(), Error>(()));
        assert!(
            matches!(&refused, Err(Error::Unanchored { why, .. }) if why.contains("more than")),
            "{refused:?}"
        );
    }

    /// A directory's anchor ([`anchored`]) that does the first `raises`
    /// begins and raises asked of it and refuses every one after: a change
    /// cut off before a raise.
    struct Cut {
        anchor: Box<dyn Holder>,
        raises: usize,
    }

    impl Holder for Cut {
        fn read(&mut self) -> Result<Reading, atomos_tpm::Error> {
            self.anchor.read()
        }

        fn asked(&mut self, asked: Asked) -> Result<(), atomos_tpm::anchor::Unanchored> {
            if asked != Asked::Nothing {
                let Some(left) = self.raises.checked_sub(1) else {
                    return Err(atomos_tpm::anchor::Unanchored::Unbegun(
                        atomos_tpm::anchor::Anchor::PERSONS,
                    ));
                };
                self.raises = left;
            }
            self.anchor.asked(asked)
        }
    }

    /// Verifies: REQ-VAULT-363. Technique: fault-injection -- a change of
    /// password cut off before each of its raises, a first record whose
    /// begin is refused. Oracle: specification: cut off anywhere, the records open
    /// with the password before or the one after, and the next change
    /// counts on.
    #[test]
    fn a_change_cut_off_before_any_raise_leaves_records_that_open() {
        for raises in 0..2 {
            let directory = tempfile::tempdir().expect("a directory");
            let place = directory.path();
            let first = opened(&keys(place), "before");
            let cut = Keys::new(
                place.to_path_buf(),
                lines(place),
                Box::new(StandIn::default()),
                Anchored {
                    anchor: Box::new(Cut {
                        anchor: anchored(place).anchor,
                        raises,
                    }),
                    ..anchored(place)
                },
            );
            let refused = guessed(&cut, 1000, &password("before"), &password("after"), NOW);
            assert!(
                matches!(refused, Err(Error::Unanchored { .. })),
                "{refused:?}"
            );
            // Started again: the raise left undone done, and the record as
            // the cut left it opens -- the password before where the cut
            // came before the record was written, the one after else.
            let again = keys(place);
            let (opens, not) = if raises == 0 {
                ("before", "after")
            } else {
                ("after", "before")
            };
            assert_eq!(opened(&again, opens), first, "cut after {raises}");
            assert_eq!(key(signed_in(&again, 1000, not).expect("asked")), None);
            // The next change counts on.
            let next = guessed(&again, 1000, &password(opens), &password("then"), NOW);
            assert_eq!(resealed(next.expect("resealed")), Done::Kept(first));
            assert_eq!(opened(&keys(place), "then"), first);
        }
        // Asked nothing, a cut anchor does nothing.
        let mut idle = Cut {
            anchor: anchored(Path::new("/nonexistent/atomos-persons")).anchor,
            raises: 0,
        };
        idle.asked(Asked::Nothing).expect("nothing asked");
        // A first record whose anchor's begin is refused: nothing written,
        // as the making begins the anchor before its first copy, and the
        // next start makes it.
        let directory = tempfile::tempdir().expect("a directory");
        let place = directory.path();
        let cut = Keys::new(
            place.to_path_buf(),
            lines(place),
            Box::new(StandIn::default()),
            Anchored {
                anchor: Box::new(Cut {
                    anchor: anchored(place).anchor,
                    raises: 0,
                }),
                ..anchored(place)
            },
        );
        assert!(matches!(
            signed_in(&cut, 1000, "right"),
            Err(Error::Unanchored { .. })
        ));
        assert!(!place.join(MANIFEST).exists(), "nothing written");
        let made = opened(&keys(place), "right");
        assert_eq!(opened(&keys(place), "right"), made);
    }
}

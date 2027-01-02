// SPDX-License-Identifier: Apache-2.0

//! What a run keeps across the boots of one image's test (roadmap M0.491):
//! the processors' time as the test began, which the worlds of its tests
//! of steps are sized from, and the images it made once, which every boot
//! after the first takes.

use std::collections::BTreeMap;
use std::sync::Arc;

use atomos_error::Error;

/// What a run keeps across the boots of one image's test: the processors'
/// time as the test began, and the images it made once.
pub(super) struct Kept {
    /// The processors' time as the image's test began, which the processors
    /// the host has to spare for the worlds of its tests of steps are
    /// counted from ([`super::admission`]) -- or why it could not be read,
    /// said only where the image has a test of steps.
    pub(super) since: Result<super::admission::Spent, Arc<Error>>,
    /// The image made for a test from the one that ships, signed, and each
    /// machine's beside it, as the first boot that does not break what it
    /// claims made them: every boot after it -- the worlds of tests of
    /// steps, beside each other -- takes the same bytes, never makes them
    /// again.
    pub(super) images: MadeOnce,
}

impl Kept {
    /// As the image's test begins: the processors' time now, and no image
    /// made yet.
    pub(super) fn began() -> Self {
        Self {
            since: super::admission::Spent::now().map_err(Arc::new),
            images: MadeOnce::default(),
        }
    }
}

/// What a run makes once and every boot after takes: the image made for a
/// test from the one that ships, signed, and each of the project's machines
/// booted beside it, made as its own test boots it -- by the machine, none
/// for the image under test. The worlds of tests of steps boot beside each
/// other, each the images the main world's boot made -- the same bytes,
/// never made again in each, where the processors and the memory a making
/// takes were counted for none of them ([`admission`]). A making that
/// failed is kept by none: the boot after tries again, and says why it
/// failed. Never written anywhere: what it holds may carry the copy of the
/// vault, or a file a test places, which are the run's alone.
///
/// [`admission`]: super::admission
#[derive(Debug, Default)]
pub(super) struct MadeOnce(std::sync::Mutex<BTreeMap<Option<String>, Arc<Vec<u8>>>>);

impl MadeOnce {
    /// The bytes made for `machine` -- a machine beside the image by its
    /// name, none for the image -- made by `make` where none were made yet:
    /// every boot that asks meanwhile waits for the first, and takes what
    /// it made.
    ///
    /// # Errors
    ///
    /// Where `make` fails, as it says.
    pub(super) fn taken(
        &self,
        machine: Option<&str>,
        make: impl FnOnce() -> Result<Vec<u8>, Error>,
    ) -> Result<Arc<Vec<u8>>, Error> {
        // A boot that panicked while it made them left none: the next makes
        // them.
        let mut kept = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let machine = machine.map(str::to_owned);
        if let Some(made) = kept.get(&machine) {
            return Ok(Arc::clone(made));
        }
        let bytes = Arc::new(make()?);
        kept.insert(machine, Arc::clone(&bytes));
        Ok(bytes)
    }

    /// Every image made, let go: once the boots that take them have run --
    /// as the breaking run's boot begins -- so that the run does not hold
    /// them beside the images it makes after, in memory no world's need
    /// counts.
    pub(super) fn forgotten(&self) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

impl super::Boot<'_> {
    /// The image a boot starts from where it is not the one that ships,
    /// signed by the run's own key ([`super::Boot::unsigned`]); none where the
    /// image was fitted for a test already, which is booted as it is. Made
    /// once in a run where it does not break what it claims
    /// ([`MadeOnce`]): the main world's boot makes
    /// it, and its worlds of tests of steps take the same bytes; the
    /// breaking run's boot lets them go.
    pub(super) fn fitted(&self, breaking: bool) -> Result<Option<Arc<Vec<u8>>>, Error> {
        if self.carried.fitted {
            return Ok(None);
        }
        let make = || self.enrolled.signed(&self.unsigned(breaking)?);
        if breaking {
            // The worlds have all run by now: what they took is let go, so
            // that the run does not hold it beside the breaking run's.
            self.kept.images.forgotten();
            return make().map(|bytes| Some(Arc::new(bytes)));
        }
        self.kept.images.taken(None, make).map(Some)
    }

    /// The image made for a test from the one that ships: its root, its
    /// kernel, everything it carries, with the daemon laid over it (Q-184)
    /// -- and the copy of its vault, which is the run's own and so is not
    /// kept, as an image that breaks what it claims is not.
    fn unsigned(&self, breaking: bool) -> Result<Vec<u8>, Error> {
        match (self.shadow, breaking) {
            (None, false) => super::building::fitted_for_a_test(
                self.root,
                (self.path, &self.carried.image.uki),
                self.testd.admitting(self.enrolled.signers()),
                super::booting::stand_ins_for(self.setup, None, self.carried),
            ),
            (shadow, breaking) => self.made(shadow, breaking),
        }
    }
}

#[cfg(test)]
mod tests {
    /// Requirement: the worlds of tests of steps boot the images the main
    /// world's boot made, the same bytes, never made again in each (roadmap
    /// M0.491, the brief's "images once"), the image's and each machine's
    /// beside it apart. Technique: state transition -- none made, made,
    /// taken by boots beside each other, let go -- and error guessing: a
    /// making that failed, or that panicked, keeps nothing. Oracle: a count
    /// of the makings, and the bytes compared.
    #[test]
    fn an_image_made_for_a_test_is_made_once_and_taken_by_every_boot_after() {
        let makings = std::sync::atomic::AtomicUsize::new(0);
        let make = || {
            makings.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(b"MZ, the image made for a test".to_vec())
        };
        let once = super::MadeOnce::default();
        // A making that fails keeps nothing; the next boot makes it again.
        let failed = once
            .taken(None, || {
                Err(atomos_error::Error::message("the disk is full"))
            })
            .map_err(|error| atomos_error::said(error.as_ref()));
        assert_eq!(failed, Err("the disk is full".to_owned()));
        let first = once.taken(None, make).expect("made");
        let taken: Vec<_> = std::thread::scope(|scope| {
            let boots: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| once.taken(None, make).expect("taken")))
                .collect();
            boots
                .into_iter()
                .map(|boot| boot.join().expect("no boot panicked"))
                .collect()
        });
        assert_eq!(makings.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(
            taken
                .iter()
                .all(|bytes| std::sync::Arc::ptr_eq(bytes, &first))
        );
        // A making that panicked keeps nothing either.
        let poisoned = super::MadeOnce::default();
        let panicked = std::thread::scope(|scope| {
            scope
                .spawn(|| poisoned.taken(None, || panic!("a boot that panicked")))
                .join()
        });
        assert!(panicked.is_err());
        assert_eq!(*poisoned.taken(None, make).expect("made after"), *first);
        assert_eq!(makings.load(std::sync::atomic::Ordering::SeqCst), 2);
        // Let go, an image is made again the next time it is asked for.
        once.forgotten();
        let after = once.taken(None, make).expect("made again");
        assert!(!std::sync::Arc::ptr_eq(&after, &first));
        assert_eq!(makings.load(std::sync::atomic::Ordering::SeqCst), 3);
        // A machine beside the image is made once too, apart from it.
        let beside = once.taken(Some("keeper"), make).expect("made");
        assert!(!std::sync::Arc::ptr_eq(&beside, &first));
        let again = once.taken(Some("keeper"), make).expect("taken");
        assert!(std::sync::Arc::ptr_eq(&beside, &again));
        assert_eq!(makings.load(std::sync::atomic::Ordering::SeqCst), 4);
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The ESP as PID 1 repairs it before it is mounted (decision 0067): a
//! rename cut short leaves one file under two names, and the names PID 1
//! forgets are its rule's, written through the one FAT editor
//! (`atomos_fat::edit`).

use atomos_fat::boot::Sector;
use atomos_fat::edit::Editor;
use atomos_fat::medium::{Medium, Source};
use atomos_fat::write::{self as fat, Format, Layout};

/// The most a test reads of a file on a volume it made itself: FAT's
/// largest, as the test knows every file there.
const WHOLE: u32 = u32::MAX;

/// A disk held in memory: what lies where, noughts elsewhere, each write
/// laid over what was, in order.
struct InMemory(std::cell::RefCell<Vec<(u64, Vec<u8>)>>);

impl Source for InMemory {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        bytes.fill(0);
        let end = at.saturating_add(bytes.len() as u64);
        for (from, piece) in self.0.borrow().iter() {
            let (start, stop) = (at.max(*from), end.min(from + piece.len() as u64));
            if start < stop {
                let into = usize::try_from(start - at).expect("in range");
                let out = usize::try_from(start - from).expect("in range");
                let length = usize::try_from(stop - start).expect("in range");
                bytes[into..into + length].copy_from_slice(&piece[out..out + length]);
            }
        }
        Ok(())
    }
}

impl Medium for InMemory {
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        self.0.borrow_mut().push((at, bytes.to_vec()));
        Ok(())
    }

    fn settled(&self) -> Result<(), std::io::Error> {
        Ok(())
    }
}

/// The smallest FAT32 volume atomos's writer makes, holding a version's
/// UKI, its staged copy and another system's loader: what lies where.
fn a_small_esp() -> (u64, Vec<(u64, Vec<u8>)>) {
    let uki = vec![0xA5; 9_000];
    let volume = fat::write(
        &[
            fat::File {
                path: "EFI/Linux/atomos_20261213t1200z+3-0.efi",
                contents: &uki,
            },
            fat::File {
                path: "EFI/Linux/20261213t1200z.new",
                contents: &uki,
            },
            fat::File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: b"another system's",
            },
        ],
        Layout {
            hidden: 0,
            sectors: 600_000,
            sector: Sector::Bytes512,
        },
        &Format::ESP,
    )
    .expect("a volume");
    let pieces = volume
        .pieces
        .iter()
        .map(|piece| (piece.at, piece.bytes.to_vec()))
        .collect();
    (volume.bytes, pieces)
}

proptest::proptest! {
    // Fewer than the tier's count: each case writes a volume of its own, and
    // the fuzz target repair_esp runs the long search.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Verifies: REQ-BOOT-86. Technique: property, fault-injection. Oracle: invariant (no
    /// panic).
    #[test]
    fn a_damaged_esp_is_read_and_repaired_without_a_panic(
        flips in proptest::collection::vec(
            (
                proptest::sample::select(&[0usize, 1, 2, 3][..]),
                0usize..4096,
                proptest::num::u8::ANY,
            ),
            1..48,
        ),
    ) {
        // Bytes of the boot sector, the tables and the directories changed
        // as a failing disk or another tool may leave them: each reading
        // and each repair at a start ends in an answer or an error.
        let (bytes, mut pieces) = a_small_esp();
        let metadata = pieces.len().min(4);
        for (piece, at, value) in flips {
            let piece = &mut pieces[piece % metadata].1;
            let at = at % piece.len();
            piece[at] = value;
        }
        let disk = InMemory(std::cell::RefCell::new(pieces));
        let Ok(mut volume) = Editor::open(&disk, 0, bytes) else {
            return Ok(());
        };
        let _ = volume.file("EFI/Linux/atomos_20261213t1200z+3-0.efi", WHOLE);
        let Ok(sharing) = volume.sharing(atomos_init::esp::BOOT_IMAGES) else {
            return Ok(());
        };
        for set in &sharing {
            for name in atomos_init::esp::forgotten(set, &atomos_init::esp::Started::default()) {
                let _ = volume.forgotten(&format!("{}/{name}", atomos_init::esp::BOOT_IMAGES));
            }
        }
        let _ = volume.put("EFI/Linux/STAGED.NEW", b"a staged UKI");
    }
}

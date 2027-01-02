// SPDX-License-Identifier: Apache-2.0

//! The kernel the stub starts, `.linux`, read as the PE image it is and
//! laid out as it is to be loaded (REQ-BOOT-277): its headers, then each
//! section at its `VirtualAddress`, the bytes the file holds of it and
//! noughts to its `VirtualSize`, in memory of its own `SizeOfImage` long
//! -- not relocated, its entry called where its `AddressOfEntryPoint`
//! says. Where the kernel says it runs with its data not executable
//! ([`atomos_pe::NX_COMPATIBLE`]), each section is given the firmware's
//! memory attributes of what it is: executable code read-only, everything
//! else not executable ([`Plan::protected`]).
//!
//! The plan is worked out here, from the bytes alone, and every part of it
//! held inside the memory it is laid in before the firmware is asked for
//! any: the binding copies and protects what the plan says, and nothing
//! else (`atomos-uefi`).

use alloc::vec::Vec;
use core::ops::Range;

use atomos_pe::{self as pe, Kind};

/// `IMAGE_FILE_MACHINE_AMD64`, the one machine atomos starts.
const MACHINE: u16 = 0x8664;

/// The page the firmware's memory attributes are given by (UEFI 2.11
/// section 7.2, `EFI_PAGE_SIZE`).
pub const PAGE: usize = 4096;

/// The most memory a kernel's image may take loaded: far more than any
/// kernel's, and small enough that no firmware is asked for more than a
/// machine has by a number the file makes up.
pub const LARGEST: usize = 1 << 30;

/// One section as it is laid into the kernel's memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// What of the file is copied: the bytes it holds of the section, no
    /// more than its size loaded.
    pub from: Range<usize>,
    /// Where it is laid, from the image's base, and how far it reaches
    /// loaded: past what is copied, noughts.
    pub at: Range<usize>,
    /// Whether it is code, which runs and is not written.
    pub executable: bool,
}

/// How the kernel is laid into memory of its own and started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// How much memory it takes, `SizeOfImage`.
    pub size: usize,
    /// How much of the file's start is its headers, copied to the image's
    /// base.
    pub headers: usize,
    /// Its sections, in the order of its table.
    pub sections: Vec<Placed>,
    /// Where it starts, from the image's base.
    pub entry: usize,
    /// Whether each section is given the memory attributes of what it is:
    /// the kernel says it runs so, and every section starts on a page.
    pub protected: bool,
}

atomos_error::error! {
    /// Why `.linux` is no kernel the stub starts: each a sentence about "the
    /// kernel".
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// It is no PE image whose headers can be read.
        #[error("the kernel is no PE image: {0}")]
        Unreadable(pe::Error),
        /// It is not for x86-64, or not a 64-bit image.
        #[error("the kernel is not a 64-bit image for x86-64: its machine is {machine:#06x}")]
        Machine {
            /// Its `Machine`.
            machine: u16,
        },
        /// Its sections are aligned to more than a page, which is what memory
        /// of its own is aligned to.
        #[error(
            "the kernel's sections are aligned to {alignment} bytes, more than the {PAGE} of a page \
         it is laid out on"
        )]
        Alignment {
            /// Its `SectionAlignment`.
            alignment: u32,
        },
        /// It takes no memory, or more than any kernel.
        #[error("the kernel says it takes {size} bytes loaded, none or more than {LARGEST}")]
        Size {
            /// Its `SizeOfImage`.
            size: u32,
        },
        /// Its headers run past the file or past the memory it takes.
        #[error("the kernel's headers are {size} bytes, past its file or the memory it takes")]
        Headers {
            /// Its `SizeOfHeaders`.
            size: u32,
        },
        /// A section lies over the headers or a section before it in the
        /// table, or past the memory it takes.
        #[error(
            "the kernel's section {index} lies over its headers or a section before it, or past the \
         memory it takes"
        )]
        Section {
            /// The section's index in its table, from nought.
            index: usize,
        },
        /// Its entry lies in no code.
        #[error("the kernel's entry, {entry:#x} from its base, lies in no section of code")]
        Entry {
            /// Its `AddressOfEntryPoint`.
            entry: u32,
        },
        /// It says it runs with its data not executable, and a section does
        /// not start on a page, which the firmware's attributes are given by.
        #[error(
            "the kernel says it runs with its data not executable, and its section {index} does not \
         start on a page of {PAGE} bytes, which memory is protected by"
        )]
        Unaligned {
            /// The section's index in its table, from nought.
            index: usize,
        },
    }
}

// The PE reader's refusal is said in the kernel's own text alone, never a
// source: the stub's one reader of it is its console's line (§6 causes, a
// text only read).
impl From<pe::Error> for Error {
    fn from(error: pe::Error) -> Self {
        Self::Unreadable(error)
    }
}

/// How `kernel`, the bytes of `.linux`, is laid into memory and started.
///
/// # Errors
///
/// [`Error`], naming what of the kernel does not hold.
pub fn plan(kernel: &[u8]) -> Result<Plan, Error> {
    let headers = pe::read(kernel)?;
    let machine = headers.file_header.machine;
    let optional = &headers.optional_header;
    if machine != MACHINE || optional.kind != Kind::Pe32Plus {
        return Err(Error::Machine { machine });
    }
    let size = optional.size_of_image as usize;
    if size == 0 || size > LARGEST {
        return Err(Error::Size {
            size: optional.size_of_image,
        });
    }
    let header_size = optional.size_of_headers as usize;
    if header_size > kernel.len() || header_size > size {
        return Err(Error::Headers {
            size: optional.size_of_headers,
        });
    }
    if optional.section_alignment as usize > PAGE {
        return Err(Error::Alignment {
            alignment: optional.section_alignment,
        });
    }
    let protected = optional.dll_characteristics & pe::NX_COMPATIBLE != 0;
    let mut sections = Vec::new();
    // Where the headers or the last section laid end: each section lies
    // past it, so that no byte is laid twice.
    let mut reached = header_size;
    for (index, section) in headers.sections.iter().enumerate() {
        let start = section.virtual_address as usize;
        let loaded = section.virtual_size as usize;
        let copied = section.data.len().min(loaded);
        let end = start.checked_add(loaded);
        if start < reached || end.is_none_or(|end| end > size) {
            return Err(Error::Section { index });
        }
        reached = start + loaded;
        if protected && !start.is_multiple_of(PAGE) {
            return Err(Error::Unaligned { index });
        }
        let from = section.range();
        sections.push(Placed {
            from: from.start..from.start + copied,
            at: start..start + loaded,
            executable: section.characteristics & pe::EXECUTABLE != 0,
        });
    }
    let entry = optional.address_of_entry_point as usize;
    if !sections
        .iter()
        .any(|placed| placed.executable && placed.at.contains(&entry))
    {
        return Err(Error::Entry {
            entry: optional.address_of_entry_point,
        });
    }
    Ok(Plan {
        size,
        headers: header_size,
        sections,
        entry,
        protected,
    })
}

impl Plan {
    /// Lays the kernel `kernel`, the bytes it was planned from, into
    /// `memory`, [`Plan::size`] bytes of its own: the headers, each
    /// section's bytes, noughts everywhere else.
    ///
    /// `memory` shorter than the plan is laid as far as it reaches: the
    /// binding hands memory of the plan's size alone.
    pub fn lay(&self, kernel: &[u8], memory: &mut [u8]) {
        memory.fill(0);
        let copy = |memory: &mut [u8], to: usize, from: &Range<usize>| {
            let from = kernel.get(from.clone()).unwrap_or_default();
            let to = memory.get_mut(to..).unwrap_or_default();
            to.iter_mut().zip(from).for_each(|(to, from)| *to = *from);
        };
        copy(memory, 0, &(0..self.headers));
        for placed in &self.sections {
            copy(memory, placed.at.start, &placed.from);
        }
    }

    /// The ranges of the image, from its base, each with whether it runs:
    /// every section's pages, rounded up to whole pages, where the plan is
    /// [`Plan::protected`]; none otherwise.
    #[must_use]
    pub fn protections(&self) -> Vec<(Range<usize>, bool)> {
        if !self.protected {
            return Vec::new();
        }
        self.sections
            .iter()
            .filter(|placed| !placed.at.is_empty())
            .map(|placed| {
                let end = placed.at.end.div_ceil(PAGE) * PAGE;
                (
                    placed.at.start..end.min(self.size.div_ceil(PAGE) * PAGE),
                    placed.executable,
                )
            })
            .collect()
    }
}

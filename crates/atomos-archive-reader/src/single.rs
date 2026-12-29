// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/fr-command-cfile.c`; its behaviour alone, in Rust, decoded by
//! atomos's bounded decoder rather than a command-line program.
//!
//! One compressed file, which holds one entry (upstream's
//! `src/fr-command-cfile.c`). The reader is handed a descriptor and knows
//! no name: the engine names the entry as the file without its extension.
//! Its size is not listed: only decompressing it says it, and gzip's
//! trailer counts it modulo 4 GiB.

use std::io::BufReader;

use atomos_archive_manager_model::format::Compression;
use atomos_archive_manager_model::protocol::{Answer, Failure, Member, MemberKind, Named};

use crate::channel::Channel;
use crate::decoding;
use crate::serve::{Read, Source, Step};

/// The one member, a file at place 0 with no name, size or time of its
/// own, answered on `channel`; one place.
pub(crate) fn list(channel: &Channel) -> Result<u64, Step> {
    channel.answer(&Answer::Member(Member {
        position: 0,
        kind: MemberKind::File,
        name: Named::default(),
        link: Named::default(),
        size: None,
        packed: None,
        modified: None,
        mode: None,
        encrypted: false,
    }))?;
    Ok(1)
}

/// The one entry, decompressed, where `read` chose it and nothing else.
pub(crate) fn read(
    source: Source<'_, '_>,
    compression: Compression,
    read: &mut Read<'_>,
) -> Result<(), Step> {
    if read.chosen != [0] {
        return Err(Step::Failed(Failure::Changed));
    }
    let mut decoded = decoding::decoder(compression, BufReader::new(source), decoding::STREAMED);
    read.entry(0, &mut decoded)
}

// SPDX-License-Identifier: Apache-2.0
//
// From rar-reader 0.1.0 by Josh Lambert, under the 2-clause BSD licence
// (its notice is in this crate's ATTRIBUTION.md). Adopted and changed for
// atomos as decision 0339 records.

//! An archive: its volumes read and their entries listed, each entry's
//! parts across volumes joined, the whole held to its bounds; and one
//! entry's data extracted, its size and its CRC-32 held to its header's.

use std::io::{self, Read, Seek, Write};

use super::entry::{Entry, Stored};
use super::packed::Packed;
use super::{Error, Format, Unsupported, rar4, rar5, signature};
use crate::limits::Limits;

/// One file header's share of an entry: the whole of it, or one volume's
/// part of an entry split across volumes.
#[derive(Debug)]
pub(crate) struct Part {
    /// What the header says of the entry.
    pub(crate) entry: Entry,
    /// Where its data lies.
    pub(crate) stored: Stored,
    /// Whether it continues a part in the volume before.
    pub(crate) split_before: bool,
    /// Whether it continues in the volume after.
    pub(crate) split_after: bool,
}

/// What one volume holds.
#[derive(Debug, Default)]
pub(crate) struct VolumeScan {
    /// Its entries' parts, in order.
    pub(crate) parts: Vec<Part>,
    /// Whether its main header says it is a volume of a set.
    pub(crate) is_volume: bool,
    /// Whether its main header says the archive is solid.
    pub(crate) solid: bool,
    /// Its index in the set, 0 for the first, where it says one.
    pub(crate) volume_number: Option<u32>,
    /// Whether its end of archive says another volume follows, where it
    /// has an end that says.
    pub(crate) more_volumes: Option<bool>,
}

/// Where an entry's data goes: written on, counted and held to the size
/// its header states, which no byte passes, and its CRC-32 computed.
pub(crate) struct Sink<'a> {
    /// Where the bytes go; nowhere for an entry a solid stream passes on
    /// the way to another.
    out: Option<&'a mut dyn Write>,
    /// The entry's name, for an error.
    name: &'a str,
    /// The CRC-32's register over what was written so far.
    crc: u32,
    /// How many bytes were written.
    written: u64,
    /// How many the entry's header states.
    stated: u64,
}

impl<'a> Sink<'a> {
    /// A sink that writes the entry `name`, `stated` bytes, to `out`.
    pub(crate) fn new(out: Option<&'a mut dyn Write>, name: &'a str, stated: u64) -> Self {
        Self {
            out,
            name,
            crc: !0,
            written: 0,
            stated,
        }
    }

    /// Writes `data` on, refused where it would pass the stated size.
    ///
    /// # Errors
    ///
    /// [`Error::Size`] past the stated size, [`Error::Write`] where the
    /// writer fails.
    pub(crate) fn put(&mut self, data: &[u8]) -> Result<(), Error> {
        let found = self.written.saturating_add(data.len() as u64);
        if found > self.stated {
            return Err(Error::Size {
                name: self.name.to_owned(),
                stated: self.stated,
                found,
            });
        }
        self.crc = atomos_checksum::IEEE.update(self.crc, data);
        if let Some(out) = &mut self.out {
            out.write_all(data).map_err(|source| Error::Write {
                name: self.name.to_owned(),
                source,
            })?;
        }
        self.written = found;
        Ok(())
    }

    /// The data written whole: its stated size, and its CRC-32 where the
    /// header stores one.
    pub(crate) fn finish(self, crc32: Option<u32>) -> Result<u64, Error> {
        if self.written != self.stated {
            return Err(Error::Size {
                name: self.name.to_owned(),
                stated: self.stated,
                found: self.written,
            });
        }
        match crc32 {
            Some(stored) if stored != !self.crc => Err(Error::Checksum {
                name: self.name.to_owned(),
                stored,
                computed: !self.crc,
            }),
            _ => Ok(self.written),
        }
    }
}

/// The RAR 5 decoder a solid stream keeps between its entries.
#[derive(Debug)]
struct SolidState {
    /// The decoder, its window as the last entry decoded left it.
    decoder: rar5::Decoder,
    /// The entry its stream begins with.
    start: usize,
    /// The entry after the last one decoded.
    next: usize,
}

/// A RAR archive: its entries, listed as it was read, and the volumes
/// their data lies in.
pub struct Archive<R> {
    /// The volumes, the first first.
    volumes: Vec<R>,
    /// The entries, in the archive's order.
    entries: Vec<Entry>,
    /// Where each entry's data lies, in the same order.
    stored: Vec<Stored>,
    /// For each entry, the nearest compressed entry before it that begins
    /// a solid stream: where a RAR 5 solid entry's stream begins.
    starts: Vec<Option<usize>>,
    /// RAR 4 or RAR 5.
    format: Format,
    /// Whether the main header says the archive is solid.
    solid: bool,
    /// The bounds it was read under, which extraction keeps.
    limits: Limits,
    /// The decoder a RAR 5 solid stream left, to go on from.
    solid_state: Option<SolidState>,
    /// The RAR 5 stream that could not be decoded, and where: its later
    /// entries are refused at once rather than decoded again up to there.
    broken: Option<Broken>,
}

/// Where a RAR 5 stream could not be decoded.
#[derive(Debug, Clone, Copy)]
struct Broken {
    /// The entry the stream begins with.
    start: usize,
    /// The entry whose data could not be decoded, or whose size it missed.
    at: usize,
}

impl<R> std::fmt::Debug for Archive<R> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Archive")
            .field("format", &self.format)
            .field("entries", &self.entries)
            .field("volumes", &self.volumes.len())
            .field("solid", &self.solid)
            .finish_non_exhaustive()
    }
}

impl<R> Archive<R> {
    /// Its files, directories and links, in the archive's order.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// RAR 4 or RAR 5.
    #[must_use]
    pub fn format(&self) -> Format {
        self.format
    }

    /// Whether its main header says it is solid.
    #[must_use]
    pub fn is_solid(&self) -> bool {
        self.solid
    }

    /// How many volumes it spans.
    #[must_use]
    pub fn volumes(&self) -> usize {
        self.volumes.len()
    }
}

/// The archive `first` holds, and the volumes `next` hands after it, read
/// under `limits` (the module's [`read_volumes`](super::read_volumes)).
pub(crate) fn read<R, F>(mut first: R, mut next: F, limits: &Limits) -> Result<Archive<R>, Error>
where
    R: Read + Seek,
    F: FnMut(u32) -> Result<Option<R>, io::Error>,
{
    let base = first.stream_position()?;
    let (format, start) = signature::locate(&mut first, base)?;
    let scan = |source: &mut R, start: u64, volume: u32, count: usize| match format {
        Format::Rar4 => rar4::header::scan_volume(source, start, volume, limits, count),
        Format::Rar5 => rar5::header::scan_volume(source, start, volume, limits, count),
    };
    let mut volumes = vec![first];
    let opening = scan(&mut volumes[0], start, 0, 0)?;
    if opening.parts.first().is_some_and(|part| part.split_before) {
        return Err(Error::NotFirst { found: 1 });
    }
    if let Some(found) = opening.volume_number.filter(|&found| found != 0) {
        return Err(Error::NotFirst { found });
    }
    let solid = opening.solid;
    let mut count = opening.parts.len();
    let mut scans = vec![opening];
    while let Some(last) = scans.last() {
        let pending = last.parts.last().is_some_and(|part| part.split_after);
        let more = last.is_volume && last.more_volumes.unwrap_or(true);
        if !pending && !more {
            break;
        }
        // The next volume's index, refused past the bound -- and past a
        // `u32`, which no set within any bound the memory allows reaches.
        let index = u32::try_from(volumes.len())
            .ok()
            .filter(|_| volumes.len() < limits.volumes)
            .ok_or(Error::Volumes {
                limit: limits.volumes,
            })?;
        let must = pending || last.more_volumes == Some(true);
        let Some(mut source) = next(index).map_err(|source| Error::Volume {
            volume: index,
            source,
        })?
        else {
            if must {
                return Err(Error::MissingVolume { volume: index });
            }
            break;
        };
        let start = source.stream_position()?;
        if signature::at(&mut source, start)? != Some(format) {
            return Err(Error::Malformed {
                structure: "next volume",
                fault: "does not begin with its set's signature",
            });
        }
        let following = scan(&mut source, start, index, count)?;
        if let Some(found) = following.volume_number.filter(|&found| found != index) {
            return Err(Error::WrongVolume {
                expected: index,
                found,
            });
        }
        if !following.is_volume {
            return Err(Error::Malformed {
                structure: "next volume",
                fault: "is not marked as a volume of a set",
            });
        }
        count += following.parts.len();
        volumes.push(source);
        scans.push(following);
    }
    let (entries, stored) = joined(scans)?;
    bounded(&entries, &stored, limits)?;
    let starts = stream_starts(&entries, &stored);
    Ok(Archive {
        volumes,
        entries,
        stored,
        starts,
        format,
        solid,
        limits: *limits,
        solid_state: None,
        broken: None,
    })
}

/// The entries of every volume, each entry's parts joined into one.
fn joined(scans: Vec<VolumeScan>) -> Result<(Vec<Entry>, Vec<Stored>), Error> {
    let mut entries = Vec::new();
    let mut stored = Vec::new();
    let mut pending: Option<(Entry, Stored)> = None;
    for part in scans.into_iter().flat_map(|scan| scan.parts) {
        let whole = if part.split_before {
            let (mut entry, mut data) = pending.take().ok_or(Error::Malformed {
                structure: "volume",
                fault: "begins with the part of an entry whose beginning no volume before holds",
            })?;
            if entry.raw_name != part.entry.raw_name {
                return Err(Error::Malformed {
                    structure: "volume",
                    fault: "continues an entry under another name",
                });
            }
            // Every part says what the whole is: a part that says another
            // size, method, dictionary or encryption is another entry's.
            if (
                entry.size,
                entry.encrypted,
                data.method,
                data.window,
                data.version,
            ) != (
                part.entry.size,
                part.entry.encrypted,
                part.stored.method,
                part.stored.window,
                part.stored.version,
            ) {
                return Err(Error::Malformed {
                    structure: "volume",
                    fault: "continues an entry with another size, method, dictionary or encryption than its beginning",
                });
            }
            data.segments.extend(part.stored.segments);
            entry.compressed = entry.compressed.saturating_add(part.entry.compressed);
            entry.last_volume = part.entry.last_volume;
            entry.crc32 = part.entry.crc32;
            entry.blake2sp = part.entry.blake2sp;
            (entry, data)
        } else {
            // An entry said to continue that does not is listed as far as
            // it goes; its data then falls short of its size.
            if let Some((entry, data)) = pending.take() {
                entries.push(entry);
                stored.push(data);
            }
            (part.entry, part.stored)
        };
        if part.split_after {
            pending = Some(whole);
        } else {
            entries.push(whole.0);
            stored.push(whole.1);
        }
    }
    if let Some((entry, data)) = pending {
        entries.push(entry);
        stored.push(data);
    }
    Ok((entries, stored))
}

/// Whether every file is within `limits`: its size, the sizes of all
/// together, and the ratio of what it expands to to what it stores -- in a
/// RAR 5 solid stream, of the stream from its first entry to it, which is
/// what extracting it decodes.
fn bounded(entries: &[Entry], stored: &[Stored], limits: &Limits) -> Result<(), Error> {
    let mut expanded = 0u64;
    let mut stream = (0u64, 0u64);
    for (entry, data) in entries.iter().zip(stored) {
        if !entry.is_file() {
            continue;
        }
        if entry.size > limits.entry_bytes {
            return Err(Error::Large {
                name: entry.name.clone(),
                limit: limits.entry_bytes,
            });
        }
        expanded = expanded.saturating_add(entry.size);
        if expanded > limits.expanded_bytes {
            return Err(Error::Expanded {
                limit: limits.expanded_bytes,
            });
        }
        if is_stored(data) {
            continue;
        }
        if !entry.solid {
            stream = (0, 0);
        }
        stream = (
            stream.0.saturating_add(entry.size),
            stream.1.saturating_add(entry.compressed),
        );
        if stream.0 > stream.1.saturating_mul(limits.ratio) {
            return Err(Error::Ratio {
                name: entry.name.clone(),
                limit: limits.ratio,
            });
        }
    }
    Ok(())
}

/// Whether an entry's data is stored as it is.
fn is_stored(data: &Stored) -> bool {
    match data.format {
        Format::Rar4 => data.method == rar4::STORED,
        Format::Rar5 => data.method == 0,
    }
}

impl<R: Read + Seek> Archive<R> {
    /// Writes the data of the entry of `index` to `out` and answers how
    /// many bytes it has: decoded, held to the size its header states and
    /// to its CRC-32 where it stores one. In a RAR 5 solid stream the
    /// entries before it are decoded too, their data written nowhere; in
    /// the archive's order each is decoded once.
    ///
    /// Bytes already written are no entry's where it fails: a caller writes
    /// to a place of its own and keeps it only where this succeeds.
    ///
    /// # Errors
    ///
    /// [`Error::NoEntry`], [`Error::NotFile`], [`Error::Encrypted`];
    /// [`Error::Size`] and [`Error::Checksum`] for data that is not what
    /// its header says; [`Error::Write`] where `out` fails; and
    /// [`Error::Entry`], with why, where the data cannot be decoded.
    pub fn extract(&mut self, index: usize, out: &mut dyn Write) -> Result<u64, Error> {
        let entry = self.entries.get(index).ok_or(Error::NoEntry { index })?;
        if !entry.is_file() {
            return Err(Error::NotFile {
                name: entry.name.clone(),
            });
        }
        if entry.encrypted {
            return Err(Error::Encrypted {
                name: entry.name.clone(),
            });
        }
        let name = entry.name.clone();
        let (stated, crc32) = (entry.size, entry.crc32);
        let mut sink = Sink::new(Some(out), &name, stated);
        let decoded = self.decode(index, &mut sink);
        let finished = decoded.and_then(|()| sink.finish(crc32));
        match &finished {
            // Decoded to its size, the window is sound, whatever the data's
            // CRC-32: the stream goes on from it.
            Ok(_) | Err(Error::Checksum { .. }) => {}
            // A decoding refused, or short of its size, leaves no window
            // worth going on from; the stream is marked broken where its
            // data is at fault, at the latest when it is passed again.
            Err(_) => self.solid_state = None,
        }
        finished.map_err(|error| match error {
            Error::Size { .. }
            | Error::Checksum { .. }
            | Error::Write { .. }
            | Error::Encrypted { .. } => error,
            other => Error::Entry {
                name: name.clone(),
                source: Box::new(other),
            },
        })
    }

    /// Decodes the entry of `index` into `sink`.
    fn decode(&mut self, index: usize, sink: &mut Sink<'_>) -> Result<(), Error> {
        let (entry, data) = (&self.entries[index], &self.stored[index]);
        if is_stored(data) {
            if entry.compressed != entry.size {
                return Err(Error::Malformed {
                    structure: "stored entry",
                    fault: "stores another number of bytes than its size",
                });
            }
            return unstore(&mut Packed::new(&mut self.volumes, &data.segments), sink);
        }
        match data.format {
            Format::Rar4 => {
                if !(rar4::STORED..=rar4::BEST).contains(&data.method) {
                    return Err(Error::Unsupported(Unsupported::Method(data.method)));
                }
                if entry.solid {
                    return Err(Error::Unsupported(Unsupported::Rar4Solid));
                }
                if entry.unpack_version < 29 {
                    return Err(Error::Unsupported(Unsupported::OldCompression(
                        entry.unpack_version,
                    )));
                }
                let mut input = Packed::new(&mut self.volumes, &data.segments);
                rar4::decode(&mut input, entry.size, &self.limits, sink)
            }
            Format::Rar5 => {
                if data.method > 5 {
                    return Err(Error::Unsupported(Unsupported::Method(data.method)));
                }
                if data.version != 0 {
                    return Err(Error::Unsupported(Unsupported::Rar5Version(data.version)));
                }
                self.rar5_decode(index, sink)
            }
        }
    }

    /// Decodes a RAR 5 compressed entry, and in a solid stream the entries
    /// before it the stream's state has not passed yet.
    fn rar5_decode(&mut self, index: usize, sink: &mut Sink<'_>) -> Result<(), Error> {
        let (entries, stored) = (&self.entries, &self.stored);
        if !(self.solid && entries[index].solid) {
            self.solid_state = None;
            let mut decoder = rar5::Decoder::new(stored[index].window, &self.limits)?;
            let mut input = Packed::new(&mut self.volumes, &stored[index].segments);
            decoder
                .decode_file(
                    &mut input,
                    entries[index].size,
                    stored[index].window,
                    false,
                    sink,
                )
                .map_err(|error| broken_at(&mut self.broken, index, index, error))?;
            // The state of the stream this entry begins: kept for an entry
            // after it whose stream begins here, which one of no data never
            // begins (`stream_starts`).
            self.solid_state = Some(SolidState {
                decoder,
                start: index,
                next: index + 1,
            });
            return Ok(());
        }
        let start = self.starts[index].ok_or(Error::Malformed {
            structure: "solid stream",
            fault: "continues from no entry before it",
        })?;
        if let Some(broken) = self.broken
            && broken.start == start
            && broken.at < index
        {
            let failed = &entries[broken.at];
            return Err(if failed.encrypted {
                Error::Encrypted {
                    name: failed.name.clone(),
                }
            } else {
                Error::Broken {
                    failed: failed.name.clone(),
                }
            });
        }
        let kept = self
            .solid_state
            .take()
            .filter(|state| state.start == start && state.next <= index);
        let mut state = match kept {
            Some(state) => state,
            // The state of another stream, or of this one past the entry, is
            // dropped before the new window is made: never two windows.
            None => SolidState {
                decoder: rar5::Decoder::new(stored[start].window, &self.limits)?,
                start,
                next: start,
            },
        };
        for before in state.next..index {
            let (entry, data) = (&entries[before], &stored[before]);
            if !in_window(entry, data) {
                continue;
            }
            if entry.encrypted {
                self.broken = Some(Broken { start, at: before });
                return Err(Error::Encrypted {
                    name: entry.name.clone(),
                });
            }
            let mut passed = Sink::new(None, &entry.name, entry.size);
            let mut input = Packed::new(&mut self.volumes, &data.segments);
            state
                .decoder
                .decode_file(
                    &mut input,
                    entry.size,
                    data.window,
                    before != start,
                    &mut passed,
                )
                .and_then(|()| passed.finish(None).map(drop))
                .map_err(|error| broken_at(&mut self.broken, start, before, error))?;
        }
        let mut input = Packed::new(&mut self.volumes, &stored[index].segments);
        state
            .decoder
            .decode_file(
                &mut input,
                entries[index].size,
                stored[index].window,
                index != start,
                sink,
            )
            .map_err(|error| broken_at(&mut self.broken, start, index, error))?;
        state.next = index + 1;
        self.solid_state = Some(state);
        Ok(())
    }
}

/// `error`, which decoding the entry `at` of the stream beginning with
/// `start` ended in, the stream marked `broken` there where the data is at
/// fault -- not where the caller's writer failed.
fn broken_at(broken: &mut Option<Broken>, start: usize, at: usize, error: Error) -> Error {
    if !matches!(error, Error::Write { .. }) {
        *broken = Some(Broken { start, at });
    }
    error
}

/// Copies a stored entry's bytes.
fn unstore<R: Read + Seek>(input: &mut Packed<'_, R>, sink: &mut Sink<'_>) -> Result<(), Error> {
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let read = input.read(&mut chunk)?;
        if read == 0 {
            return Ok(());
        }
        sink.put(&chunk[..read])?;
    }
}

/// Whether a RAR 5 entry passes through the window of its solid stream:
/// a file compressed with data stored.
fn in_window(entry: &Entry, data: &Stored) -> bool {
    entry.is_file() && data.method != 0 && entry.compressed > 0
}

/// For each entry, the nearest compressed entry before it that continues
/// no other -- where a solid stream that reaches it begins -- found once,
/// so that an extraction looks it up rather than searching back.
fn stream_starts(entries: &[Entry], stored: &[Stored]) -> Vec<Option<usize>> {
    let mut last = None;
    let mut starts = Vec::with_capacity(entries.len());
    for (index, (entry, data)) in entries.iter().zip(stored).enumerate() {
        starts.push(last);
        if in_window(entry, data) && !entry.solid {
            last = Some(index);
        }
    }
    starts
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::{Error, Sink};

    #[test]
    fn a_sink_refuses_a_byte_past_its_stated_size_and_writes_none_of_it() {
        let mut out = Vec::new();
        let writer: &mut dyn Write = &mut out;
        let mut sink = Sink::new(Some(writer), "a.txt", 3);
        sink.put(b"ab")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let refusal = sink.put(b"cd").expect_err("a byte past the stated size");
        assert!(
            matches!(&refusal, Error::Size { name, stated: 3, found: 4 } if name == "a.txt"),
            "{}",
            atomos_error::said(&refusal)
        );
        assert_eq!(
            refusal.to_string(),
            "the RAR archive's entry `a.txt` states 3 bytes, and its data 4"
        );
        // Fewer bytes than stated: the data is not whole.
        let short = sink
            .finish(None)
            .expect_err("a byte short of the stated size");
        assert!(
            matches!(&short, Error::Size { name, stated: 3, found: 2 } if name == "a.txt"),
            "{}",
            atomos_error::said(&short)
        );
        assert_eq!(out, b"ab");
    }

    #[test]
    fn a_sink_that_took_its_stated_size_is_whole_where_its_crc_is_the_data_s() {
        let mut sink = Sink::new(None, "a.txt", 3);
        sink.put(b"abc")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let whole = sink
            .finish(Some(atomos_checksum::IEEE.checksum(b"abc")))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(whole, 3);
    }
}

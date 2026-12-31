// SPDX-License-Identifier: Apache-2.0

//! The one PE header reader, `atomos_pe`, held where the UKI is made to
//! what GNU objdump reads of Debian's own stub, a UKI made on it and that
//! UKI signed. The reader's own tests are `atomos-pe`'s.

mod common;

use atomos_pe::{self as pe, Kind};

/// What objdump says of a PE image: the text of `objdump -p -h`.
fn objdump(path: &std::path::Path) -> String {
    let out = atomos_testkit::run::command("objdump")
        .arg("-p")
        .arg("-h")
        .arg(path)
        .output()
        .expect("objdump is installed; the mechanism stage checks for it");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("text")
}

/// The hexadecimal number objdump gives `key` on a line of its own.
fn said(text: &str, key: &str) -> u64 {
    text.lines()
        .find_map(|line| {
            let mut words = line.split_whitespace();
            if words.next() != Some(key) {
                return None;
            }
            words.next().map(|value| value.trim_start_matches("0x"))
        })
        .and_then(|value| u64::from_str_radix(value, 16).ok())
        .unwrap_or_else(|| panic!("objdump says no {key}:\n{text}"))
}

/// What `headers` say of each field objdump prints, as objdump prints it.
fn agreed(text: &str, headers: &pe::Headers<'_>) {
    let optional = &headers.optional_header;
    assert_eq!(
        text.lines()
            .find_map(|line| line.strip_prefix("Magic"))
            .map(str::trim),
        Some(match optional.kind {
            Kind::Pe32 => "010b\t(PE32)",
            Kind::Pe32Plus => "020b\t(PE32+)",
        })
    );
    assert_eq!(
        said(text, "Characteristics"),
        u64::from(headers.file_header.characteristics)
    );
    for (key, value) in [
        ("SizeOfInitializedData", optional.size_of_initialised_data),
        ("SectionAlignment", optional.section_alignment),
        ("FileAlignment", optional.file_alignment),
        ("SizeOfImage", optional.size_of_image),
        ("SizeOfHeaders", optional.size_of_headers),
        ("CheckSum", optional.checksum),
    ] {
        assert_eq!(said(text, key), u64::from(value), "{key}");
    }
    assert_eq!(
        said(text, "NumberOfRvaAndSizes"),
        optional.directories.len() as u64
    );
    let directories: Vec<(u64, u64)> = text
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                ["Entry", _, address, size, ..] => Some((
                    u64::from_str_radix(address, 16).ok()?,
                    u64::from_str_radix(size, 16).ok()?,
                )),
                _ => None,
            }
        })
        .collect();
    let ours: Vec<(u64, u64)> = optional
        .directories
        .iter()
        .map(|directory| {
            (
                u64::from(directory.virtual_address),
                u64::from(directory.size),
            )
        })
        .collect();
    assert_eq!(directories, ours, "the data directories");
    // The section table: objdump's address is the image's base and the
    // section's, its size what is loaded of what the file holds.
    let base = said(text, "ImageBase");
    let sections: Vec<(String, u64, u64, u64)> = text
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                [index, name, size, address, _, offset, alignment]
                    if index.parse::<usize>().is_ok() && alignment.starts_with("2**") =>
                {
                    Some((
                        (*name).to_owned(),
                        u64::from_str_radix(size, 16).ok()?,
                        u64::from_str_radix(address, 16).ok()? - base,
                        u64::from_str_radix(offset, 16).ok()?,
                    ))
                }
                _ => None,
            }
        })
        .collect();
    let ours: Vec<(String, u64, u64, u64)> = headers
        .sections
        .iter()
        .map(|section| {
            let end = section.name.iter().position(|byte| *byte == 0).unwrap_or(8);
            (
                String::from_utf8_lossy(&section.name[..end]).into_owned(),
                u64::from(section.virtual_size.min(section.size_of_raw_data)),
                u64::from(section.virtual_address),
                u64::from(section.pointer_to_raw_data),
            )
        })
        .collect();
    assert_eq!(sections, ours, "the section table");
}

/// Verifies: REQ-IMAGE-323. Technique: differential. Oracle: reference.
/// What the reader says of Debian's own stub (systemd-boot-efi 257), of a
/// UKI made on it and of that UKI signed -- the file header's
/// characteristics, the optional header's kind, sizes, alignments and
/// checksum, every data directory, the certificate table's among them, and
/// every section's name, size, address and place in the file -- is what
/// GNU objdump reads of them. Held to: binutils' objdump.
#[test]
#[ignore = "an oracle: needs objdump, and the mechanism stage runs it"]
fn objdump_and_the_pe_reader_agree_on_debian_s_stub_a_uki_and_its_signature() {
    use atomos_boot_disk::uki::{self, Payload, Section};
    let stub = std::fs::read("/usr/lib/systemd/boot/efi/linuxx64.efi.stub")
        .expect("systemd-boot-efi's stub");
    let (mut made, open) = uki::open(
        &stub,
        &[
            Payload {
                section: Section::OsRelease,
                data: b"ID=atomos\n",
            },
            Payload {
                section: Section::Cmdline,
                data: b"quiet",
            },
        ],
        Section::Initrd,
        &[],
    )
    .expect("laid out on the stub");
    made.extend_from_slice(&[0x5A; 3000]);
    let made = open.close(made).expect("a UKI");
    let signed = atomos_image::authenticode::unsigned(made.clone())
        .expect("signable")
        .signed(b"a SignedData, in the real thing")
        .expect("fits");
    let place = common::place("objdump");
    for (name, bytes) in [
        ("stub.efi", &stub),
        ("uki.efi", &made),
        ("signed.efi", &signed),
    ] {
        let path = place.path().join(name);
        std::fs::write(&path, bytes).expect("written");
        let headers = pe::read(bytes)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        agreed(&objdump(&path), &headers);
    }
    let table = pe::read(&signed)
        .expect("signed")
        .optional_header
        .directories[4];
    assert_eq!(
        table.virtual_address as usize + table.size as usize,
        signed.len(),
        "the signature's table, which objdump read too, ends the file"
    );
}

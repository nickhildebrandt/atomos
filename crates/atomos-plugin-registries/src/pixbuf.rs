// SPDX-License-Identifier: Apache-2.0

//! gdk-pixbuf's image loaders: the `loaders.cache` that
//! `gdk-pixbuf-query-loaders` writes and gdk-pixbuf 2.44.8 reads
//! (`gdk-pixbuf/queryloaders.c:176-217`, `gdk-pixbuf/gdk-pixbuf-io.c:378-561`).
//!
//! ```text
//! "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader_svg.so"
//! "svg" 6 "gdk-pixbuf" "Scalable Vector Graphics" "LGPL"
//! "image/svg+xml" "image/svg" ""
//! "svg" "svgz" "svg.gz" ""
//! " <svg" "*    " 100
//!
//! ```
//!
//! An entry a loader: its module, its format's name, flags, domain,
//! description and licence, its MIME types, its extensions, and a line for
//! each signature, ended by a blank line. gdk-pixbuf opens a module when
//! its format is first asked for, by the MIME type GIO guesses
//! (`:987-1027`).
//!
//! Read as the writer writes it: gdk-pixbuf's own reader takes a word
//! without quotes as the string before it, an entry without its lines,
//! and drops the last entry where no blank line ends it (P11, P13, P14);
//! each is refused here.

/// One loader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loader {
    /// Its module's path.
    pub module: String,
    /// Its format's name.
    pub name: String,
    /// The MIME types it reads, in order.
    pub mime_types: Vec<String>,
    /// Its files' extensions, in order.
    pub extensions: Vec<String>,
}

atomos_error::error! {
    /// Why a text is no cache gdk-pixbuf reads as it is written.
    #[error("line {line}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// The line, from 1.
        pub line: usize,
        /// What is wrong there.
        pub why: Refusal,
    }
}

atomos_error::error! {
    /// What is wrong with a line.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// A token without quotes, which the reader takes as the string before
        /// it (P13).
        #[error("a token without quotes")]
        Unquoted,
        /// A string whose closing quote is missing (P3, P4, P8, P9).
        #[error("a string without its closing quote")]
        Unclosed,
        /// A string whose escape decodes to a NUL, at which C cuts it.
        #[error("a string that decodes to a NUL")]
        Nul,
        /// The info line's flags or a signature's relevance is no number of at
        /// most 31 digits (P5, P10).
        #[error("no number where one belongs")]
        Number,
        /// The info line lacks its domain or description (P6, P7), or a
        /// signature its mask (P9).
        #[error("a line short of its strings")]
        Short,
        /// Text past a line's last string or number, which the reader passes
        /// by.
        #[error("text past the line's end")]
        Trailing,
        /// A signature's mask is neither empty nor as long as its prefix, or
        /// holds a character but ` !xzn*` (P15).
        #[error("a signature's mask that does not fit its prefix")]
        Mask,
        /// An entry that ends before its MIME and extension lines (P14).
        #[error("an entry ended before its MIME types and extensions")]
        Incomplete,
        /// The last entry has no blank line after it, so the reader drops it
        /// (P11).
        #[error("the last entry has no blank line after it, which the reader drops")]
        Unended,
        /// A format named twice, of which the reader takes the later (P16).
        #[error("the format {0} is named twice")]
        Twice(String),
        /// A carriage return, which the writer never writes and at which
        /// GIO's channel ends a line (`giochannel.c:1811-1845`).
        #[error("a carriage return")]
        Return,
        /// A loader whose module or format's name is empty, which names no
        /// loader.
        #[error("a loader without its module or its format's name")]
        Empty,
    }
}

/// Whether `character` is a blank as GLib's `g_ascii_isspace` says, which
/// the reader skips -- ASCII's alone, the vertical tab among them.
fn blank(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r')
}

/// The characters a mask may hold (`queryloaders.c:76-90`).
const MASK: &[u8] = b" !xzn*";

/// The most digits the reader reads in a number (`gdk-pixbuf-io.c:282-311`).
const MOST_DIGITS: usize = 31;

/// A cache, `text`.
///
/// # Errors
///
/// [`Error`]: the first line the reader refuses, misreads or drops.
pub fn read(text: &str) -> Result<Vec<Loader>, Error> {
    let mut loaders: Vec<Loader> = Vec::new();
    let mut names = std::collections::BTreeSet::new();
    let mut entry: Vec<Vec<String>> = Vec::new();
    let mut start = 0;
    let lines: Vec<&str> = text.split('\n').collect();
    let last = lines.len() - 1;
    for (index, line) in lines.iter().enumerate() {
        let number = index + 1;
        let refused = |why| Error { line: number, why };
        if line.contains('\r') {
            return Err(refused(Refusal::Return));
        }
        if index == last {
            if !line.trim_matches(blank).is_empty() || !entry.is_empty() {
                return Err(refused(Refusal::Unended));
            }
            break;
        }
        if line.trim_start_matches(blank).starts_with('#') {
            continue;
        }
        if line.trim_matches(blank).is_empty() {
            if !entry.is_empty() {
                let loader = loader(&entry).map_err(|why| Error { line: start, why })?;
                if !names.insert(loader.name.clone()) {
                    return Err(Error {
                        line: start,
                        why: Refusal::Twice(loader.name),
                    });
                }
                loaders.push(loader);
                entry.clear();
            }
            continue;
        }
        if entry.is_empty() {
            start = number;
        }
        let at = entry.len();
        let strings = strings(line, at).map_err(refused)?;
        entry.push(strings);
    }
    Ok(loaders)
}

/// A line's strings -- and on the info line and a signature's, the number
/// among them, as written -- checked for the place `at` of its entry.
fn strings(line: &str, at: usize) -> Result<Vec<String>, Refusal> {
    let mut out = Vec::new();
    let mut rest = line;
    let numbered = |count: usize| at == 1 && count == 1 || at > 3 && count == 2;
    loop {
        rest = rest.trim_start_matches(blank);
        if rest.is_empty() {
            break;
        }
        if numbered(out.len()) {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 || digits > MOST_DIGITS {
                return Err(Refusal::Number);
            }
            out.push(rest[..digits].to_owned());
            rest = &rest[digits..];
            continue;
        }
        let Some(inside) = rest.strip_prefix('"') else {
            return Err(Refusal::Unquoted);
        };
        let mut end = None;
        let mut escaped = false;
        for (offset, character) in inside.char_indices() {
            match character {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => {
                    end = Some(offset);
                    break;
                }
                _ => {}
            }
        }
        let end = end.ok_or(Refusal::Unclosed)?;
        out.push(compress(&inside[..end])?);
        rest = &inside[end + 1..];
    }
    let most = match at {
        0 => Some(1),
        1 => Some(5),
        2 | 3 => None,
        _ => Some(3),
    };
    if most.is_some_and(|most| out.len() > most) {
        return Err(Refusal::Trailing);
    }
    let least = match at {
        0 => 1,
        1 => 4,
        2 | 3 => 0,
        _ => 3,
    };
    if out.len() < least {
        return Err(Refusal::Short);
    }
    if at > 3 {
        let (prefix, mask) = (&out[0], &out[1]);
        if !mask.is_empty()
            && (mask.len() != prefix.len() || !mask.bytes().all(|byte| MASK.contains(&byte)))
        {
            return Err(Refusal::Mask);
        }
    }
    Ok(out)
}

/// A string's escapes decoded as `g_strcompress` decodes them: `\b \f \n \r
/// \t \v`, one to three octal digits, and a backslash before any other
/// character that character.
fn compress(inside: &str) -> Result<String, Refusal> {
    let mut out = Vec::with_capacity(inside.len());
    let mut bytes = inside.bytes().peekable();
    let octal = |byte: &u8| (b'0'..=b'7').contains(byte);
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        // The scanner ends no string on a lone backslash; were one there,
        // nothing would follow it, as `g_strcompress` stops at it.
        match bytes.next() {
            Some(b'b') => out.push(0x08),
            Some(b'f') => out.push(0x0C),
            Some(b'n') => out.push(b'\n'),
            Some(b'r') => out.push(b'\r'),
            Some(b't') => out.push(b'\t'),
            Some(b'v') => out.push(0x0B),
            Some(first) if octal(&first) => {
                let mut value = u32::from(first - b'0');
                let mut digits = 1;
                while digits < 3
                    && let Some(digit) = bytes.next_if(octal)
                {
                    value = value * 8 + u32::from(digit - b'0');
                    digits += 1;
                }
                out.push(u8::try_from(value % 256).unwrap_or_default());
            }
            other => out.extend(other),
        }
    }
    if out.contains(&0) {
        return Err(Refusal::Nul);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// An entry's lines made a loader.
fn loader(entry: &[Vec<String>]) -> Result<Loader, Refusal> {
    let [path, info, mime_types, extensions, ..] = entry else {
        return Err(Refusal::Incomplete);
    };
    if path[0].is_empty() || info[0].is_empty() {
        return Err(Refusal::Empty);
    }
    let present = |strings: &[String]| {
        strings
            .iter()
            .filter(|text| !text.is_empty())
            .cloned()
            .collect()
    };
    Ok(Loader {
        module: path[0].clone(),
        name: info[0].clone(),
        mime_types: present(mime_types),
        extensions: present(extensions),
    })
}

#[cfg(test)]
mod tests {
    use super::{Error, Loader, Refusal, read};

    /// librsvg 2.63.5's entry, as `gdk-pixbuf-query-loaders` 2.44.8 writes
    /// it for a module below `/usr/lib`.
    const SVG: &str = "\"/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader_svg.so\"\n\
\"svg\" 6 \"gdk-pixbuf\" \"Scalable Vector Graphics\" \"LGPL\"\n\
\"image/svg+xml\" \"image/svg\" \"image/svg-xml\" \"image/vnd.adobe.svg+xml\" \"text/xml-svg\" \"image/svg+xml-compressed\" \"\"\n\
\"svg\" \"svgz\" \"svg.gz\" \"\"\n\
\" <svg\" \"*    \" 100 \n\
\" <!DOCTYPE svg\" \"*             \" 100 \n\
\n";

    /// The PNG loader's entry, a module of its own.
    const PNG: &str = "\"/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader-png.so\"\n\
\"png\" 5 \"gdk-pixbuf\" \"PNG\" \"LGPL\"\n\
\"image/png\" \"\"\n\
\"png\" \"\"\n\
\"\\211PNG\\r\\n\\032\\n\" \"\" 100 \n\
\n";

    /// The writer's header.
    const HEADER: &str = "# GdkPixbuf Image Loader Modules file\n# Automatically generated file, do not edit\n\
# Created by gdk-pixbuf-query-loaders from gdk-pixbuf-2.44.8\n#\n\
# LoaderDir = /usr/lib/gdk-pixbuf-2.0/2.10.0/loaders\n#\n";

    /// Verifies: REQ-IMAGE-328. Technique: partition. Oracle: specification.
    /// The writer's cache read whole: each loader's module, name, MIME types
    /// and extensions, its signatures with their escapes. Held to:
    /// gdk-pixbuf 2.44.8's `queryloaders.c:176-217`, `gdk-pixbuf-io.c:378-561`.
    #[test]
    fn the_writer_s_cache_is_read_loader_by_loader() {
        let cache = format!("{HEADER}{SVG}{PNG}");
        assert_eq!(
            read(&cache),
            Ok(vec![
                Loader {
                    module: "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader_svg.so"
                        .to_owned(),
                    name: "svg".to_owned(),
                    mime_types: [
                        "image/svg+xml",
                        "image/svg",
                        "image/svg-xml",
                        "image/vnd.adobe.svg+xml",
                        "text/xml-svg",
                        "image/svg+xml-compressed"
                    ]
                    .map(str::to_owned)
                    .to_vec(),
                    extensions: ["svg", "svgz", "svg.gz"].map(str::to_owned).to_vec(),
                },
                Loader {
                    module: "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader-png.so"
                        .to_owned(),
                    name: "png".to_owned(),
                    mime_types: vec!["image/png".to_owned()],
                    extensions: vec!["png".to_owned()],
                },
            ])
        );
        assert_eq!(read(""), Ok(Vec::new()));
        assert_eq!(read(HEADER), Ok(Vec::new()));
    }

    /// Verifies: REQ-IMAGE-328. Technique: partition, boundary. Oracle: specification.
    /// What the reader refuses, misreads or drops is refused, at its line, a
    /// minimal input each (P3-P11, P13-P16), and a number of 31 digits is
    /// read where 32 are refused. Held to: `gdk-pixbuf-io.c:247-546`,
    /// `queryloaders.c:61-121`.
    #[test]
    fn what_the_reader_refuses_misreads_or_drops_is_refused() {
        let entry = |info: &str, signature: &str| {
            format!("\"/m.so\"\n{info}\n\"image/x\" \"\"\n\"x\" \"\"\n{signature}\n\n")
        };
        let ok_info = "\"x\" 0 \"d\" \"D\" \"L\"";
        let ok_signature = "\"ab\" \"x \" 1";
        for (text, want) in [
            ("\"/m.so\n\n".to_owned(), (1, Refusal::Unclosed)),
            ("/m.so\n\n".to_owned(), (1, Refusal::Unquoted)),
            (entry("\"x", ok_signature), (2, Refusal::Unclosed)),
            (
                entry("\"x\" y \"d\" \"D\"", ok_signature),
                (2, Refusal::Number),
            ),
            (
                entry("\"x\" -1 \"d\" \"D\"", ok_signature),
                (2, Refusal::Number),
            ),
            (
                entry(
                    &format!("\"x\" {} \"d\" \"D\"", "1".repeat(32)),
                    ok_signature,
                ),
                (2, Refusal::Number),
            ),
            (entry("\"x\" 5", ok_signature), (2, Refusal::Short)),
            (entry("\"x\" 5 \"d\"", ok_signature), (2, Refusal::Short)),
            (
                entry("\"x\" 5 \"d\" \"D\" \"L\" \"more\"", ok_signature),
                (2, Refusal::Trailing),
            ),
            (entry(ok_info, "\"\\211PNG"), (5, Refusal::Unclosed)),
            (entry(ok_info, "\"x\""), (5, Refusal::Short)),
            (entry(ok_info, "\"x\" \"\" -1"), (5, Refusal::Number)),
            (entry(ok_info, "\"ab\" \"x\" 1"), (5, Refusal::Mask)),
            (entry(ok_info, "\"ab\" \"xq\" 1"), (5, Refusal::Mask)),
            (entry(ok_info, "\"a\\0\" \"\" 1"), (5, Refusal::Nul)),
            ("\"/m.so\"\n\n".to_owned(), (1, Refusal::Incomplete)),
            (
                "\"/m.so\"\n\"x\" 0 \"d\" \"D\"\n\"image/x\" \"\"\n\"x\" \"\"\n".to_owned(),
                (5, Refusal::Unended),
            ),
            (
                format!(
                    "{}{}",
                    entry(ok_info, ok_signature),
                    entry(ok_info, ok_signature)
                ),
                (7, Refusal::Twice("x".to_owned())),
            ),
            ("\"/m.so\"\r\n\n".to_owned(), (1, Refusal::Return)),
            ("\"/m\rx.so\"\n\n".to_owned(), (1, Refusal::Return)),
            (
                entry("\"\" 0 \"d\" \"D\"", ok_signature),
                (1, Refusal::Empty),
            ),
            ("\u{a0}\"/m.so\"\n\n".to_owned(), (1, Refusal::Unquoted)),
        ] {
            assert_eq!(
                read(&text),
                Err(Error {
                    line: want.0,
                    why: want.1
                }),
                "{text:?}"
            );
        }
        let longest = format!(
            "\"/m.so\"\n\"x\" {} \"d\" \"D\"\n\"\"\n\"\"\n\n",
            "1".repeat(31)
        );
        assert!(read(&longest).is_ok());
        // GLib's blanks are ASCII's, the vertical tab among them; blank
        // lines before an entry are passed by.
        let vertical = "\n\"/m.so\"\x0b\n\"x\" 0 \"d\" \"D\"\n\"\"\n\"\"\n\x0b\n";
        assert!(read(vertical).is_ok());
        // A name's escapes decode as g_strcompress decodes them.
        let escaped = "\"/m.so\"\n\"x\\b\\f\\t\\v\\q\\101\" 0 \"d\" \"D\"\n\"\"\n\"\"\n\n";
        let loaders = read(escaped).expect("read");
        assert_eq!(
            loaders
                .iter()
                .map(|loader| loader.name.as_str())
                .collect::<Vec<_>>(),
            ["x\u{8}\u{c}\t\u{b}qA"]
        );
    }
}

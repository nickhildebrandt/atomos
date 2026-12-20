// SPDX-License-Identifier: GPL-3.0-or-later

//! The person's variables and functions on disk: the files of
//! lib/math-variables.vala (`registers`) and lib/function-manager.vala
//! (`custom-functions`), in a format of this port's.
//!
//! Upstream wrote a variable as `name=value` in nine-digit scientific
//! notation, which lost complex values, every digit past the fiftieth and
//! the exact fraction, and a function as `name(a;b)=expression@description`,
//! which an `=` or `@` in the description broke (the porting specification,
//! 13 #25). Here each file starts with a line naming its format and its
//! version, and holds one entry a line, its fields separated by tabs, a tab,
//! line feed or backslash inside a field written `\t`, `\n` or `\\`:
//!
//! - `atomos-calculator variables 1`: `name`, then `exact`, the precision
//!   in bits and the fraction `p/q`, or `float`, the precision and the real
//!   and imaginary parts in hexadecimal, as MPFR writes them to be read back
//!   exactly;
//! - `atomos-calculator functions 1`: `name`, the base, the parameters
//!   joined by `;`, the expression and the description.
//!
//! A file is written whole and atomically: into a new file beside it, made
//! durable, then renamed over it, in a directory only its owner may enter.
//! A file is read only where it is a regular file of at most
//! [`LARGEST_FILE`] bytes: a pipe or a device in its place would block the
//! reader, and no person's names come near the bound. The engine reads and
//! writes nothing else, and only when asked.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use atomos_multiprecision::{Complex, Float, Rational};

use crate::functions::user::Definition;
use crate::number::{MAXIMUM_PRECISION, MINIMUM_PRECISION, Number};
use crate::variables::Variables;

/// The first line of a variables file.
pub const VARIABLES_HEADER: &str = "atomos-calculator variables 1";
/// The first line of a functions file.
pub const FUNCTIONS_HEADER: &str = "atomos-calculator functions 1";

/// The largest file a store reads, in bytes: a mebibyte, some ten thousand
/// variables at the default precision.
pub const LARGEST_FILE: u64 = 1 << 20;

/// A store that could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The file or its directory could not be read or written.
    #[error("the file {path}")]
    File {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        #[source]
        source: io::Error,
    },
    /// The file is a directory, a pipe or a device, which is not read.
    #[error("the file {path} is not a regular file")]
    Irregular {
        /// The file.
        path: PathBuf,
    },
    /// The file is larger than a store is read.
    #[error("the file {path} is larger than {LARGEST_FILE} bytes")]
    TooLarge {
        /// The file.
        path: PathBuf,
    },
    /// The file is of another format or version.
    #[error("the first line is {found:?}, not {expected:?}")]
    Header {
        /// The first line.
        found: String,
        /// The line a file of this kind starts with.
        expected: &'static str,
    },
    /// A line is not an entry of the format.
    #[error("line {line} is no entry of the format")]
    Entry {
        /// The line's number, from one.
        line: usize,
    },
}

/// Writes the variables to a file, replacing it.
///
/// # Errors
///
/// The directory could not be made, or the file not written.
pub fn write_variables(path: &Path, variables: &Variables) -> Result<(), Error> {
    write_atomically(path, &variables_text(variables))
}

/// Reads the variables of a file; a file that does not exist holds none.
///
/// # Errors
///
/// The file could not be read, or is not of the format.
pub fn read_variables(path: &Path) -> Result<Variables, Error> {
    match read_text(path)? {
        Some(text) => read_variables_text(&text),
        None => Ok(Variables::new()),
    }
}

/// Writes function definitions to a file, replacing it.
///
/// # Errors
///
/// The directory could not be made, or the file not written.
pub fn write_functions<'a>(
    path: &Path,
    definitions: impl IntoIterator<Item = &'a Definition>,
) -> Result<(), Error> {
    write_atomically(path, &functions_text(definitions))
}

/// Reads the function definitions of a file; a file that does not exist
/// holds none.
///
/// # Errors
///
/// The file could not be read, or is not of the format.
pub fn read_functions(path: &Path) -> Result<Vec<Definition>, Error> {
    match read_text(path)? {
        Some(text) => read_functions_text(&text),
        None => Ok(Vec::new()),
    }
}

/// The variables in the format of a variables file.
#[must_use]
pub fn variables_text(variables: &Variables) -> String {
    let mut text = format!("{VARIABLES_HEADER}\n");
    for (name, value) in variables.iter() {
        let mut fields = vec![escaped(name)];
        fields.push(value.precision().to_string());
        if let Some(exact) = value.exact() {
            fields.insert(1, "exact".to_owned());
            fields.push(exact.to_string());
        } else {
            fields.insert(1, "float".to_owned());
            fields.push(value.real().to_hexadecimal());
            fields.push(value.imaginary().to_hexadecimal());
        }
        text.push_str(&fields.join("\t"));
        text.push('\n');
    }
    text
}

/// Reads the text of a variables file.
///
/// # Errors
///
/// The text is not of the format.
pub fn read_variables_text(text: &str) -> Result<Variables, Error> {
    let mut variables = Variables::new();
    for (line, fields) in entries(text, VARIABLES_HEADER)? {
        let value = match fields.as_slice() {
            [_, kind, precision, fraction] if kind == "exact" => {
                let precision = precision_of(precision, line)?;
                let fraction = Rational::read(fraction).map_err(|_| Error::Entry { line })?;
                Number::of_rational(precision, fraction)
            }
            [_, kind, precision, real, imaginary] if kind == "float" => {
                let precision = precision_of(precision, line)?;
                let part = |written: &str| Float::read(written, precision);
                let (Ok(real), Ok(imaginary)) = (part(real), part(imaginary)) else {
                    return Err(Error::Entry { line });
                };
                if !real.is_finite() || !imaginary.is_finite() {
                    return Err(Error::Entry { line });
                }
                Number::of_complex(Complex::with_rounded_parts(precision, &real, &imaginary))
            }
            _ => return Err(Error::Entry { line }),
        };
        variables.set(&fields[0], value);
    }
    Ok(variables)
}

/// A stored precision, within the bounds a number is made at.
fn precision_of(written: &str, line: usize) -> Result<u32, Error> {
    match written.parse() {
        Ok(precision) if (MINIMUM_PRECISION..=MAXIMUM_PRECISION).contains(&precision) => {
            Ok(precision)
        }
        _ => Err(Error::Entry { line }),
    }
}

/// The definitions in the format of a functions file.
#[must_use]
pub fn functions_text<'a>(definitions: impl IntoIterator<Item = &'a Definition>) -> String {
    let mut text = format!("{FUNCTIONS_HEADER}\n");
    for definition in definitions {
        let fields = [
            escaped(&definition.name),
            definition.base.to_string(),
            escaped(&definition.parameters.join(";")),
            escaped(&definition.expression),
            escaped(&definition.description),
        ];
        text.push_str(&fields.join("\t"));
        text.push('\n');
    }
    text
}

/// Reads the text of a functions file.
///
/// # Errors
///
/// The text is not of the format.
pub fn read_functions_text(text: &str) -> Result<Vec<Definition>, Error> {
    let mut definitions = Vec::new();
    for (line, fields) in entries(text, FUNCTIONS_HEADER)? {
        let [name, base, parameters, expression, description] = fields.as_slice() else {
            return Err(Error::Entry { line });
        };
        let base: u32 = base.parse().map_err(|_| Error::Entry { line })?;
        if !(2..=16).contains(&base) {
            return Err(Error::Entry { line });
        }
        let parameters = if parameters.is_empty() {
            Vec::new()
        } else {
            parameters.split(';').map(str::to_owned).collect()
        };
        definitions.push(Definition {
            name: name.clone(),
            parameters,
            expression: expression.clone(),
            description: description.clone(),
            base,
        });
    }
    Ok(definitions)
}

/// The entries of a file's text, by line number, each split into its
/// fields and unescaped, after its header is checked.
fn entries(text: &str, header: &'static str) -> Result<Vec<(usize, Vec<String>)>, Error> {
    // Lines end at a line feed alone, as the writers end them: `lines`
    // would take a carriage return before it for part of the end.
    let mut lines = text.split_terminator('\n');
    let first = lines.next().unwrap_or_default();
    if first != header {
        return Err(Error::Header {
            found: first.to_owned(),
            expected: header,
        });
    }
    let mut entries = Vec::new();
    for (index, line) in lines.enumerate() {
        let number = index + 2;
        let fields: Option<Vec<String>> = line.split('\t').map(unescaped).collect();
        entries.push((number, fields.ok_or(Error::Entry { line: number })?));
    }
    Ok(entries)
}

/// A field with its tabs, line feeds, carriage returns and backslashes
/// escaped: none of them is written as it is, so that no field ends a line
/// or a field, or reads back otherwise.
fn escaped(field: &str) -> String {
    let mut text = String::with_capacity(field.len());
    for character in field.chars() {
        match character {
            '\\' => text.push_str("\\\\"),
            '\t' => text.push_str("\\t"),
            '\n' => text.push_str("\\n"),
            '\r' => text.push_str("\\r"),
            _ => text.push(character),
        }
    }
    text
}

/// A field as written before it was escaped, if it is escaped rightly.
fn unescaped(field: &str) -> Option<String> {
    let mut text = String::with_capacity(field.len());
    let mut characters = field.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            text.push(character);
            continue;
        }
        match characters.next()? {
            '\\' => text.push('\\'),
            't' => text.push('\t'),
            'n' => text.push('\n'),
            'r' => text.push('\r'),
            _ => return None,
        }
    }
    Some(text)
}

/// A file's text, or nothing where it does not exist: a regular file of at
/// most [`LARGEST_FILE`] bytes, the bound checked again as it is read.
fn read_text(path: &Path) -> Result<Option<String>, Error> {
    let failed = |source: io::Error| Error::File {
        path: path.to_owned(),
        source,
    };
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(failed(source)),
    };
    if !metadata.is_file() {
        return Err(Error::Irregular {
            path: path.to_owned(),
        });
    }
    let mut text = String::new();
    File::open(path)
        .and_then(|file| file.take(LARGEST_FILE + 1).read_to_string(&mut text))
        .map_err(failed)?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > LARGEST_FILE {
        return Err(Error::TooLarge {
            path: path.to_owned(),
        });
    }
    Ok(Some(text))
}

/// Writes a file whole: a new file beside it, made durable, renamed over
/// it; its directory made, for its owner alone, where it is missing.
fn write_atomically(path: &Path, text: &str) -> Result<(), Error> {
    let failed = |source: io::Error| Error::File {
        path: path.to_owned(),
        source,
    };
    let directory = path
        .parent()
        .filter(|directory| !directory.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .map_err(failed)?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let temporary = directory.join(format!(".{name}.{}.new", std::process::id()));
    let written = File::create(&temporary)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())
                .and_then(|()| file.sync_all())
        })
        .and_then(|()| fs::rename(&temporary, path));
    if let Err(source) = written {
        let _ = fs::remove_file(&temporary);
        return Err(failed(source));
    }
    // The rename is durable once the directory that names the file is.
    File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(failed)
}

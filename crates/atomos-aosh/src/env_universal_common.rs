// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/env_universal_common.rs`; its names by atomos's
//! rules, its version line read without the C library, its notice naming the
//! Shell and its tests split by concern.
//!
//! Universal variables: the variables every session of a person shares,
//! kept in the file `fish_variables` in the Shell's configuration
//! directory (`$XDG_CONFIG_HOME/aosh`, else `~/.config/aosh`; the
//! coordinator's ruling 7 of 2026-12-29), read and written in fish's
//! format. A module of its own because the file, its format and the merge
//! of one session's changes with another's are one subject, apart from the
//! scopes of the environment (`crate::env`) that hold the table.

use std::collections::HashSet;
use std::collections::hash_map::Entry;
use std::fs::File;
use std::io::{Read as _, Write as _};

use atomos_aosh_common::{UnescapeFlags, UnescapeStringStyle, unescape_string};
use atomos_aosh_wcstringutil::{LineIterator, join_strings};
use atomos_aosh_widestring::{decode_byte_from_char, wcs2zstring};

use crate::common::valid_var_name;
use crate::env::{EnvVar, EnvVarFlags, VarTable};
use crate::flog::{flog, flogf};
use crate::fs::{PotentialUpdate, lock_and_load, rewrite_via_temporary_file};
use crate::path::{ValidatedPath, path_get_config};
use crate::prelude::*;
use crate::wutil::{FileId, file_id_for_file, file_id_for_path_narrow, wrealpath};

/// A change of one universal variable that another session made, as a
/// read of the file found it: the environment announces it (`--on-variable`
/// handlers) and reacts to it (`LANG`, colours).
#[derive(Debug, Clone, PartialEq)]
pub struct CallbackData {
    /// The variable's name.
    pub key: WString,

    /// The variable's new value, or none where it was erased.
    pub value: Option<EnvVar>,
}

/// The changes one read of the universal variables file found.
pub type CallbackDataList = Vec<CallbackData>;

/// The formats of the universal variables file fish has written.
#[derive(Debug, Clone, Copy, PartialEq)]
enum UvarFormat {
    /// fish 2.x: no version line, `SET` and `SET_EXPORT` lines.
    Fish2,
    /// fish 3.0 and later: `# VERSION: 3.0` and `SETUVAR` lines.
    Fish3,
    /// A version after 3.0: read as 3.0, never written over.
    Future,
}

/// The universal variables of this session, and what it changed of them
/// since it last wrote them.
#[derive(Debug)]
pub struct EnvUniversal {
    /// The file the variables are read from and written to; empty until
    /// [`EnvUniversal::initialize`] names one.
    vars_path: WString,
    /// The same path as the C library takes it.
    narrow_vars_path: std::ffi::CString,

    /// The table of variables.
    vars: VarTable,

    /// The names this session set or erased and has not written yet; a
    /// name here missing from `vars` was erased.
    modified: HashSet<WString>,

    /// A count raised whenever an exported variable changes, so that the
    /// environment rebuilds what it exports.
    export_generation: u64,

    /// Whether this session may write the file: false once it read a file
    /// of a newer format, which it must not overwrite. Changed only
    /// together with `last_read_file_id`.
    ok_to_save: bool,

    /// The file this session last read, by its identity; changed only
    /// together with `ok_to_save`.
    last_read_file_id: Option<FileId>,
}

/// What a read of the file yields for the table.
struct UniversalReadUpdate {
    /// By how much the export generation rises.
    export_generation_increment: u64,
    /// The table after the read, this session's unsaved changes kept.
    new_vars: VarTable,
    /// The changes the read found.
    callbacks: CallbackDataList,
    /// Whether the file read may be written over.
    ok_to_save: bool,
}

impl Default for EnvUniversal {
    fn default() -> Self {
        Self::new()
    }
}

impl EnvUniversal {
    /// An empty table bound to no file, as the environment holds it until
    /// it is started.
    #[must_use]
    pub fn new() -> Self {
        Self {
            vars_path: WString::default(),
            narrow_vars_path: std::ffi::CString::default(),
            vars: VarTable::default(),
            modified: HashSet::default(),
            export_generation: 1,
            ok_to_save: true,
            last_read_file_id: None,
        }
    }

    /// The variable named `name`, as the environment looks it up.
    #[must_use]
    pub fn get(&self, name: &wstr) -> Option<EnvVar> {
        self.vars.get(name).cloned()
    }

    /// Sets the variable `key` to `var`, to be written at the next
    /// [`EnvUniversal::sync`]; setting the value it has changes nothing.
    pub fn set(&mut self, key: &wstr, var: EnvVar) {
        let exports = var.exports();
        match self.vars.entry(key.to_owned()) {
            Entry::Occupied(mut entry) => {
                if entry.get() == &var {
                    return;
                }
                entry.insert(var);
            }
            Entry::Vacant(entry) => {
                entry.insert(var);
            }
        }
        self.modified.insert(key.to_owned());
        if exports {
            self.export_generation += 1;
        }
    }

    /// Erases the variable `key`, to be written at the next
    /// [`EnvUniversal::sync`]; whether there was one.
    pub fn remove(&mut self, key: &wstr) -> bool {
        let Some(var) = self.vars.remove(key) else {
            return false;
        };
        if var.exports() {
            self.export_generation += 1;
        }
        self.modified.insert(key.to_owned());
        true
    }

    /// The names of the exported variables, of the others, or of both, as
    /// `set --names` and the environment's listing ask.
    #[must_use]
    pub fn get_names(&self, show_exported: bool, show_unexported: bool) -> Vec<WString> {
        self.vars
            .iter()
            .filter(|(_, var)| {
                if var.exports() {
                    show_exported
                } else {
                    show_unexported
                }
            })
            .map(|(key, _)| key.clone())
            .collect()
    }

    /// The table of variables, which the environment walks to export them.
    #[must_use]
    pub fn get_table(&self) -> &VarTable {
        &self.vars
    }

    /// Binds the table to the file in the Shell's configuration directory
    /// and reads it; the changes it found, or none where there is no
    /// configuration directory or no file.
    ///
    /// # Panics
    ///
    /// Where the table was bound before: the environment starts it once.
    pub fn initialise(&mut self) -> Option<CallbackDataList> {
        self.initialise_at_path(default_vars_path())
    }

    /// Binds the table to the file `path` and reads it.
    fn initialise_at_path(&mut self, path: WString) -> Option<CallbackDataList> {
        if path.is_empty() {
            return None;
        }
        assert!(
            !self.is_initialised(),
            "the universal variables are bound to their file once"
        );
        self.vars_path = path;
        self.narrow_vars_path = wcs2zstring(&self.vars_path);
        self.load_from_path()
    }

    /// Writes this session's changes into the file, merged with what other
    /// sessions wrote, or only reads the file where there are none. A file
    /// of a newer format is read but never written over.
    ///
    /// Returns, first, `true` where there were changes and the merge went
    /// through under the file's lock -- the file written, or, being of a
    /// newer format, left as it was -- and `false` where there were no
    /// changes (the file only read), no file is bound, or the merge failed;
    /// second, the changes the read found, none where the file was not read
    /// or had not changed since the last read.
    pub fn sync(&mut self) -> (bool, Option<CallbackDataList>) {
        if !self.is_initialised() {
            return (false, None);
        }

        flog!(uvar_file, "universal log sync");
        if self.modified.is_empty() {
            flog!(uvar_file, "universal log no modifications");
            return (false, self.load_from_path());
        }

        flog!(uvar_file, "universal log performing full sync");

        let rewrite = |old_file: &File,
                       new_file: &mut File|
         -> std::io::Result<PotentialUpdate<Option<UniversalReadUpdate>>> {
            // A read's `do_save` and its update's `ok_to_save` are one value.
            let update = self
                .load_from_file(old_file, &file_id_for_file(old_file)?)
                .map(|potential_update| potential_update.data);
            let (do_save, vars) = match &update {
                Some(update) => (update.ok_to_save, &update.new_vars),
                None => (self.ok_to_save, &self.vars),
            };
            if do_save {
                new_file.write_all(&Self::serialise_with_vars(vars))?;
            }
            Ok(PotentialUpdate {
                do_save,
                data: update,
            })
        };

        let real_path = wrealpath(&self.vars_path).unwrap_or_else(|_| self.vars_path.clone());
        match rewrite_via_temporary_file(&real_path, rewrite) {
            Ok((file_id, potential_update)) => {
                self.last_read_file_id = Some(file_id);
                self.ok_to_save = potential_update.do_save;
                self.modified.clear();
                let callbacks = potential_update.data.map(|update| {
                    self.export_generation += update.export_generation_increment;
                    self.vars = update.new_vars;
                    update.callbacks
                });
                (true, callbacks)
            }
            Err(error) => {
                flog!(uvar_file, "universal log sync failed:", error);
                (false, None)
            }
        }
    }

    /// Reads the variables of the file's text `contents` into `out_vars`;
    /// the format it was written in.
    fn populate_variables(contents: &[u8], out_vars: &mut VarTable) -> UvarFormat {
        let format = Self::format_for_contents(contents);
        for line in LineIterator::new(contents) {
            // Empty lines and comments say nothing.
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            let Ok(line) = std::str::from_utf8(line) else {
                continue;
            };
            let line = WString::from_str(line);
            match format {
                UvarFormat::Fish2 => Self::parse_message_2x_internal(&line, out_vars),
                // A newer format is read as the newest one known.
                UvarFormat::Fish3 | UvarFormat::Future => {
                    Self::parse_message_30_internal(&line, out_vars);
                }
            }
        }
        format
    }

    /// The format of the file's text `contents`, from the first version
    /// line among its leading comments: fish 2.x's where there is none.
    fn format_for_contents(contents: &[u8]) -> UvarFormat {
        for line in LineIterator::new(contents) {
            if line.is_empty() {
                continue;
            }
            if line[0] != b'#' {
                // The leading comments ended.
                break;
            }
            if let Some(version) = version_of_comment(line) {
                return if version == UVARS_VERSION_3_0 {
                    UvarFormat::Fish3
                } else {
                    UvarFormat::Future
                };
            }
        }
        UvarFormat::Fish2
    }

    /// The text of the file for `vars`: the notice, the version line and
    /// one line a variable, sorted by name.
    fn serialise_with_vars(vars: &VarTable) -> Vec<u8> {
        let mut contents = vec![];
        contents.extend_from_slice(SAVE_NOTICE);
        contents.extend_from_slice(b"# VERSION: ");
        contents.extend_from_slice(UVARS_VERSION_3_0);
        contents.push(b'\n');

        // Sorted, as fish writes them.
        let mut sorted: Vec<_> = vars.iter().collect();
        sorted.sort_by_key(|(key, _)| *key);
        for (key, var) in sorted {
            // A variable that cannot be written is left out; the others are.
            append_file_entry(
                var.flags(),
                key,
                &encode_serialised(var.as_list()),
                &mut contents,
            );
        }
        contents
    }

    /// Whether the table may write its file, as its tests ask.
    #[cfg(test)]
    fn is_ok_to_save(&self) -> bool {
        self.ok_to_save
    }

    /// The count raised whenever an exported variable changes, which the
    /// environment compares to know when to rebuild what it exports.
    #[must_use]
    pub fn get_export_generation(&self) -> u64 {
        self.export_generation
    }

    /// Whether the table is bound to its file.
    fn is_initialised(&self) -> bool {
        !self.vars_path.is_empty()
    }

    /// Reads the file where it changed since the last read; the changes,
    /// or none where it did not change or cannot be read.
    fn load_from_path(&mut self) -> Option<CallbackDataList> {
        // A file unchanged since the last read is not opened (the read
        // checks it again under its lock).
        if self.last_read_file_id.is_some() {
            match file_id_for_path_narrow(&self.narrow_vars_path) {
                Ok(file_id) if Some(&file_id) == self.last_read_file_id.as_ref() => {
                    flog!(uvar_file, "universal log sync elided based on fast stat()");
                    return None;
                }
                Ok(_) => {}
                Err(error) => {
                    flog!(uvar_file, "cannot stat() universal variable file:", error);
                    return None;
                }
            }
        }

        flog!(uvar_file, "universal log reading from file");
        match lock_and_load(&self.vars_path, |file, file_id| {
            Ok(self
                .load_from_file(file, &file_id)
                .map(|update| update.data))
        }) {
            // A read that found the file unchanged leaves the file's
            // identity as it is: it goes with `ok_to_save`.
            Ok((file_id, update)) => update.map(|update| {
                self.export_generation += update.export_generation_increment;
                self.vars = update.new_vars;
                self.ok_to_save = update.ok_to_save;
                self.last_read_file_id = Some(file_id);
                update.callbacks
            }),
            Err(error) => {
                flog!(uvar_file, "cannot load universal variable file:", error);
                None
            }
        }
    }

    /// Reads the variables of `file`, whose identity is `current_file_id`:
    /// none where it is the file last read (callers rely on that alone
    /// meaning none, as it leaves `ok_to_save` as it is); else the table
    /// with this session's unsaved changes kept, the changes found, and
    /// whether the file may be written over.
    fn load_from_file(
        &self,
        file: &File,
        current_file_id: &FileId,
    ) -> Option<PotentialUpdate<UniversalReadUpdate>> {
        if Some(current_file_id) == self.last_read_file_id.as_ref() {
            flog!(uvar_file, "universal log sync elided based on fstat()");
            return None;
        }
        let mut new_vars = VarTable::new();
        let format = Self::read_message_internal(file, &mut new_vars);

        // A file of a newer format is never written over.
        let do_save = format != UvarFormat::Future;

        let (export_generation_increment, callbacks) =
            self.generate_callbacks_and_update_exports(&new_vars);
        self.acquire_variables(&mut new_vars);
        Some(PotentialUpdate {
            do_save,
            data: UniversalReadUpdate {
                export_generation_increment,
                new_vars,
                callbacks,
                ok_to_save: do_save,
            },
        })
    }

    /// The changes between this table and `new_vars`, the names this
    /// session changed itself left out, and by how much the export
    /// generation rises for them.
    fn generate_callbacks_and_update_exports(
        &self,
        new_vars: &VarTable,
    ) -> (u64, CallbackDataList) {
        let mut export_generation_increment = 0;
        let mut callbacks = CallbackDataList::new();
        // The variables erased.
        for (key, value) in &self.vars {
            if self.modified.contains(key) || new_vars.contains_key(key) {
                continue;
            }
            callbacks.push(CallbackData {
                key: key.clone(),
                value: None,
            });
            if value.exports() {
                export_generation_increment += 1;
            }
        }

        // The variables set for the first time or changed.
        for (key, new_entry) in new_vars {
            if self.modified.contains(key) {
                continue;
            }
            let existing = self.vars.get(key);
            let export_changed = existing.is_some_and(EnvVar::exports) != new_entry.exports();
            let value_changed = existing.is_some_and(|value| value != new_entry);
            if export_changed || value_changed {
                export_generation_increment += 1;
            }
            if existing.is_none() || export_changed || value_changed {
                callbacks.push(CallbackData {
                    key: key.clone(),
                    value: Some(new_entry.clone()),
                });
            }
        }
        (export_generation_increment, callbacks)
    }

    /// Carries this session's unsaved changes into `vars_to_acquire`.
    fn acquire_variables(&self, vars_to_acquire: &mut VarTable) {
        for key in &self.modified {
            match self.vars.get(key) {
                // Erased here.
                None => {
                    vars_to_acquire.remove(key);
                }
                Some(value) => {
                    vars_to_acquire.insert(key.clone(), value.clone());
                }
            }
        }
    }

    /// Reads `NAME:VALUE` from `input` into `vars` with `flags`; whether it
    /// could.
    fn populate_1_variable(input: &wstr, flags: EnvVarFlags, vars: &mut VarTable) -> bool {
        let entry = skip_spaces(input);
        let Some(colon) = entry.chars().position(|character| character == ':') else {
            return false;
        };
        let Some(value) = unescape_string(
            &entry[colon + 1..],
            UnescapeStringStyle::Script(UnescapeFlags::default()),
        ) else {
            return false;
        };
        vars.insert(
            entry[..colon].to_owned(),
            EnvVar::new_vec(decode_serialised(&value), flags),
        );
        true
    }

    /// Reads one line of fish 3.0's format into `vars`:
    /// `SETUVAR [--export] [--path] NAME:VALUE`, unknown flags skipped.
    fn parse_message_30_internal(line: &wstr, vars: &mut VarTable) {
        let mut cursor = line;
        if !match_command(&mut cursor, version_3::SETUVAR) {
            flogf!(warning, PARSE_ERROR_FORMAT, line);
            return;
        }
        let mut flags = EnvVarFlags::default();
        loop {
            cursor = skip_spaces(cursor);
            if cursor.char_at(0) != '-' {
                break;
            }
            if match_command(&mut cursor, version_3::EXPORT) {
                flags.exported = true;
            } else if match_command(&mut cursor, version_3::PATH) {
                flags.pathvar = true;
            } else {
                // A flag of a later version is passed over.
                let length = cursor
                    .chars()
                    .position(|character| matches!(character, ' ' | '\t'))
                    .unwrap_or(cursor.len());
                cursor = &cursor[length..];
            }
        }
        if !Self::populate_1_variable(cursor, flags, vars) {
            flogf!(warning, PARSE_ERROR_FORMAT, line);
        }
    }

    /// Reads one line of fish 2.x's format into `vars`: `SET NAME:VALUE`
    /// or `SET_EXPORT NAME:VALUE`.
    fn parse_message_2x_internal(line: &wstr, vars: &mut VarTable) {
        let mut cursor = line;
        let mut flags = EnvVarFlags::default();
        if match_command(&mut cursor, version_2::SET_EXPORT) {
            flags.exported = true;
        } else if !match_command(&mut cursor, version_2::SET) {
            flogf!(warning, PARSE_ERROR_FORMAT, line);
            return;
        }
        if !Self::populate_1_variable(cursor, flags, vars) {
            flogf!(warning, PARSE_ERROR_FORMAT, line);
        }
    }

    /// Reads the variables of `file` into `vars`, at most
    /// [`MAX_READ_SIZE`] bytes of it, and of those only whole lines; the
    /// format it was written in.
    fn read_message_internal(file: &File, vars: &mut VarTable) -> UvarFormat {
        let mut contents = vec![];
        if let Err(error) = file.take(MAX_READ_SIZE).read_to_end(&mut contents) {
            flog!(warning, "Failed to read file:", error);
        }

        // A file cut at the bound keeps its lines up to the last whole one.
        if u64::try_from(contents.len()).is_ok_and(|length| length == MAX_READ_SIZE) {
            let newline = contents
                .iter()
                .rposition(|byte| *byte == b'\n')
                .unwrap_or(0);
            contents.truncate(newline);
        }

        Self::populate_variables(&contents, vars)
    }
}

/// The universal variables file in the Shell's configuration directory, or
/// an empty path where there is none: the place [`EnvUniversal`] reads and
/// writes, and the place the notifier watches for other sessions' writes.
#[must_use]
pub fn default_vars_path() -> WString {
    vars_path_in(&path_get_config())
}

/// The universal variables file in the configuration directory `config`,
/// or an empty path where it is not usable.
fn vars_path_in(config: &ValidatedPath<'_>) -> WString {
    if !config.ok {
        return WString::new();
    }
    let mut path = config.path.to_owned();
    path.push_str("/fish_variables");
    path
}

/// The warning for a line that cannot be read.
const PARSE_ERROR_FORMAT: &wstr = L!("Unable to parse universal variable message: '%s'");

/// The notice at the top of every file written: the file is the Shell's
/// to write, not a person's to edit. A comment: no reader of the format
/// reads it.
const SAVE_NOTICE: &[u8] =
    b"# This file contains universal variable definitions of the atomos Shell (aosh).\n";

/// The format's version written, fish 3.0's.
const UVARS_VERSION_3_0: &[u8] = b"3.0";

/// The most of the file read, 16 MiB.
const MAX_READ_SIZE: u64 = 16 * 1024 * 1024;

/// The longest version read from a version line, as fish's `%64s` reads it.
const VERSION_LENGTH_READ: usize = 64;

/// The commands of fish 2.x's format.
mod version_2 {
    /// Sets an unexported variable.
    pub(super) const SET: &[u8] = b"SET";
    /// Sets an exported variable.
    pub(super) const SET_EXPORT: &[u8] = b"SET_EXPORT";
}

/// The command and flags of fish 3.0's format.
mod version_3 {
    /// Sets a variable.
    pub(super) const SETUVAR: &[u8] = b"SETUVAR";
    /// The variable is exported.
    pub(super) const EXPORT: &[u8] = b"--export";
    /// The variable is a path variable.
    pub(super) const PATH: &[u8] = b"--path";
}

/// Whether `byte` is white space as the C library's `isspace` reads it in
/// the C locale.
fn is_c_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// The version a comment `line` names, read as fish read it with
/// `sscanf(line, "# VERSION: %64s")`: up to a NUL, `#`, white space or
/// none, `VERSION:`, white space or none, then the version's first 64
/// bytes up to the next white space; none where the line is no version
/// line or names no version.
fn version_of_comment(line: &[u8]) -> Option<&[u8]> {
    let skip_space = |text: &[u8]| -> usize {
        text.iter()
            .position(|byte| !is_c_space(*byte))
            .unwrap_or(text.len())
    };
    let end = line
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(line.len());
    let rest = line[..end].strip_prefix(b"#")?;
    let rest = rest[skip_space(rest)..].strip_prefix(b"VERSION:")?;
    let rest = &rest[skip_space(rest)..];
    let length = rest
        .iter()
        .take(VERSION_LENGTH_READ)
        .take_while(|byte| !is_c_space(**byte))
        .count();
    (length > 0).then(|| &rest[..length])
}

/// Whether the line at `cursor` begins with the word `command`, followed
/// by a space, a tab or the line's end; where it does, `cursor` moves past
/// the word.
fn match_command(cursor: &mut &wstr, command: &[u8]) -> bool {
    let line = *cursor;
    let length = command.len();
    if !command
        .iter()
        .copied()
        .map(char::from)
        .eq(line.chars().take(length))
    {
        return false;
    }
    if line.len() != length && !matches!(line.char_at(length), ' ' | '\t') {
        return false;
    }
    *cursor = &line[length..];
    true
}

/// Whether the format writes `character` as it is: ASCII letters, digits,
/// `/` and `_`; everything else is escaped.
fn is_universal_safe_to_encode_directly(character: char) -> bool {
    (32..=128).contains(&u32::from(character))
        && (character.is_alphanumeric() || matches!(character, '/' | '_'))
}

/// `input` escaped for the file: `\xHH` for other ASCII characters and for
/// bytes that are no UTF-8, `\uHHHH` and `\UHHHHHHHH` for the others.
fn full_escape(input: &wstr) -> WString {
    let mut escaped = WString::new();
    for character in input.chars() {
        if is_universal_safe_to_encode_directly(character) {
            escaped.push(character);
        } else if character.is_ascii() {
            sprintf!(=> &mut escaped, "\\x%.2x", u32::from(character));
        } else if let Some(encoded_byte) = decode_byte_from_char(character) {
            sprintf!(=> &mut escaped, "\\x%.2x", u32::from(encoded_byte));
        } else if u32::from(character) < 65536 {
            sprintf!(=> &mut escaped, "\\u%.4x", u32::from(character));
        } else {
            sprintf!(=> &mut escaped, "\\U%.8x", u32::from(character));
        }
    }
    escaped
}

/// Appends `input` to `receiver` as UTF-8, the characters that stand for
/// bytes that are no UTF-8 kept as those characters' UTF-8.
fn append_utf8(input: &wstr, receiver: &mut Vec<u8>) {
    receiver.extend_from_slice(input.to_string().as_bytes());
}

/// Appends the line for the variable `key` of the serialised value
/// `value` and `flags` to `result`, as `SETUVAR --export NAME:VALUE`;
/// whether it could: a name that is no variable's is refused and nothing
/// appended.
fn append_file_entry(flags: EnvVarFlags, key: &wstr, value: &wstr, result: &mut Vec<u8>) -> bool {
    if !valid_var_name(key) {
        flogf!(error, "Illegal variable name: '%s'", key);
        return false;
    }
    result.extend_from_slice(version_3::SETUVAR);
    result.push(b' ');
    if flags.exported {
        result.extend_from_slice(version_3::EXPORT);
        result.push(b' ');
    }
    if flags.pathvar {
        result.extend_from_slice(version_3::PATH);
        result.push(b' ');
    }
    append_utf8(key, result);
    result.push(b':');
    append_utf8(&full_escape(value), result);
    result.push(b'\n');
    true
}

/// The value written for an empty list.
const ENV_NULL: &wstr = L!("\x1d");

/// The separator of a list's elements in the file, ASCII's record
/// separator (30).
const UVAR_ARRAY_SEP: char = '\x1e';

/// The list a serialised value stands for.
fn decode_serialised(value: &wstr) -> Vec<WString> {
    if value == ENV_NULL {
        return vec![];
    }
    value.split(UVAR_ARRAY_SEP).map(ToOwned::to_owned).collect()
}

/// The serialised value of the list `values`.
fn encode_serialised(values: &[WString]) -> WString {
    if values.is_empty() {
        return ENV_NULL.to_owned();
    }
    join_strings(values, UVAR_ARRAY_SEP)
}

/// `text` without its leading spaces and tabs.
fn skip_spaces(text: &wstr) -> &wstr {
    let start = text
        .chars()
        .position(|character| !matches!(character, ' ' | '\t'))
        .unwrap_or(text.len());
    &text[start..]
}

#[cfg(test)]
mod tests {
    use atomos_aosh_widestring::{ENCODE_DIRECT_BASE, char_offset, osstr2wcstring};
    use atomos_syscall_process::temporary::TemporaryDirectory;

    use crate::env::{EnvVar, EnvVarFlags, VarTable};
    use crate::env_universal_common::{EnvUniversal, UvarFormat};
    use crate::prelude::*;
    use crate::tests::prelude::{serial, test_init};

    /// A directory of its own and the path of a variables file in it.
    fn variables_file() -> (TemporaryDirectory, WString) {
        let directory = crate::tests::prelude::scratch_directory();
        let path = osstr2wcstring(directory.path().join("varsfile.txt"));
        (directory, path)
    }

    /// The flags of an exported variable, a path variable, or both.
    fn flags(exported: bool, pathvar: bool) -> EnvVarFlags {
        EnvVarFlags {
            exported,
            pathvar,
            ..EnvVarFlags::default()
        }
    }

    /// A variable of `values` with `flags`.
    fn variable(values: &[&str], flags: EnvVarFlags) -> EnvVar {
        EnvVar::new_vec(
            values.iter().copied().map(WString::from_str).collect(),
            flags,
        )
    }

    /// The table read from the file text `contents`, and its format.
    fn read(contents: &[u8]) -> (VarTable, UvarFormat) {
        let mut vars = VarTable::new();
        let format = EnvUniversal::populate_variables(contents, &mut vars);
        (vars, format)
    }

    /// The test of the table this session holds, before any file.
    mod table {
        use super::{flags, variable};
        use crate::env_universal_common::EnvUniversal;
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-404. Technique: state-transition. Oracle: specification.
        /// The oracle: fish 4.10.0's `doc_src/cmds/set.rst`, `-U` and `-e`.
        #[test]
        fn a_set_variable_is_read_back_and_an_erased_one_is_gone() {
            let mut uvars = EnvUniversal::default();
            assert_eq!(uvars.get(L!("colour")), None);
            uvars.set(L!("colour"), variable(&["red"], flags(false, false)));
            assert_eq!(
                uvars.get(L!("colour")),
                Some(variable(&["red"], flags(false, false)))
            );
            assert!(uvars.remove(L!("colour")));
            assert_eq!(uvars.get(L!("colour")), None);
            assert!(!uvars.remove(L!("colour")), "nothing is left to erase");
            assert!(uvars.get_table().is_empty());
        }

        /// Verifies: REQ-SHELL-408. Technique: decision-table. Oracle: invariant.
        /// The oracle: in the session's own sets and erasures, the export generation rises
        /// for each that changes an exported variable and for no other (a read of the file
        /// counts every changed value, as fish does; another test holds that).
        #[test]
        fn a_set_or_erasure_raises_the_export_generation_only_for_an_exported_variable() {
            let mut uvars = EnvUniversal::new();
            let start = uvars.get_export_generation();
            uvars.set(L!("plain"), variable(&["1"], flags(false, false)));
            assert_eq!(uvars.get_export_generation(), start);
            uvars.set(L!("shared"), variable(&["1"], flags(true, false)));
            assert_eq!(uvars.get_export_generation(), start + 1);
            // The same value again changes nothing and marks nothing.
            uvars.set(L!("shared"), variable(&["1"], flags(true, false)));
            assert_eq!(uvars.get_export_generation(), start + 1);
            assert!(uvars.remove(L!("plain")));
            assert_eq!(uvars.get_export_generation(), start + 1);
            assert!(uvars.remove(L!("shared")));
            assert_eq!(uvars.get_export_generation(), start + 2);
        }

        /// Verifies: REQ-SHELL-406. Technique: partition. Oracle: specification.
        /// The oracle: fish 4.10.0's `doc_src/cmds/set.rst`, `--names` with `-x` and `-u`.
        #[test]
        fn names_are_listed_by_whether_they_are_exported() {
            let mut uvars = EnvUniversal::new();
            uvars.set(L!("inner"), variable(&["1"], flags(false, false)));
            uvars.set(L!("outer"), variable(&["1"], flags(true, false)));
            let sorted = |mut names: Vec<WString>| {
                names.sort();
                names
            };
            assert_eq!(uvars.get_names(true, false), vec![L!("outer").to_owned()]);
            assert_eq!(uvars.get_names(false, true), vec![L!("inner").to_owned()]);
            assert_eq!(
                sorted(uvars.get_names(true, true)),
                vec![L!("inner").to_owned(), L!("outer").to_owned()]
            );
            assert_eq!(uvars.get_names(false, false), Vec::<WString>::new());
        }
    }

    /// The tests of the file's format, read and written.
    mod format {
        use atomos_aosh_common::{UnescapeFlags, UnescapeStringStyle, unescape_string};
        use atomos_aosh_widestring::bytes2wcstring;
        use rand::RngExt as _;
        use rand::rngs::SmallRng;

        use super::{ENCODE_DIRECT_BASE, char_offset, flags, read, variable};
        use crate::env::{EnvVar, VarTable};
        use crate::env_universal_common::{
            EnvUniversal, UvarFormat, append_file_entry, full_escape, version_of_comment,
        };
        use crate::prelude::*;
        use crate::tests::prelude::property;

        /// Verifies: REQ-SHELL-324. Technique: partition. Oracle: specification.
        /// The oracle: fish's own test: `test_universal_output`, fish 4.10.0.
        #[test]
        fn variables_are_written_sorted_with_their_flags_and_escapes() {
            let mut vars = VarTable::new();
            for (name, value) in [
                ("varA", variable(&["ValA1", "ValA2"], flags(false, false))),
                ("varB", variable(&["ValB1"], flags(true, false))),
                ("varC", variable(&["ValC1"], flags(false, false))),
                ("varD", variable(&["ValD1"], flags(true, true))),
                ("varE", variable(&["ValE1", "ValE2"], flags(false, true))),
            ] {
                vars.insert(WString::from_str(name), value);
            }
            vars.insert(
                L!("varF").to_owned(),
                EnvVar::new_vec(
                    vec![WString::from_chars([char_offset(ENCODE_DIRECT_BASE, 0xfc)])],
                    flags(false, false),
                ),
            );
            vars.insert(L!("varG").to_owned(), variable(&[], flags(false, false)));
            let expected = concat!(
                "# This file contains universal variable definitions of the atomos Shell (aosh).\n",
                "# VERSION: 3.0\n",
                "SETUVAR varA:ValA1\\x1eValA2\n",
                "SETUVAR --export varB:ValB1\n",
                "SETUVAR varC:ValC1\n",
                "SETUVAR --export --path varD:ValD1\n",
                "SETUVAR --path varE:ValE1\\x1eValE2\n",
                "SETUVAR varF:\\xfc\n",
                "SETUVAR varG:\\x1d\n",
            );
            assert_eq!(
                String::from_utf8_lossy(&EnvUniversal::serialise_with_vars(&vars)),
                expected
            );
        }

        /// Verifies: REQ-SHELL-324. Technique: partition. Oracle: specification.
        /// The oracle: fish 3.0's format: `\xHH`, `\uHHHH`, `\UHHHHHHHH`, read by the Shell's unescaping.
        #[test]
        fn each_class_of_character_is_escaped_as_the_format_writes_it() {
            let text: WString = ['a', '/', '_', ' ', '\u{e9}', '\u{1f600}']
                .into_iter()
                .chain([char_offset(ENCODE_DIRECT_BASE, 0x80)])
                .collect();
            assert_eq!(full_escape(&text), L!("a/_\\x20\\u00e9\\U0001f600\\x80"));
        }

        /// Verifies: REQ-SHELL-324. Technique: partition. Oracle: specification.
        /// The oracle: fish 4.10.0's `doc_src/language.rst`, variable names.
        #[test]
        fn a_variable_of_a_name_no_variable_has_is_left_out() {
            let mut written = b"before\n".to_vec();
            assert!(!append_file_entry(
                flags(true, false),
                L!("no name"),
                L!("value"),
                &mut written
            ));
            assert_eq!(written, b"before\n");
            let mut vars = VarTable::new();
            vars.insert(
                L!("1-bad").to_owned(),
                variable(&["x"], flags(false, false)),
            );
            vars.insert(L!("good").to_owned(), variable(&["x"], flags(false, false)));
            let (read_back, _) = read(&EnvUniversal::serialise_with_vars(&vars));
            assert_eq!(read_back.len(), 1);
            assert!(read_back.contains_key(L!("good")));
        }

        /// A text of up to eight pieces, each printable ASCII, a character
        /// of the basic plane or beyond it, a byte that is no UTF-8 or a
        /// control below the format's two marks, read as the Shell reads
        /// bytes: what a value can hold.
        fn drawn_text(random: &mut SmallRng) -> WString {
            let mut bytes = Vec::new();
            for _ in 0..random.random_range(0..8) {
                let character = match random.random_range(0..5) {
                    0 => char::from(random.random_range(b' '..=b'~')),
                    1 => char::from_u32(random.random_range(0x80..0xd800)).unwrap_or('x'),
                    2 => char::from_u32(random.random_range(0x1_0000..0x11_0000)).unwrap_or('y'),
                    3 => {
                        bytes.push(random.random_range(0x80..=0xff));
                        continue;
                    }
                    _ => char::from(random.random_range(1..0x1d_u8)),
                };
                bytes.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
            }
            bytes2wcstring(&bytes)
        }

        /// Verifies: REQ-SHELL-324. Technique: property. Oracle: relation.
        /// The oracle: a table written and read back is the same table.
        #[test]
        fn a_table_written_and_read_back_is_the_same_table() {
            property(
                "a_table_written_and_read_back_is_the_same_table",
                |random| {
                    let mut vars = VarTable::new();
                    for number in 0..random.random_range(0..6_u32) {
                        let length = random.random_range(0..4);
                        let values: Vec<WString> =
                            (0..length).map(|_| drawn_text(random)).collect();
                        let name = WString::from_str(&format!("var_{number}"));
                        let flags = flags(random.random(), random.random());
                        vars.insert(name, EnvVar::new_vec(values, flags));
                    }
                    vars
                },
                |vars| {
                    let written = EnvUniversal::serialise_with_vars(vars);
                    let (read_back, format) = read(&written);
                    let found = format!("read back as {format:?} {read_back:?}");
                    (format == UvarFormat::Fish3 && &read_back == vars)
                        .then_some(())
                        .ok_or(found)
                },
            );
        }

        /// Verifies: REQ-SHELL-324. Technique: partition. Oracle: specification.
        /// The oracle: fish's own test: `test_universal_parsing`, fish 4.10.0.
        #[test]
        fn lines_of_fish_3_are_read_with_their_flags_unknown_flags_passed_over() {
            let (vars, format) = read(
                concat!(
                    "# This file contains fish universal variable definitions.\n",
                    "# VERSION: 3.0\n",
                    "SETUVAR varA:ValA1\\x1eValA2\n",
                    "SETUVAR --export varB:ValB1\n",
                    "SETUVAR --nonsenseflag varC:ValC1\n",
                    "SETUVAR --export --path varD:ValD1\n",
                    "SETUVAR --path --path varE:ValE1\\x1eValE2\n",
                    "\n",
                    "# a comment between the lines\n",
                    "SETUVAR\t--later\tvarF:\\x1d\n",
                )
                .as_bytes(),
            );
            assert_eq!(format, UvarFormat::Fish3);
            let mut expected = VarTable::new();
            for (name, value) in [
                ("varA", variable(&["ValA1", "ValA2"], flags(false, false))),
                ("varB", variable(&["ValB1"], flags(true, false))),
                ("varC", variable(&["ValC1"], flags(false, false))),
                ("varD", variable(&["ValD1"], flags(true, true))),
                ("varE", variable(&["ValE1", "ValE2"], flags(false, true))),
                ("varF", variable(&[], flags(false, false))),
            ] {
                expected.insert(WString::from_str(name), value);
            }
            assert_eq!(vars, expected);
        }

        /// Verifies: REQ-SHELL-326. Technique: partition. Oracle: specification.
        /// The oracle: fish's own test: `test_universal_parsing_legacy`, fish 4.10.0.
        #[test]
        fn a_file_without_a_version_is_read_as_fish_2() {
            let (vars, format) = read(
                concat!(
                    "# This file contains fish universal variable definitions.\n",
                    "SET varA:ValA1\\x1eValA2\n",
                    "SET_EXPORT varB:ValB1\n",
                    "SETUVAR varC:ValC1\n",
                    "SET varD\n",
                )
                .as_bytes(),
            );
            assert_eq!(format, UvarFormat::Fish2);
            let mut expected = VarTable::new();
            expected.insert(
                L!("varA").to_owned(),
                variable(&["ValA1", "ValA2"], flags(false, false)),
            );
            expected.insert(
                L!("varB").to_owned(),
                variable(&["ValB1"], flags(true, false)),
            );
            assert_eq!(
                vars, expected,
                "the 3.0 line and the line without a colon are skipped"
            );
        }

        /// Verifies: REQ-SHELL-327. Technique: partition. Oracle: specification.
        /// The oracle: fish 3.0's format: `SETUVAR`, a name, a colon, an escaped value, UTF-8.
        #[test]
        fn a_line_that_cannot_be_read_is_skipped_and_the_rest_read() {
            let mut contents = b"# VERSION: 3.0\nSETUVAR good:1\n".to_vec();
            for line in [
                &b"SETUVARS bad1:1\n"[..],
                b"SET bad2:1\n",
                b"SETUVAR bad3\n",
                b"SETUVAR bad4:\\\n",
                b"SETUVAR bad5:\xff\n",
                b"SETUVAR\n",
            ] {
                contents.extend_from_slice(line);
            }
            contents.extend_from_slice(b"SETUVAR last:2\n");
            let (vars, _) = read(&contents);
            let mut names: Vec<_> = vars.keys().cloned().collect();
            names.sort();
            assert_eq!(names, vec![L!("good").to_owned(), L!("last").to_owned()]);
        }

        /// Verifies: REQ-SHELL-324, REQ-SHELL-325. Technique: boundary. Oracle: specification.
        /// The oracle: fish 4.10.0's `sscanf(line, "# VERSION: %64s")` as POSIX defines `sscanf`.
        #[test]
        fn the_version_is_read_as_the_c_library_scans_it() {
            let long_version = format!("# VERSION: 3.0{}", "x".repeat(70));
            for (line, version) in [
                (&b"# VERSION: 3.0"[..], Some(&b"3.0"[..])),
                (b"#VERSION:3.0", Some(b"3.0")),
                (b"#  \t VERSION:\x0b\x0c\r3.0  trailing", Some(b"3.0")),
                (b"# VERSION: 3.0\0 after the end", Some(b"3.0")),
                (b"# VERSION: 3.1", Some(b"3.1")),
                (
                    long_version.as_bytes(),
                    Some(&long_version.as_bytes()[11..75]),
                ),
                (b"# VERSION:", None),
                (b"# VERSION:   ", None),
                (b"# VERSION:\0 3.0", None),
                (b"# version: 3.0", None),
                (b" # VERSION: 3.0", None),
                (b"# blah blahVERSION: 3.0", None),
            ] {
                assert_eq!(version_of_comment(line), version, "{line:?}");
            }
        }

        /// Verifies: REQ-SHELL-324, REQ-SHELL-325, REQ-SHELL-326. Technique: decision-table. Oracle: specification.
        /// The oracle: fish's own test: `test_universal_formats`, fish 4.10.0.
        #[test]
        fn the_format_is_the_first_version_among_the_leading_comments() {
            for (contents, format) in [
                (&b"# VERSION: 3.0"[..], UvarFormat::Fish3),
                (b"# version: 3.0", UvarFormat::Fish2),
                (b"# blah blahVERSION: 3.0", UvarFormat::Fish2),
                (b"stuff\n# blah blahVERSION: 3.0", UvarFormat::Fish2),
                (b"# blah\n# VERSION: 3.0", UvarFormat::Fish3),
                (b"# blah\n#VERSION: 3.0", UvarFormat::Fish3),
                (b"# blah\n#VERSION:3.0", UvarFormat::Fish3),
                (b"# blah\n#VERSION:3.1", UvarFormat::Future),
                (b"\n\n# VERSION: 3.0\n# VERSION: 9", UvarFormat::Fish3),
                (b"SETUVAR a:1\n# VERSION: 3.0", UvarFormat::Fish2),
                (b"", UvarFormat::Fish2),
            ] {
                assert_eq!(
                    EnvUniversal::format_for_contents(contents),
                    format,
                    "{contents:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-325. Technique: partition. Oracle: specification.
        /// The oracle: a newer format is read as the newest known.
        #[test]
        fn a_file_of_a_newer_version_is_read_as_fish_3() {
            let (vars, format) = read(b"# VERSION: 4.0\nSETUVAR --path later:a\\x1eb\n");
            assert_eq!(format, UvarFormat::Future);
            assert_eq!(
                vars.get(L!("later")),
                Some(&variable(&["a", "b"], flags(false, true)))
            );
        }

        /// Verifies: REQ-SHELL-324. Technique: partition. Oracle: specification.
        /// The oracle: the escapes the Shell's `\u` and `\U` read, `doc_src/language.rst`.
        #[test]
        fn an_escaped_value_unescapes_to_the_written_text() {
            let text = WString::from_str("tab\there \u{e9}\u{1f600}");
            let unescaped = unescape_string(
                &full_escape(&text),
                UnescapeStringStyle::Script(UnescapeFlags::default()),
            );
            assert_eq!(unescaped, Some(text));
        }
    }

    /// The tests of the file shared between sessions.
    mod file {
        use atomos_aosh_widestring::{osstr2wcstring, wcs2osstring};

        use super::{flags, serial, test_init, variable, variables_file};
        use crate::env::EnvVar;
        use crate::env_universal_common::{EnvUniversal, MAX_READ_SIZE, vars_path_in};
        use crate::path::{ValidatedPath, path_get_config};
        use crate::prelude::*;
        use crate::wutil::file_id_for_path;

        /// The callbacks a sync of `uvars` found, sorted by name, as
        /// `(name, value)`.
        fn synced(uvars: &mut EnvUniversal) -> Vec<(WString, Option<WString>)> {
            let (_, callbacks) = uvars.sync();
            let mut changes: Vec<_> = callbacks
                .unwrap_or_default()
                .into_iter()
                .map(|change| (change.key, change.value.map(|value| value.as_string())))
                .collect();
            changes.sort();
            changes
        }

        /// Verifies: REQ-SHELL-322. Technique: state-transition. Oracle: specification.
        /// The oracle: fish's own test: `test_universal`, fish 4.10.0.
        #[test]
        fn variables_set_and_erased_in_one_session_are_in_the_file_for_the_next() {
            test_init();
            let (_directory, path) = variables_file();
            let writer_path = path.clone();
            std::thread::spawn(move || {
                let mut uvars = EnvUniversal::new();
                assert_eq!(uvars.initialise_at_path(writer_path), None, "no file yet");
                for number in 0..8 {
                    uvars.set(
                        &sprintf!("key_%d", number),
                        EnvVar::new(sprintf!("val_%d", number), flags(false, false)),
                    );
                    assert!(uvars.sync().0, "a change is written");
                }
                assert!(uvars.remove(L!("key_0")));
                assert!(uvars.sync().0, "an erasure is written");
            })
            .join()
            .expect("the writing session ends");

            let mut uvars = EnvUniversal::new();
            let callbacks = uvars.initialise_at_path(path).unwrap_or_default();
            assert_eq!(callbacks.len(), 7, "each variable read is announced");
            for number in 0..8 {
                let expected = (number != 0)
                    .then(|| EnvVar::new(sprintf!("val_%d", number), flags(false, false)));
                assert_eq!(uvars.get(&sprintf!("key_%d", number)), expected);
            }
        }

        /// Verifies: REQ-SHELL-323. Technique: state-transition. Oracle: specification.
        /// The oracle: fish's own test: `test_universal_callbacks`, fish 4.10.0.
        #[test]
        fn a_session_sees_the_others_changes_and_keeps_its_own() {
            test_init();
            let (_directory, path) = variables_file();
            let mut first = EnvUniversal::new();
            let mut second = EnvUniversal::new();
            assert_eq!(first.initialise_at_path(path.clone()), None);
            assert_eq!(second.initialise_at_path(path), None);
            let plain = flags(false, false);
            for name in [
                "alpha", "beta", "delta", "epsilon", "lambda", "kappa", "omicron",
            ] {
                first.set(&WString::from_str(name), variable(&["1"], plain));
            }
            synced(&mut first);
            synced(&mut second);

            first.set(L!("alpha"), variable(&["2"], plain)); // a value changed
            first.set(L!("beta"), variable(&["1"], flags(true, false))); // exported
            assert!(first.remove(L!("delta"))); // erased
            first.set(L!("epsilon"), variable(&["1"], plain)); // no change
            synced(&mut first);

            // The second session's own changes stand against the file's.
            second.set(L!("lambda"), variable(&["1"], plain));
            second.set(L!("kappa"), variable(&["2"], plain));
            let generation = second.get_export_generation();
            assert_eq!(
                synced(&mut second),
                vec![
                    (L!("alpha").to_owned(), Some(L!("2").to_owned())),
                    (L!("beta").to_owned(), Some(L!("1").to_owned())),
                    (L!("delta").to_owned(), None),
                ]
            );
            assert_eq!(second.get(L!("kappa")), Some(variable(&["2"], plain)));
            // Each changed value raises it, as fish counts: alpha and beta.
            assert_eq!(second.get_export_generation(), generation + 2);

            // The first session hears of the second's change, and of an
            // exported variable erased.
            assert!(second.remove(L!("beta")));
            synced(&mut second);
            let generation = first.get_export_generation();
            assert_eq!(
                synced(&mut first),
                vec![
                    (L!("beta").to_owned(), None),
                    (L!("kappa").to_owned(), Some(L!("2").to_owned())),
                ]
            );
            // The exported beta erased, and kappa's value changed.
            assert_eq!(first.get_export_generation(), generation + 2);
            // Read once, the file is not read again until it changes.
            assert_eq!(first.sync(), (false, None));
        }

        /// Verifies: REQ-SHELL-323. Technique: state-transition. Oracle: specification.
        /// The oracle: fish 4.10.0's `doc_src/language.rst`, "Universal Variables": a
        /// change is propagated to every session.
        #[test]
        fn an_erasure_not_yet_written_survives_another_session_s_write() {
            test_init();
            let (_directory, path) = variables_file();
            let mut first = EnvUniversal::new();
            let mut second = EnvUniversal::new();
            assert_eq!(first.initialise_at_path(path.clone()), None);
            assert_eq!(second.initialise_at_path(path.clone()), None);
            first.set(L!("a"), variable(&["1"], flags(false, false)));
            first.set(L!("b"), variable(&["1"], flags(false, false)));
            synced(&mut first);
            synced(&mut second);

            first.set(L!("a"), variable(&["2"], flags(false, false)));
            synced(&mut first);
            assert!(second.remove(L!("b")));
            assert_eq!(
                synced(&mut second),
                vec![(L!("a").to_owned(), Some(L!("2").to_owned()))]
            );
            assert_eq!(second.get(L!("b")), None);
            let mut third = EnvUniversal::new();
            third.initialise_at_path(path);
            assert_eq!(
                third.get(L!("a")),
                Some(variable(&["2"], flags(false, false)))
            );
            assert_eq!(third.get(L!("b")), None, "the erasure was written");
        }

        /// Verifies: REQ-SHELL-325. Technique: state-transition. Oracle: specification.
        /// The oracle: fish's own test: `test_universal_ok_to_save`, fish 4.10.0.
        #[test]
        fn a_file_of_a_newer_version_is_never_written_over() {
            test_init();
            let (_directory, path) = variables_file();
            std::fs::write(wcs2osstring(&path), b"# VERSION: 99999.99\n").expect("written");
            let before = file_id_for_path(&path).expect("the file is there");

            let mut uvars = EnvUniversal::new();
            assert_eq!(uvars.initialise_at_path(path.clone()), Some(vec![]));
            assert!(!uvars.is_ok_to_save());
            uvars.set(L!("SOMEVAR"), variable(&["SOMEVALUE"], flags(false, false)));
            assert_eq!(uvars.sync(), (true, None));
            assert!(!uvars.is_ok_to_save());
            assert_eq!(file_id_for_path(&path).expect("still there"), before);
            assert_eq!(
                std::fs::read(wcs2osstring(&path)).expect("read"),
                b"# VERSION: 99999.99\n"
            );
        }

        /// Verifies: REQ-SHELL-325. Technique: state-transition. Oracle: specification.
        /// The oracle: a newer format is never written over.
        #[test]
        fn a_newer_version_written_by_another_session_stops_the_writes() {
            test_init();
            let (_directory, path) = variables_file();
            let mut uvars = EnvUniversal::new();
            assert_eq!(uvars.initialise_at_path(path.clone()), None);
            uvars.set(L!("mine"), variable(&["1"], flags(false, false)));
            assert!(uvars.sync().0);
            assert!(uvars.is_ok_to_save());

            // A later Shell rewrites the file in its own format.
            let newer = b"# VERSION: 4.0\nSETUVAR theirs:2\n";
            std::fs::write(wcs2osstring(&path), newer).expect("written");
            uvars.set(L!("mine"), variable(&["3"], flags(false, false)));
            let (_, callbacks) = uvars.sync();
            assert!(!uvars.is_ok_to_save());
            assert_eq!(std::fs::read(wcs2osstring(&path)).expect("read"), newer);
            assert_eq!(callbacks.map(|changes| changes.len()), Some(1), "theirs");
            assert_eq!(
                uvars.get(L!("mine")),
                Some(variable(&["3"], flags(false, false)))
            );
        }

        /// Verifies: REQ-SHELL-400. Technique: state-transition. Oracle: invariant.
        /// The oracle: a table bound to no file reads and writes nothing.
        #[test]
        fn a_table_bound_to_no_file_reads_and_writes_nothing() {
            let mut uvars = EnvUniversal::new();
            assert_eq!(uvars.initialise_at_path(WString::new()), None);
            uvars.set(L!("kept"), variable(&["1"], flags(false, false)));
            assert_eq!(uvars.sync(), (false, None));
            assert_eq!(
                uvars.get(L!("kept")),
                Some(variable(&["1"], flags(false, false)))
            );
        }

        /// Verifies: REQ-SHELL-322. Technique: fault-injection. Oracle: specification.
        /// The oracle: a failed write keeps the session's variables.
        #[test]
        fn a_file_that_cannot_be_written_or_read_leaves_the_table_as_it_is() {
            test_init();
            let (directory, _) = variables_file();
            let missing = osstr2wcstring(directory.path().join("missing").join("vars"));
            let mut uvars = EnvUniversal::new();
            assert_eq!(uvars.initialise_at_path(missing), None);
            uvars.set(L!("kept"), variable(&["1"], flags(false, false)));
            assert_eq!(uvars.sync(), (false, None), "the directory is missing");
            assert_eq!(
                uvars.get(L!("kept")),
                Some(variable(&["1"], flags(false, false)))
            );

            // A file read once and then removed is not read.
            let (_other, path) = variables_file();
            std::fs::write(wcs2osstring(&path), b"# VERSION: 3.0\nSETUVAR a:1\n").expect("written");
            let mut reader = EnvUniversal::new();
            assert_eq!(
                reader
                    .initialise_at_path(path.clone())
                    .map(|changes| changes.len()),
                Some(1)
            );
            std::fs::remove_file(wcs2osstring(&path)).expect("removed");
            assert_eq!(reader.sync(), (false, None));
            assert_eq!(
                reader.get(L!("a")),
                Some(variable(&["1"], flags(false, false)))
            );
        }

        /// Verifies: REQ-SHELL-327. Technique: fault-injection. Oracle: specification.
        /// The oracle: what cannot be read is no variable.
        #[test]
        fn a_directory_in_the_file_s_place_gives_no_variables() {
            test_init();
            let (directory, _) = variables_file();
            let mut uvars = EnvUniversal::new();
            let callbacks = uvars.initialise_at_path(osstr2wcstring(directory.path()));
            assert_eq!(callbacks.unwrap_or_default(), vec![]);
            assert!(uvars.get_table().is_empty());
        }

        /// Verifies: REQ-SHELL-327. Technique: boundary. Oracle: specification.
        /// The oracle: at most 16 MiB read, up to its last whole line.
        #[test]
        fn a_file_past_sixteen_mebibytes_is_read_up_to_its_last_whole_line() {
            test_init();
            let (_directory, path) = variables_file();
            let mut contents = b"# VERSION: 3.0\nSETUVAR first:1\nSETUVAR second:".to_vec();
            let bound = usize::try_from(MAX_READ_SIZE).expect("16 MiB is an index");
            contents.resize(bound + 10, b'b');
            contents.push(b'\n');
            std::fs::write(wcs2osstring(&path), &contents).expect("written");
            let mut uvars = EnvUniversal::new();
            assert!(uvars.initialise_at_path(path).is_some());
            let mut names: Vec<_> = uvars.get_table().keys().cloned().collect();
            names.sort();
            assert_eq!(names, vec![L!("first").to_owned()]);
        }

        /// Verifies: REQ-SHELL-400. Technique: partition. Oracle: specification.
        /// The oracle: the coordinator's ruling 7: `fish_variables` in the Shell's configuration directory.
        #[test]
        fn the_file_is_fish_variables_in_the_configuration_directory() {
            let usable = ValidatedPath {
                path: L!("/home/person/.config/aosh"),
                ok: true,
            };
            assert_eq!(
                vars_path_in(&usable),
                L!("/home/person/.config/aosh/fish_variables")
            );
            let unusable = ValidatedPath {
                path: L!("/home/person/.config/aosh"),
                ok: false,
            };
            assert_eq!(vars_path_in(&unusable), L!(""));
        }

        /// Verifies: REQ-SHELL-322. Technique: partition. Oracle: specification.
        /// The oracle: the coordinator's ruling 7 (the file `fish_variables` in the
        /// Shell's configuration directory, whatever directory `path_get_config` gives).
        #[test]
        fn the_shell_s_table_is_written_to_fish_variables_in_its_configuration_directory() {
            let _serial = serial();
            test_init();
            let file = path_get_config().path.to_owned() + L!("/fish_variables");
            let mut uvars = EnvUniversal::new();
            uvars.initialise();
            let name = L!("aosh_test_written_here");
            uvars.set(name, variable(&["1"], flags(false, false)));
            assert!(uvars.sync().0);
            let written = std::fs::read(wcs2osstring(&file)).expect("the file is written");
            let line = b"SETUVAR aosh_test_written_here:1\n";
            assert!(written.windows(line.len()).any(|found| found == line));
            assert!(uvars.remove(name));
            assert!(uvars.sync().0);
        }
    }
}

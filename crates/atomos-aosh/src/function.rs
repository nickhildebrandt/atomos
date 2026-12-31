// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/function.rs`; its message look-up and its
//! embedded files cut, two defects mended and its items documented.
//!
//! The functions the Shell knows: their store, by name, with each one's
//! definition and properties, and their autoloading from
//! `$fish_function_path` and the data directory. Running a function is
//! the parser's; this module keeps them.

use std::collections::{HashMap, HashSet};
use std::num::NonZeroU32;
use std::os::unix::ffi::OsStrExt as _;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use atomos_aosh_common::{FilenameRef, assert_sync, escape};
use atomos_aosh_widestring::bytes2wcstring;

use crate::{
    ast::{self, Node as _},
    autoload::{Autoload, AutoloadResult},
    common::valid_func_name,
    complete::complete_wrap_map,
    env::{EnvStack, Environment},
    event::{self, EventDescription},
    global_safety::RelaxedAtomicBool,
    parse_tree::NodeRef,
    parser::Parser,
    parser_keywords::parser_keywords_is_reserved,
    prelude::*,
    proc::Pid,
    wutil::dir_iter::DirIter,
};

/// A function's definition and properties, as `function` made them.
#[derive(Clone)]
pub struct FunctionProperties {
    /// The function's statement, with the source it was parsed from.
    pub func_node: NodeRef<ast::BlockStatement>,

    /// The names its arguments are bound to (`--argument-names`).
    pub named_arguments: Vec<WString>,

    /// Its description.
    pub description: WString,

    /// The variables it inherited from where it was defined, as (name,
    /// values) pairs.
    pub inherit_vars: Box<[(WString, Vec<WString>)]>,

    /// Whether calling it shadows the variables of the calling function.
    pub shadow_scope: bool,

    /// Whether it was autoloaded: the one field changed after it is made.
    pub is_autoload: RelaxedAtomicBool,

    /// The file that defined it, or none where it was typed or copied.
    pub definition_file: Option<FilenameRef>,

    /// For a copy, the line (from 1) of the statement that copied it.
    pub copy_definition_lineno: Option<NonZeroU32>,
}

// The properties are shared between threads.
const _: () = assert_sync::<FunctionProperties>();

impl std::fmt::Debug for FunctionProperties {
    /// Every property but the statement, whose parse tree says nothing
    /// a reader of the properties looks for.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FunctionProperties")
            .field("named_arguments", &self.named_arguments)
            .field("description", &self.description)
            .field("inherit_vars", &self.inherit_vars)
            .field("shadow_scope", &self.shadow_scope)
            .field("is_autoload", &self.is_autoload)
            .field("definition_file", &self.definition_file)
            .field("copy_definition_lineno", &self.copy_definition_lineno)
            .finish_non_exhaustive()
    }
}

/// The store of every function; one, under a lock.
struct FunctionSet {
    /// The functions, by name.
    funcs: HashMap<WString, Arc<FunctionProperties>>,

    /// The functions a person erased, which are not autoloaded again.
    autoload_tombstones: HashSet<WString>,

    /// The autoloader of the functions.
    autoloader: Autoload,
}

impl FunctionSet {
    /// Takes the function `name` out, with its event handlers; answers
    /// whether there was one.
    fn remove(&mut self, name: &wstr) -> bool {
        if self.funcs.remove(name).is_some() {
            event::remove_function_handlers(name);
            true
        } else {
            false
        }
    }

    /// The function `name`'s properties, or none.
    fn get_props(&self, name: &wstr) -> Option<Arc<FunctionProperties>> {
        self.funcs.get(name).cloned()
    }

    /// Whether `name` may be autoloaded: not where a function of that name
    /// was defined other than by autoloading, nor where it was erased.
    fn allow_autoload(&self, name: &wstr) -> bool {
        let has_explicit_func = self
            .funcs
            .get(name)
            .is_some_and(|props| !props.is_autoload.load());
        !has_explicit_func && !self.autoload_tombstones.contains(name)
    }
}

/// The store of every function.
static FUNCTION_SET: LazyLock<Mutex<FunctionSet>> = LazyLock::new(|| {
    Mutex::new(FunctionSet {
        funcs: HashMap::new(),
        autoload_tombstones: HashSet::new(),
        autoloader: Autoload::new(L!("fish_function_path")),
    })
});

/// The store, locked. A thread that panicked holding it left it whole:
/// each change is one insertion or removal of a map or a set.
fn function_set() -> MutexGuard<'static, FunctionSet> {
    FUNCTION_SET.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Autoloads the function `name` where it may be and its file is new or
/// changed, running the file's script in `parser`; answers whether a file
/// was loaded.
pub fn load(name: &wstr, parser: &mut Parser) -> bool {
    // The file is sourced with the store unlocked: its script defines the
    // function, which takes the lock.
    let path_to_autoload = {
        let mut funcset = function_set();
        if funcset.allow_autoload(name) {
            match funcset
                .autoloader
                .resolve_command(name, EnvStack::globals())
            {
                AutoloadResult::Path(path) => Some(path),
                AutoloadResult::Loaded | AutoloadResult::Pending | AutoloadResult::None => None,
            }
        } else {
            None
        }
    };
    let Some(path_to_autoload) = path_to_autoload else {
        return false;
    };
    Autoload::perform_autoload(&path_to_autoload, parser);
    function_set().autoloader.mark_autoload_finished(name);
    true
}

/// Adds to `names` the functions that may be autoloaded: each `.fish` file
/// (not a directory, and not named `.fish` alone) of `$fish_function_path`'s
/// directories and the data directory's `functions`, those beginning with
/// `_` only where `get_hidden`.
fn autoload_names(names: &mut HashSet<WString>, vars: &dyn Environment, get_hidden: bool) {
    let mut directories: Vec<WString> = vars
        .get_unless_empty(L!("fish_function_path"))
        .map_or_else(Vec::new, |path_var| path_var.as_list().to_vec());
    // The Shell's own functions, as fish listed its embedded ones.
    if let Some(data) = crate::env::config_paths::language_data() {
        let mut functions = bytes2wcstring(data.as_os_str().as_bytes());
        functions.push_str("/functions");
        directories.push(functions);
    }
    for directory in &directories {
        let Ok(mut dir) = DirIter::new(directory) else {
            continue;
        };
        // A directory read that fails ends that directory's names: a read
        // that failed is not asked again (fish asked again, and a lasting
        // failure would have repeated without end).
        while let Some(Ok(entry)) = dir.next() {
            if !get_hidden && entry.name().char_at(0) == '_' {
                continue;
            }
            let suffix = L!(".fish");
            let name = entry.name();
            if name.len() > suffix.len() && name.ends_with(suffix) && !entry.is_dir() {
                names.insert(name.slice_to(name.len() - suffix.len()).to_owned());
            }
        }
    }
}

/// Adds the function `name`, replacing one of that name and its handlers;
/// it counts as autoloaded where its file is being autoloaded now. An
/// empty name adds nothing.
pub fn add(name: WString, props: Arc<FunctionProperties>) {
    let mut funcset = function_set();
    if name.is_empty() {
        return;
    }
    funcset.remove(&name);
    props
        .is_autoload
        .store(funcset.autoloader.autoload_in_progress(&name));
    funcset.funcs.insert(name, props);
}

/// The function `name`'s properties, or none; never autoloads. A
/// keyword names no function.
#[must_use]
pub fn get_props(name: &wstr) -> Option<Arc<FunctionProperties>> {
    if parser_keywords_is_reserved(name) {
        None
    } else {
        function_set().get_props(name)
    }
}

/// The function `name`'s properties, or none, autoloading it first.
pub fn get_props_autoload(name: &wstr, parser: &mut Parser) -> Option<Arc<FunctionProperties>> {
    if parser_keywords_is_reserved(name) {
        return None;
    }
    load(name, parser);
    get_props(name)
}

/// Whether the function `cmd` exists, autoloading it.
pub fn exists(cmd: &wstr, parser: &mut Parser) -> bool {
    if !valid_func_name(cmd) {
        return false;
    }
    get_props_autoload(cmd, parser).is_some()
}

/// Whether the function `cmd` is defined, or a file of the autoload
/// directories defines it; never autoloads.
#[must_use]
pub fn exists_no_autoload(cmd: &wstr) -> bool {
    if !valid_func_name(cmd) || parser_keywords_is_reserved(cmd) {
        return false;
    }
    let mut funcset = function_set();
    let tombstoned = funcset.autoload_tombstones.contains(cmd);
    funcset.funcs.contains_key(cmd) || (!tombstoned && funcset.autoloader.can_autoload(cmd))
}

/// Erases the function `name`, which is not autoloaded again.
pub fn remove(name: &wstr) {
    let mut funcset = function_set();
    funcset.remove(name);
    funcset.autoload_tombstones.insert(name.to_owned());
}

/// The function's body: everything from the end of its header (comments
/// the header holds included, fish-shell issue 5285) to its `end`, not the
/// `end` itself.
fn get_function_body_source(props: &FunctionProperties) -> &wstr {
    // A statement parsed whole has both ranges; one without is taken as
    // having no body.
    let header = props.func_node.header.try_source_range();
    let end = props.func_node.end.try_source_range();
    header.zip(end).map_or(L!(""), |(header, end)| {
        let body_start = header.start as usize + header.length as usize;
        let body_end = end.start as usize;
        props
            .func_node
            .parsed_source()
            .src
            .slice_to(body_end)
            .slice_from(body_start.min(body_end))
    })
}

/// Sets the description of the function `name`, autoloading it first;
/// nothing where there is no such function.
pub(crate) fn set_desc(name: &wstr, desc: WString, parser: &mut Parser) {
    load(name, parser);
    let mut funcset = function_set();
    if let Some(props) = funcset.funcs.get(name) {
        // The properties are shared with other threads, so they are copied
        // and replaced, never changed.
        let mut new_props = props.as_ref().clone();
        new_props.description = desc;
        funcset.funcs.insert(name.to_owned(), Arc::new(new_props));
    }
}

/// Defines `new_name` as a copy of the function `name`, from the place
/// `parser` runs now; answers whether `name` exists. A function already
/// named `new_name` stays as it is.
pub fn copy(name: &wstr, new_name: WString, parser: &Parser) -> bool {
    let definition_file = parser.current_filename();
    let copy_definition_lineno = parser.lineno();
    let mut funcset = function_set();
    let Some(props) = funcset.get_props(name) else {
        return false;
    };
    let mut new_props = props.as_ref().clone();
    new_props.is_autoload.store(false);
    new_props.definition_file = definition_file;
    new_props.copy_definition_lineno = copy_definition_lineno;
    funcset
        .funcs
        .entry(new_name)
        .or_insert_with(|| Arc::new(new_props));
    true
}

/// The names of every function, defined or autoloadable, those beginning
/// with `_` only where `get_hidden`, in no order.
pub fn get_names(get_hidden: bool, vars: &dyn Environment) -> Vec<WString> {
    let mut names = HashSet::<WString>::new();
    let funcset = function_set();
    autoload_names(&mut names, vars, get_hidden);
    for name in funcset.funcs.keys() {
        if !get_hidden && (name.is_empty() || name.char_at(0) == '_') {
            continue;
        }
        names.insert(name.clone());
    }
    names.into_iter().collect()
}

/// Takes the changed `$fish_function_path` into account: the autoloaded
/// functions are forgotten, to be loaded again from the new path.
pub fn invalidate_path() {
    let mut funcset = function_set();
    funcset.funcs.retain(|_, props| !props.is_autoload.load());
    funcset.autoloader.clear();
}

impl FunctionProperties {
    /// The file that defined the function, or none where it was typed or
    /// copied.
    #[must_use]
    pub fn definition_file(&self) -> Option<&wstr> {
        self.definition_file.as_ref().map(|file| file.as_utfstr())
    }

    /// The variables the function inherited from where it was defined.
    #[must_use]
    pub fn inherit_vars(&self) -> &[(WString, Vec<WString>)] {
        &self.inherit_vars
    }

    /// The line (from 1) the function was defined on: its copy's line for
    /// a copy, else the line its statement begins on.
    #[must_use]
    pub fn definition_lineno(&self) -> i32 {
        if let Some(captured_lineno) = self.copy_definition_lineno {
            return i32::try_from(captured_lineno.get()).unwrap_or(i32::MAX);
        }
        // A statement that was parsed has a range; one with none is taken
        // as standing at the source's start.
        let func_start = self
            .func_node
            .try_source_range()
            .map_or(0, |range| range.start as usize);
        let source = &self.func_node.parsed_source().src;
        let newlines = source
            .slice_to(func_start.min(source.char_count()))
            .chars()
            .filter(|&c| c == '\n')
            .count();
        i32::try_from(newlines)
            .unwrap_or(i32::MAX)
            .saturating_add(1)
    }

    /// The function's definition as `functions name` prints it: the
    /// `function` line with its wrapped commands, description, scope,
    /// event handlers and named arguments, its inherited variables as
    /// `set -l` lines, its body and `end`. The function does not know its
    /// own name, so the caller gives it.
    #[must_use]
    pub fn annotated_definition(&self, name: &wstr) -> WString {
        let mut out = WString::new();
        let body = get_function_body_source(self);

        out.push_str("function");
        // The name comes first, but where it begins with `-`, after the
        // options, behind `--` (fish wrote two spaces before the first
        // option then).
        let defer_function_name = name.char_at(0) == '-';
        if !defer_function_name {
            out.push(' ');
            out.push_utfstr(&escape(name));
        }

        if let Some(wrapped_cmds) = complete_wrap_map().get(name) {
            for wrapped_cmd in wrapped_cmds {
                out.push_str(" --wraps=");
                out.push_utfstr(&escape(wrapped_cmd));
            }
        }

        if !self.description.is_empty() {
            out.push_str(" --description ");
            out.push_utfstr(&escape(&self.description));
        }

        if !self.shadow_scope {
            out.push_str(" --no-scope-shadowing");
        }

        for handler in event::get_function_handlers(name) {
            push_handler_option(&mut out, &handler.desc);
        }

        if !self.named_arguments.is_empty() {
            out.push_str(" --argument-names");
            for argument in &self.named_arguments {
                sprintf!(=> &mut out, " %s", argument);
            }
        }

        if defer_function_name {
            out.push_str(" -- ");
            out.push_utfstr(&escape(name));
        }

        // As fish_indent would indent them: the function's own indentation
        // is not known.
        for (variable, values) in &self.inherit_vars {
            sprintf!(=> &mut out, "\n    set -l %s", variable);
            for value in values {
                out.push(' ');
                out.push_utfstr(&escape(value));
            }
        }
        out.push('\n');
        out.push_utfstr(body);
        if !body.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("end\n");
        out
    }
}

/// Writes the `function` option that defines a handler of `desc`.
fn push_handler_option(out: &mut WString, desc: &EventDescription) {
    match desc {
        EventDescription::Signal { signal } => {
            sprintf!(=> out, " --on-signal %s", signal.name());
        }
        EventDescription::Variable { name } => {
            sprintf!(=> out, " --on-variable %s", name);
        }
        EventDescription::ProcessExit { pid } => {
            let pid = pid.as_ref().map_or(0, Pid::get);
            sprintf!(=> out, " --on-process-exit %d", pid);
        }
        EventDescription::JobExit { pid, .. } => {
            let pid = pid.as_ref().map_or(0, Pid::get);
            sprintf!(=> out, " --on-job-exit %d", pid);
        }
        EventDescription::CallerExit { .. } => {
            out.push_str(" --on-job-exit caller");
        }
        EventDescription::Generic { param } => {
            sprintf!(=> out, " --on-event %s", param);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{
        copy, exists, exists_no_autoload, get_names, get_props, get_props_autoload,
        invalidate_path, load, push_handler_option, remove, set_desc,
    };
    use crate::env::EnvStack;
    use crate::event::EventDescription;
    use crate::io::IoChain;
    use crate::prelude::*;
    use crate::proc::{Job, JobProperties, Pid};
    use crate::signal::RawSignal;
    use crate::tests::prelude::{TestEnvironment, TestParser, serial, test_init};

    /// Runs `script` in `parser`.
    fn run(parser: &mut TestParser, script: &str) {
        parser.eval(&WString::from_str(script), &IoChain::new());
    }

    /// Verifies: REQ-SHELL-57. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_function_is_defined_replaced_copied_and_erased() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        run(
            parser,
            "function m5_greet --description first; echo one; end",
        );
        assert_eq!(get_props(L!("m5_greet")).unwrap().description, L!("first"));
        run(
            parser,
            "function m5_greet --description second; echo two; end",
        );
        let props = get_props(L!("m5_greet")).unwrap();
        assert_eq!(props.description, L!("second"));
        assert!(!props.is_autoload.load());
        assert_eq!(props.definition_file(), None);
        assert_eq!(props.definition_lineno(), 1);

        assert!(copy(L!("m5_greet"), L!("m5_copied").to_owned(), parser));
        assert!(!copy(L!("m5_no_such"), L!("m5_never").to_owned(), parser));
        assert!(get_props(L!("m5_never")).is_none());
        let copied = get_props(L!("m5_copied")).unwrap();
        assert_eq!(copied.description, L!("second"));
        // A copy does not replace a function of its name.
        run(parser, "function m5_kept --description kept; end");
        assert!(copy(L!("m5_greet"), L!("m5_kept").to_owned(), parser));
        assert_eq!(get_props(L!("m5_kept")).unwrap().description, L!("kept"));

        set_desc(L!("m5_copied"), L!("third").to_owned(), parser);
        assert_eq!(get_props(L!("m5_copied")).unwrap().description, L!("third"));
        set_desc(L!("m5_no_such"), L!("none").to_owned(), parser);
        assert!(get_props(L!("m5_no_such")).is_none());

        assert!(exists(L!("m5_greet"), parser));
        assert!(exists_no_autoload(L!("m5_greet")));
        for name in ["m5_greet", "m5_copied", "m5_kept"] {
            remove(&WString::from_str(name));
        }
        assert!(!exists(L!("m5_greet"), parser));
        assert!(!exists_no_autoload(L!("m5_greet")));
    }

    /// Verifies: REQ-SHELL-57. Technique: partition. Oracle: specification.
    #[test]
    fn a_keyword_or_an_invalid_name_is_no_function() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        for name in [L!("if"), L!("end")] {
            assert!(get_props(name).is_none());
            assert!(get_props_autoload(name, parser).is_none());
            assert!(!exists(name, parser));
            assert!(!exists_no_autoload(name));
        }
        for name in [L!(""), L!("-x"), L!("a/b"), L!("a\0b")] {
            assert!(!exists(name, parser));
            assert!(!exists_no_autoload(name));
        }
        // An empty name adds nothing.
        run(parser, "function m5_empty_source; end");
        let props = get_props(L!("m5_empty_source")).unwrap();
        super::add(WString::new(), props);
        assert!(get_props(L!("")).is_none());
        remove(L!("m5_empty_source"));
    }

    /// Verifies: REQ-SHELL-57. Technique: scenario. Oracle: specification.
    #[test]
    fn an_erased_function_is_not_autoloaded_again_and_a_path_change_forgets_autoloads() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        let directory = crate::tests::prelude::scratch_directory();
        std::fs::write(
            directory.path().join("m5_loaded.fish"),
            "function m5_loaded --description loaded; end\n",
        )
        .unwrap();
        let path = directory.path().to_str().unwrap();
        run(parser, &format!("set -g fish_function_path {path}"));

        // The autoloader takes the new path's directories when it is next
        // asked to load (fish's order): from then on the file is known.
        assert!(load(L!("m5_loaded"), parser));
        assert!(exists_no_autoload(L!("m5_loaded")));
        assert!(
            !load(L!("m5_loaded"), parser),
            "an unchanged file is loaded once"
        );
        let props = get_props(L!("m5_loaded")).unwrap();
        assert!(props.is_autoload.load());
        assert!(
            props
                .definition_file()
                .unwrap()
                .ends_with(L!("/m5_loaded.fish"))
        );

        invalidate_path();
        assert!(
            get_props(L!("m5_loaded")).is_none(),
            "an autoloaded function is forgotten"
        );
        assert!(exists(L!("m5_loaded"), parser), "and loaded again");

        remove(L!("m5_loaded"));
        assert!(
            !exists(L!("m5_loaded"), parser),
            "an erased function stays erased"
        );
        assert!(!exists_no_autoload(L!("m5_loaded")));
        run(parser, "set -e fish_function_path");
    }

    /// Verifies: REQ-SHELL-57. Technique: partition. Oracle: specification.
    #[test]
    fn the_names_hold_hidden_functions_only_where_asked() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        let directory = crate::tests::prelude::scratch_directory();
        for file in ["m5_listed.fish", "_m5_hidden.fish", ".fish", "m5_text.txt"] {
            std::fs::write(directory.path().join(file), "").unwrap();
        }
        std::fs::create_dir(directory.path().join("m5_dir.fish")).unwrap();
        run(
            parser,
            "function _m5_defined_hidden; end; function m5_defined; end",
        );
        let mut vars = TestEnvironment::default();
        // A directory that does not exist is passed over.
        vars.vars.insert(
            L!("fish_function_path").to_owned(),
            WString::from_str(directory.path().join("m5_absent").to_str().unwrap()),
        );
        let without = get_names(true, &vars);
        assert!(!without.contains(&L!("m5_listed").to_owned()));
        vars.vars.insert(
            L!("fish_function_path").to_owned(),
            WString::from_str(directory.path().to_str().unwrap()),
        );

        let visible: HashSet<WString> = get_names(false, &vars).into_iter().collect();
        let all: HashSet<WString> = get_names(true, &vars).into_iter().collect();
        for name in ["m5_listed", "m5_defined", "ls"] {
            assert!(visible.contains(&WString::from_str(name)), "{name}");
        }
        for name in ["_m5_hidden", "_m5_defined_hidden"] {
            assert!(!visible.contains(&WString::from_str(name)), "{name}");
            assert!(all.contains(&WString::from_str(name)), "{name}");
        }
        for name in ["", "m5_text", "m5_dir"] {
            assert!(!all.contains(&WString::from_str(name)), "{name:?}");
        }
        remove(L!("_m5_defined_hidden"));
        remove(L!("m5_defined"));
        let globals = get_names(false, EnvStack::globals());
        assert!(
            globals.contains(&L!("ls").to_owned()),
            "the data directory's functions"
        );
    }

    /// Verifies: REQ-SHELL-57. Technique: partition. Oracle: specification.
    #[test]
    fn the_annotated_definition_restates_every_option_of_the_function() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        run(
            parser,
            "set -l m5_inherited 'a b' c\n\
             function m5_annotated --description 'says hi' --no-scope-shadowing \
             --argument-names first second --inherit-variable m5_inherited \
             --on-event m5_annotated_event --on-variable m5_annotated_variable\n    \
             echo hi\nend",
        );
        let props = get_props(L!("m5_annotated")).unwrap();
        assert_eq!(props.inherit_vars().len(), 1);
        let debug = format!("{props:?}");
        assert!(debug.contains("description: \"says hi\""), "{debug}");
        assert!(debug.contains("shadow_scope: false"), "{debug}");
        assert_eq!(
            props.annotated_definition(L!("m5_annotated")),
            L!(
                "function m5_annotated --description 'says hi' --no-scope-shadowing \
                --on-event m5_annotated_event --on-variable m5_annotated_variable \
                --argument-names first second\n    set -l m5_inherited 'a b' c\n    echo hi\nend\n"
            )
        );
        // A name beginning with `-` follows the options, behind `--`.
        assert!(
            props
                .annotated_definition(L!("-m5"))
                .starts_with(L!("function --description 'says hi' --no-scope-shadowing --argument-names first second -- -m5\n"))
        );
        remove(L!("m5_annotated"));

        run(parser, "function m5_wrapper --wraps ls --wraps 'a b'; end");
        let props = get_props(L!("m5_wrapper")).unwrap();
        assert!(
            props
                .annotated_definition(L!("m5_wrapper"))
                .starts_with(L!("function m5_wrapper --wraps=ls --wraps='a b'\n")),
        );
        run(parser, "functions -e m5_wrapper; complete -e m5_wrapper");

        run(parser, "function m5_one_line; end");
        let props = get_props(L!("m5_one_line")).unwrap();
        assert_eq!(
            props.annotated_definition(L!("m5_one_line")),
            L!("function m5_one_line\n \nend\n")
        );
        remove(L!("m5_one_line"));
    }

    /// Verifies: REQ-SHELL-57. Technique: partition. Oracle: specification.
    #[test]
    fn each_kind_of_handler_is_restated_as_its_option() {
        let job = Job::new(JobProperties::default(), WString::new()).internal_job_id;
        let cases = [
            (
                EventDescription::Signal {
                    signal: RawSignal::new(libc::SIGINT),
                },
                " --on-signal SIGINT",
            ),
            (
                EventDescription::Variable { name: "v".into() },
                " --on-variable v",
            ),
            (
                EventDescription::ProcessExit { pid: None },
                " --on-process-exit 0",
            ),
            (
                EventDescription::ProcessExit {
                    pid: Some(Pid::new(12)),
                },
                " --on-process-exit 12",
            ),
            (
                EventDescription::JobExit {
                    pid: None,
                    internal_job_id: job,
                },
                " --on-job-exit 0",
            ),
            (
                EventDescription::JobExit {
                    pid: Some(Pid::new(13)),
                    internal_job_id: job,
                },
                " --on-job-exit 13",
            ),
            (
                EventDescription::CallerExit { caller_id: job },
                " --on-job-exit caller",
            ),
            (
                EventDescription::Generic { param: "g".into() },
                " --on-event g",
            ),
        ];
        for (desc, expected) in cases {
            let mut out = WString::new();
            push_handler_option(&mut out, &desc);
            assert_eq!(out, WString::from_str(expected));
        }
    }

    /// Verifies: REQ-SHELL-57. Technique: partition. Oracle: specification.
    #[test]
    fn a_copy_names_the_line_that_copied_it() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        run(
            parser,
            "\n\nfunction m5_original; end\n\nfunctions --copy m5_original m5_line_copy",
        );
        assert_eq!(get_props(L!("m5_original")).unwrap().definition_lineno(), 3);
        assert_eq!(
            get_props(L!("m5_line_copy")).unwrap().definition_lineno(),
            5
        );
        remove(L!("m5_original"));
        remove(L!("m5_line_copy"));
    }
}

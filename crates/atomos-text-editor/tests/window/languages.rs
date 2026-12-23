// SPDX-License-Identifier: GPL-3.0-or-later

//! The program's own GtkSourceView languages -- nftables, systemd's units
//! and OpenSSH's configuration (roadmap M12.22) -- and its printing scheme,
//! found through its resource as the program's start puts it on
//! GtkSourceView's search paths: each language chosen for its files' names
//! and highlighting a sample as its format's own manual reads it; and the
//! committed resource and definitions held to GLib's compiler and
//! GtkSourceView's schema.

use std::path::Path;

use atomos_desktop_testkit::harness::Test;
use atomos_text_editor::resources::SCHEMES;
use sourceview5::prelude::*;

use super::{registered, said, scratch};

/// The tests of this part.
pub(super) fn language_tests() -> Vec<Test> {
    vec![
        Test::new(
            "each_language_is_chosen_for_the_file_names_of_its_format",
            guessed,
        ),
        Test::new("a_ruleset_is_highlighted_as_nft_reads_it", nftables),
        Test::new("a_unit_file_is_highlighted_as_systemd_reads_it", systemd),
        Test::new(
            "an_openssh_configuration_is_highlighted_as_ssh_reads_it",
            openssh,
        ),
        Test::new(
            "the_printing_scheme_is_found_in_the_program_s_resource",
            printing_scheme,
        ),
        Test::ignored(
            "the_compiled_resource_is_glib_s",
            "an oracle: needs glib-compile-resources, and the mechanism stage runs it",
            compiled_resource,
        ),
        Test::ignored(
            "every_language_definition_is_valid_by_gtksourceview_s_schema",
            "an oracle: needs xmllint, and the mechanism stage runs it",
            valid_definitions,
        ),
    ]
}

/// The language definitions of the resource, by their files' names.
const DEFINITIONS: [&str; 3] = ["nftables.lang", "ssh-config.lang", "systemd.lang"];

/// The language of `id`, which GtkSourceView must have.
fn language(id: &str) -> sourceview5::Language {
    registered();
    sourceview5::LanguageManager::default()
        .language(id)
        .unwrap_or_else(|| panic!("GtkSourceView has no language {id}"))
}

/// A buffer of `text` in the language `id`, highlighted whole.
fn highlighted(id: &str, text: &str) -> sourceview5::Buffer {
    let buffer = sourceview5::Buffer::with_language(&language(id));
    // A bracket beside the cursor would be tagged as well.
    buffer.set_highlight_matching_brackets(false);
    buffer.set_text(text);
    let (start, end) = buffer.bounds();
    buffer.ensure_highlight(&start, &end);
    buffer
}

/// The place of the first `part` of the buffer's text.
fn iterator_at(buffer: &sourceview5::Buffer, part: &str) -> gtk::TextIter {
    let (start, end) = buffer.bounds();
    let text = buffer.text(&start, &end, true);
    let offset = text
        .find(part)
        .unwrap_or_else(|| panic!("the sample has no {part:?}"));
    let characters = i32::try_from(text[..offset].chars().count())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    buffer.iter_at_offset(characters)
}

/// Whether the first `part` begins in a context of `class`.
fn in_class(buffer: &sourceview5::Buffer, part: &str, class: &str) -> bool {
    buffer.iter_has_context_class(&iterator_at(buffer, part), class)
}

/// The style tags at the first `part`: GtkSourceView's own, which carry no
/// name, unlike its context classes'.
fn styles(buffer: &sourceview5::Buffer, part: &str) -> Vec<gtk::TextTag> {
    iterator_at(buffer, part)
        .tags()
        .into_iter()
        .filter(|tag| tag.name().is_none())
        .collect()
}

/// Each language is the one GtkSourceView guesses for every glob of its
/// own, from the name alone and from the name with the type GIO guesses
/// for it, as a document guesses; a name of none of their globs has no
/// language. Technique: equivalence partitioning over each language's
/// globs, with boundary names beside them -- a drop-in's `.conf`, the
/// user's `config` and a backup of a ruleset; oracle: the globs each
/// format's manual gives its files (systemd.unit(5), systemd.network(5),
/// nft(8)'s Debian file, `ssh_config(5)`, `sshd_config(5)`), and
/// GtkSourceView 5.16, which claims none of these names itself.
fn guessed() {
    registered();
    let manager = sourceview5::LanguageManager::default();
    let formats: [(&str, &[&str]); 3] = [
        ("nftables", &["router.nft", "nftables.conf"]),
        (
            "systemd",
            &[
                "ssh.service",
                "ssh.socket",
                "dev-sda.device",
                "home.mount",
                "home.automount",
                "swapfile.swap",
                "multi-user.target",
                "spool.path",
                "backup.timer",
                "user.slice",
                "session-1.scope",
                "10-wired.network",
                "25-bridge.netdev",
                "10-wired.link",
            ],
        ),
        ("ssh-config", &["ssh_config", "sshd_config"]),
    ];
    for (id, names) in formats {
        for name in names {
            let guess = |content_type: Option<&str>| {
                manager
                    .guess_language(Some(name), content_type)
                    .map(|language| language.id().to_string())
            };
            assert_eq!(guess(None).as_deref(), Some(id), "{name}");
            let (typed, _) = gio::content_type_guess(Some(name), None);
            assert_eq!(
                guess(Some(&typed)).as_deref(),
                Some(id),
                "{name} as {typed}"
            );
        }
    }
    for name in ["limits.conf", "config", "nftables.conf.orig"] {
        assert_eq!(
            manager
                .guess_language(Some(name), None)
                .map(|language| language.id().to_string()),
            None,
            "{name}"
        );
    }
}

/// A ruleset: a `#` begins a comment wherever it stands outside a string,
/// a `;` separates commands and begins none, a quoted name is a string, and
/// a variable's reference is highlighted where the name it defines is not.
/// Technique: highlighting of a sample at chosen places; oracle: nft(8),
/// "LEXICAL CONVENTIONS" and "SYMBOLIC VARIABLES" (nft --check of
/// nftables 1.1.3 takes the sample and refuses a line that begins with
/// `;`).
fn nftables() {
    let buffer = highlighted(
        "nftables",
        "#!/usr/sbin/nft -f\n\
         # A ruleset, as nft(8) reads it.\n\
         define ports = { 22, 443 }\n\
         table inet filter {\n\
         \tchain input {\n\
         \t\ttype filter hook input priority 0; policy drop;\n\
         \t\ttcp dport $ports accept # a remark after a rule\n\
         \t\tiifname \"lo\" accept\n\
         \t}\n\
         }\n",
    );
    assert!(in_class(&buffer, "# A ruleset", "comment"));
    assert!(in_class(&buffer, "# a remark", "comment"));
    assert!(!in_class(&buffer, "accept # a remark", "comment"));
    assert!(!in_class(&buffer, "policy drop;", "comment"));
    assert!(in_class(&buffer, "lo\"", "string"));
    assert_ne!(styles(&buffer, "$ports"), Vec::<gtk::TextTag>::new());
    assert_eq!(styles(&buffer, "ports ="), Vec::<gtk::TextTag>::new());
}

/// A unit file: a line that begins with `#` or `;` is a comment and a `#`
/// after a value is part of it; a quoted value is a string, also on a line
/// a backslash continued; and a specifier is highlighted inside it.
/// Technique: highlighting of a sample at chosen places; oracle:
/// systemd.syntax(7) of systemd 257 ("Lines starting with # or ; are
/// ignored", line continuation, quoting) and systemd.unit(5),
/// "SPECIFIERS".
fn systemd() {
    let buffer = highlighted(
        "systemd",
        "# A unit, as systemd.syntax(7) reads it.\n\
         ; Also a comment.\n\
         [Service]\n\
         Description=Mail # part of the description\n\
         ExecStart=/usr/bin/printf \"%n of %i\" \\\n\
         \t'continued'\n\
         TimeoutStartSec=1min 30s\n",
    );
    assert!(in_class(&buffer, "# A unit", "comment"));
    assert!(in_class(&buffer, "; Also", "comment"));
    assert!(!in_class(&buffer, "# part of", "comment"));
    assert!(in_class(&buffer, "of %i", "string"));
    assert!(in_class(&buffer, "continued", "string"));
    let specifier = styles(&buffer, "%n");
    let quoted = styles(&buffer, "of %i");
    assert!(
        quoted.iter().all(|tag| specifier.contains(tag)) && specifier.len() > quoted.len(),
        "the specifier is drawn as its string"
    );
}

/// OpenSSH's configuration: a line that begins with `#` is a comment, as
/// is the rest of a line from a word that begins with `#`, while a `#`
/// inside a word is not; a quoted argument is a string; and a keyword is
/// the same in any case. Technique: highlighting of a sample at chosen
/// places; oracle: `ssh_config(5)` of OpenSSH 10.0 (comments, quoting,
/// "keywords are case-insensitive"), and `ssh -G` of OpenSSH 10.0, which
/// reads `HostName example.org # remark` as the host example.org and
/// `User a#b` as the user a#b.
fn openssh() {
    let buffer = highlighted(
        "ssh-config",
        "# A client's configuration, as ssh_config(5) reads it.\n\
         Host example\n\
         \tHostName example.org # a remark, as ssh -G reads it\n\
         \thostname example.net\n\
         \tProxyCommand ssh -W \"%h:%p\" gateway\n\
         \tUser a#b\n",
    );
    assert!(in_class(&buffer, "# A client's", "comment"));
    assert!(in_class(&buffer, "# a remark", "comment"));
    assert!(!in_class(&buffer, "#b", "comment"));
    assert!(in_class(&buffer, "%h:%p", "string"));
    let keyword = styles(&buffer, "HostName");
    assert_ne!(keyword, Vec::<gtk::TextTag>::new());
    assert_eq!(styles(&buffer, "hostname"), keyword);
    assert_eq!(styles(&buffer, "example.org"), Vec::<gtk::TextTag>::new());
}

/// The scheme the program prints in is found by GtkSourceView, from the
/// program's resource. Technique: lookup through the scheme manager the
/// program uses; oracle: the resource's path of the scheme.
fn printing_scheme() {
    registered();
    let scheme = sourceview5::StyleSchemeManager::default()
        .scheme("printing")
        .unwrap_or_else(|| panic!("GtkSourceView has no printing scheme"));
    let file = scheme
        .filename()
        .unwrap_or_else(|| panic!("the printing scheme has no file"));
    assert_eq!(file.as_str(), format!("resource://{SCHEMES}/printing.xml"));
}

/// The committed resource bundle is what `glib-compile-resources` makes of
/// its list. Technique: differential compilation; oracle: GLib's own
/// resource compiler.
fn compiled_resource() {
    let directory = scratch();
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/resources");
    let made = directory.path().join("text-editor.gresource");
    let status = atomos_testkit::run::cleared("/usr/bin/glib-compile-resources")
        .env("XMLLINT", "/usr/bin/xmllint")
        .arg("--sourcedir")
        .arg(&data)
        .arg("--target")
        .arg(&made)
        .arg(data.join("de.ts13.atomos.TextEditor.gresource.xml"))
        .status()
        .unwrap_or_else(|error| {
            panic!(
                "glib-compile-resources could not be started: {}",
                said(&error)
            )
        });
    assert!(status.success(), "glib-compile-resources: {status}");
    let read = |path: &Path| {
        std::fs::read(path).unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)))
    };
    assert!(
        read(&made) == read(&data.join("text-editor.gresource")),
        "the committed text-editor.gresource is not its list's: run data/resources/make-resource.sh"
    );
}

/// Each language definition is valid by GtkSourceView's own schema of the
/// format, version 2.0. Technique: schema validation; oracle: `xmllint`
/// with GtkSourceView 5.16's `language2.rng`.
fn valid_definitions() {
    let languages = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/resources/language-specs");
    let status = atomos_testkit::run::cleared("/usr/bin/xmllint")
        .arg("--noout")
        .arg("--relaxng")
        .arg("/usr/share/gtksourceview-5/language-specs/language2.rng")
        .args(DEFINITIONS.map(|definition| languages.join(definition)))
        .status()
        .unwrap_or_else(|error| panic!("xmllint could not be started: {}", said(&error)));
    assert!(status.success(), "xmllint: {status}");
}

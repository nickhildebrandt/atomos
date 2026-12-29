// SPDX-License-Identifier: Apache-2.0

//! Files, directories and links realised (roadmap M3.139, M3.144's
//! download half), each a resource at a time through the build's
//! realisers: a file whole -- its lines with the identifiers the accounts'
//! owner gave, a structured value by its format's one writer, a template
//! rendered, a project's file, a download held to its pin -- a directory
//! and a link, each with its mode and owner; every read one its footprint
//! declares; a file or a link where another kind keeps the place refused,
//! naming the kind to declare instead.

use std::collections::{BTreeMap, BTreeSet};

use atomos_composition::realise::{Body, Entry, Identifiers, Patch, Refusal, View};
use atomos_composition::realisers::Realisers;
use atomos_composition::resource::{
    Content, Directory, File, Form, Format, Link, Mode, Owner, Piece, Structured, Value,
};
use atomos_composition::{Read, Resource};
use atomos_objects::{Aggregate, Line, Name, NormalPath, ProjectPath, TreePath};
use proptest::prelude::{Strategy, prop, prop_assert_eq, prop_oneof, proptest};

/// A text a validated type takes, or a panic naming why not.
fn read_or_panic<T, E: std::error::Error>(read: impl Fn(&str) -> Result<T, E>, text: &str) -> T {
    read(text).unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
}

/// A composition's answers: two accounts, two groups, a project's file, two
/// downloads' pins and the bytes the cache hands over for each.
#[derive(Debug, Clone)]
struct Answering {
    /// The bytes the cache hands over, by the download's name.
    cached: BTreeMap<&'static str, Vec<u8>>,
}

impl Default for Answering {
    fn default() -> Self {
        Self {
            cached: BTreeMap::from([("ca", b"the authority\n".to_vec())]),
        }
    }
}

impl View for Answering {
    fn account(&mut self, name: &Name) -> Option<Identifiers> {
        match name.text() {
            "kea" => Some(Identifiers { uid: 105, gid: 107 }),
            "www-data" => Some(Identifiers { uid: 33, gid: 33 }),
            _ => None,
        }
    }

    fn group(&mut self, name: &Name) -> Option<u32> {
        match name.text() {
            "adm" => Some(4),
            "www-data" => Some(33),
            _ => None,
        }
    }

    fn path(&mut self, _: &NormalPath) -> Option<[u8; 32]> {
        None
    }

    fn listing(&mut self, _: &NormalPath) -> Option<Vec<String>> {
        None
    }

    fn absent(&mut self, _: &NormalPath) -> bool {
        true
    }

    fn project(&mut self, path: &ProjectPath) -> Option<Vec<u8>> {
        (path.text() == "site/index.html").then(|| b"<h1>hello</h1>\n".to_vec())
    }

    fn contributions(&mut self, _: &Aggregate) -> Vec<Resource> {
        Vec::new()
    }

    fn pin(&mut self, download: &Name) -> Option<[u8; 32]> {
        match download.text() {
            "ca" | "tampered" => Some(atomos_cryptography::digest::content(b"the authority\n")),
            _ => None,
        }
    }

    fn download(&mut self, download: &Name) -> Option<Vec<u8>> {
        match download.text() {
            "tampered" => Some(b"another authority\n".to_vec()),
            other => self.cached.get(other).cloned(),
        }
    }

    fn source_date(&mut self) -> u64 {
        0
    }
}

/// `user:group`'s owner.
fn owned_by(user: &str, group: &str) -> Owner {
    Owner {
        user: read_or_panic(Name::read, user),
        group: read_or_panic(Name::read, group),
    }
}

/// A file at `path` holding `content`, `0640`, `owner`'s.
fn file_of(path: &str, content: Content, owner: Owner) -> Resource {
    Resource::File(File {
        path: read_or_panic(NormalPath::read, path),
        content,
        mode: read_or_panic(Mode::read, "0640"),
        owner,
        replaces: false,
    })
}

/// A line of text alone.
fn text_piece(line: &str) -> Value {
    Value::text(read_or_panic(Line::read, line))
}

/// A structured value of `form`.
fn of_form(form: Form) -> Structured {
    Structured::new(form).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A text value.
fn text_value(line: &str) -> Structured {
    of_form(Form::Text(read_or_panic(Line::read, line)))
}

/// A map of `entries`.
fn map(entries: Vec<(&str, Structured)>) -> Structured {
    of_form(Form::Map(
        entries
            .into_iter()
            .map(|(key, value)| (read_or_panic(Line::read, key), value))
            .collect(),
    ))
}

/// `resource` realised by the build's realisers through `view`: its
/// patch, every read held to its footprint by the registry, and the reads
/// held to equal what the footprint declares -- what the realisation is
/// made of is exactly what its key reads.
fn realised_through(resource: &Resource, view: &mut dyn View) -> Result<Patch, Refusal> {
    Realisers::built().realise(resource, view).map(|realised| {
        assert_eq!(realised.reads, resource.footprint().reads, "{resource:?}");
        realised.patch
    })
}

/// The one entry `patch` holds, at `place`.
fn entry(patch: &Patch, place: &str) -> Entry {
    assert_eq!(patch.entries().len(), 1, "{patch:?}");
    patch
        .entries()
        .get(&read_or_panic(NormalPath::read, place))
        .cloned()
        .unwrap_or_else(|| panic!("nothing at {place}: {patch:?}"))
}

/// A file at `/etc/a` holding `value` in `format`, root's.
fn structured_file(format: Format, value: Structured) -> Resource {
    file_of(
        "/etc/a",
        Content::Structured { format, value },
        owned_by("root", "root"),
    )
}

/// The bytes of the one file `resource` is, through a composition's view.
fn bytes(resource: &Resource) -> Result<Vec<u8>, String> {
    let made = realised_through(resource, &mut Answering::default())
        .map_err(|refusal| atomos_error::said(&refusal))?;
    let Resource::File(File { path, .. }) = resource else {
        panic!("{resource:?} is no file");
    };
    match entry(&made, path.text()).body {
        Body::File(bytes) => Ok(bytes),
        other => panic!("{other:?} is no file's"),
    }
}

/// The text of the one file `resource` is.
fn bytes_of(resource: &Resource) -> Result<String, String> {
    bytes(resource).map(|bytes| {
        String::from_utf8(bytes).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    })
}

/// Verifies: REQ-RESOURCE-79. Technique: partition -- each kind of piece
/// (text, an account's uid, a group's gid), an owner of the composition's
/// and root's. Oracle: decision 0275 point 2 (an identifier named, never
/// copied: its value the accounts' owner's), the file's mode and owner as
/// declared, chmod(2)'s bits.
#[test]
fn a_file_of_lines_is_its_pieces_with_the_identifiers_the_accounts_owner_gave() {
    let pieces = |pieces: Vec<Piece>| Value(pieces);
    let declared = file_of(
        "/etc/kea/owners",
        Content::Lines(vec![
            text_piece("# kea's"),
            pieces(vec![
                Piece::Text(read_or_panic(Line::read, "uid=")),
                Piece::Uid(read_or_panic(Name::read, "kea")),
                Piece::Text(read_or_panic(Line::read, " gid=")),
                Piece::Gid(read_or_panic(Name::read, "adm")),
            ]),
            Value::default(),
        ]),
        owned_by("kea", "adm"),
    );
    let made = realised_through(&declared, &mut Answering::default())
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    assert_eq!(
        entry(&made, "/etc/kea/owners"),
        Entry {
            body: Body::File(b"# kea's\nuid=105 gid=4\n\n".to_vec()),
            mode: read_or_panic(Mode::read, "0640"),
            uid: 105,
            gid: 4,
        }
    );
    let root = file_of(
        "/etc/motd",
        Content::Lines(vec![text_piece("hello")]),
        owned_by("root", "root"),
    );
    let made = realised_through(&root, &mut Answering::default())
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    assert_eq!(
        (entry(&made, "/etc/motd").uid, entry(&made, "/etc/motd").gid),
        (0, 0),
        "root's are 0 by definition, read of nothing"
    );
}

/// Verifies: REQ-RESOURCE-79. Technique: partition -- an owner, a group,
/// a uid piece and a gid piece the composition lacks, each alone. Oracle:
/// decision 0275 point 2: a file is never given an identifier nobody gave.
#[test]
fn an_identifier_the_composition_lacks_is_refused_naming_it() {
    let lines = |piece: Piece| Content::Lines(vec![Value(vec![piece])]);
    let cases = [
        (
            file_of(
                "/etc/a",
                Content::Lines(Vec::new()),
                owned_by("nobody-here", "root"),
            ),
            "/etc/a is owned by the account nobody-here, which the composition does not have",
        ),
        (
            file_of(
                "/etc/a",
                Content::Lines(Vec::new()),
                owned_by("root", "nobody-here"),
            ),
            "/etc/a belongs to the group nobody-here, which the composition does not have",
        ),
        (
            file_of(
                "/etc/a",
                lines(Piece::Uid(read_or_panic(Name::read, "nobody-here"))),
                owned_by("root", "root"),
            ),
            "/etc/a names the uid of nobody-here, which the composition does not have",
        ),
        (
            file_of(
                "/etc/a",
                lines(Piece::Gid(read_or_panic(Name::read, "nobody-here"))),
                owned_by("root", "root"),
            ),
            "/etc/a names the gid of nobody-here, which the composition does not have",
        ),
    ];
    for (declared, refusal) in cases {
        assert_eq!(bytes_of(&declared), Err(refusal.to_owned()), "{declared:?}");
    }
    // What a program action laid is its layer's, which no realiser has.
    assert_eq!(
        bytes_of(&file_of(
            "/etc/a",
            Content::Laid([7; 32]),
            owned_by("root", "root")
        )),
        Err(
            "/etc/a is what a program action laid, known by its digest alone: its action's \
             layer lays it, and no realiser makes it again"
                .to_owned()
        )
    );
}

/// Verifies: REQ-RESOURCE-79. Technique: partition over the two formats
/// and the forms a value takes; boundary at I-JSON's exact range. Oracle:
/// RFC 8785 (members sorted, no white space, integers exact) and
/// os-release(5) (a line a key, a value in double quotes, `\`, `"`, `$`
/// and `` ` `` escaped).
#[test]
fn a_structured_file_is_its_value_in_its_format_by_the_format_s_one_writer() {
    let policy = map(vec![
        ("b", of_form(Form::Integer(-3))),
        (
            "a",
            of_form(Form::List(vec![
                of_form(Form::Boolean(true)),
                text_value("x y"),
            ])),
        ),
        ("c", map(vec![("d", of_form(Form::Boolean(false)))])),
    ]);
    assert_eq!(
        bytes_of(&structured_file(Format::Json, policy)),
        Ok("{\"a\":[true,\"x y\"],\"b\":-3,\"c\":{\"d\":false}}\n".to_owned())
    );
    let release = map(vec![
        ("NAME", text_value("atomos")),
        ("VERSION_ID", text_value("0.1.0")),
        ("PRETTY_NAME", text_value("atomos 0.1.0")),
        ("ANSI_COLOR", text_value("0;38;2;60;110;180")),
        ("SHELLISH", text_value("a\"b$c`d\\e")),
        ("EMPTY", text_value("")),
        ("_COUNT", of_form(Form::Integer(3))),
        ("_OFFSET", of_form(Form::Integer(-3))),
    ]);
    assert_eq!(
        bytes_of(&structured_file(Format::KeyValue, release)),
        Ok("ANSI_COLOR=\"0;38;2;60;110;180\"\n\
            EMPTY=\"\"\n\
            NAME=\"atomos\"\n\
            PRETTY_NAME=\"atomos 0.1.0\"\n\
            SHELLISH=\"a\\\"b\\$c\\`d\\\\e\"\n\
            VERSION_ID=\"0.1.0\"\n\
            _COUNT=\"3\"\n\
            _OFFSET=\"-3\"\n"
            .to_owned())
    );
}

/// Verifies: REQ-RESOURCE-79. Technique: partition over what a format
/// cannot say -- key-value lines of no map, of a key no shell name, of a
/// truth value, a list or a map -- and boundary at I-JSON's exact range.
/// Oracle: os-release(5) (a key a shell variable's name, a value a
/// string) and RFC 8785 with RFC 7493 (integers exact to 2^53 - 1).
#[test]
fn a_value_its_format_cannot_say_is_refused_naming_the_key() {
    let cannot = "/etc/a cannot be written: ";
    let cases = [
        (
            Format::KeyValue,
            text_value("bare"),
            "key-value lines are a map's members, and it is no map".to_owned(),
        ),
        (
            Format::KeyValue,
            map(vec![("9LIVES", text_value("x"))]),
            "\"9LIVES\" is no key of a key-value line: a letter or _, then letters, digits and _"
                .to_owned(),
        ),
        (
            Format::KeyValue,
            map(vec![("A-B", text_value("x"))]),
            "\"A-B\" is no key of a key-value line: a letter or _, then letters, digits and _"
                .to_owned(),
        ),
        (
            Format::KeyValue,
            map(vec![("", text_value("x"))]),
            "\"\" is no key of a key-value line: a letter or _, then letters, digits and _"
                .to_owned(),
        ),
        (
            Format::KeyValue,
            map(vec![("ON", of_form(Form::Boolean(true)))]),
            "ON holds what a key-value line cannot say: text or an integer alone, a truth \
             value as the text its reader takes"
                .to_owned(),
        ),
        (
            Format::KeyValue,
            map(vec![("L", of_form(Form::List(Vec::new())))]),
            "L holds what a key-value line cannot say: text or an integer alone, a truth value \
             as the text its reader takes"
                .to_owned(),
        ),
        (
            Format::KeyValue,
            map(vec![("M", map(Vec::new()))]),
            "M holds what a key-value line cannot say: text or an integer alone, a truth value \
             as the text its reader takes"
                .to_owned(),
        ),
    ];
    for (format, value, why) in cases {
        assert_eq!(
            bytes_of(&structured_file(format, value)),
            Err(format!("{cannot}{why}"))
        );
    }
    // Boundary: I-JSON's exact range, 2^53 - 1, and one past it.
    assert_eq!(
        bytes_of(&structured_file(
            Format::Json,
            of_form(Form::Integer(9_007_199_254_740_991))
        )),
        Ok("9007199254740991\n".to_owned())
    );
    let past = bytes_of(&structured_file(
        Format::Json,
        of_form(Form::Integer(9_007_199_254_740_992)),
    ));
    assert!(
        past.as_ref()
            .is_err_and(|why| why.starts_with("/etc/a cannot be written: JSON cannot hold it: ")),
        "{past:?}"
    );
}

/// Verifies: REQ-RESOURCE-79. Technique: partition -- a template using a
/// text, an integer, a truth value, a list and a map; a template naming
/// what its values lack; values that are no map. Oracle: Jinja2's
/// semantics as atomos-template states them (an unset name is an error),
/// and a text file ending in one line feed.
#[test]
fn a_template_file_is_its_lines_rendered_with_its_values() {
    let template = |source: &[&str], values| {
        file_of(
            "/etc/unbound/atomos.d/a.conf",
            Content::Template {
                source: source
                    .iter()
                    .map(|line| read_or_panic(Line::read, line))
                    .collect(),
                values,
            },
            owned_by("root", "root"),
        )
    };
    let values = map(vec![
        ("name", text_value("gw")),
        ("port", of_form(Form::Integer(53))),
        ("open", of_form(Form::Boolean(true))),
        (
            "zones",
            of_form(Form::List(vec![text_value("lan"), text_value("dmz")])),
        ),
        ("limits", map(vec![("queries", of_form(Form::Integer(9)))])),
    ]);
    assert_eq!(
        bytes_of(&template(
            &[
                "server: {{ name }}:{{ port }}",
                "open: {{ 'yes' if open else 'no' }}",
                "{% for zone in zones %}[{{ zone }}]{% endfor %}",
                "queries {{ limits.queries }}",
            ],
            values.clone()
        )),
        Ok("server: gw:53\nopen: yes\n[lan][dmz]\nqueries 9\n".to_owned())
    );
    assert_eq!(
        bytes_of(&template(&["a", ""], values.clone())),
        Ok("a\n".to_owned()),
        "one line feed at the end, however the last line ends"
    );
    let unset = bytes_of(&template(&["{{ nobody }}"], values));
    assert!(
        unset.as_ref().is_err_and(
            |why| why.starts_with("/etc/unbound/atomos.d/a.conf's template does not render: ")
        ),
        "{unset:?}"
    );
    assert_eq!(
        bytes_of(&template(&["a"], text_value("x"))),
        Err(
            "/etc/unbound/atomos.d/a.conf's template is rendered with a map of the names it \
             uses, and its values are no map"
                .to_owned()
        )
    );
}

/// Verifies: REQ-RESOURCE-79. Technique: partition -- a project's file
/// there and one missing. Oracle: decision 0275 point 2 (a file of the
/// project, copied byte for byte).
#[test]
fn a_project_s_file_is_its_bytes_and_a_missing_one_is_refused() {
    let project = |path| {
        file_of(
            "/srv/site/index.html",
            Content::Project(read_or_panic(ProjectPath::read, path)),
            owned_by("www-data", "www-data"),
        )
    };
    assert_eq!(
        bytes(&project("site/index.html")),
        Ok(b"<h1>hello</h1>\n".to_vec())
    );
    assert_eq!(
        bytes_of(&project("site/missing.html")),
        Err(
            "/srv/site/index.html is the project's file site/missing.html, which the \
             project does not have"
                .to_owned()
        )
    );
}

/// Verifies: REQ-RESOURCE-80. Technique: partition and a breaker -- bytes
/// whose SHA-256 is the pin's, bytes that differ from it, a download the
/// lock pins nothing for, one whose bytes the cache lacks. Oracle: Q-307
/// (one cache, addressed by content, verified on every read) and the
/// pluginboundary study §7 (the pin is the lock's, never the module's).
#[test]
fn a_downloaded_file_is_its_bytes_held_to_the_lock_s_pin_on_every_read() {
    // The view of nothing, a realisation's outside every composition,
    // hands over no download's bytes.
    assert_eq!(
        View::download(
            &mut atomos_composition::realise::Nothing,
            &read_or_panic(Name::read, "ca")
        ),
        None
    );
    let download = |name| {
        file_of(
            "/usr/local/share/ca-certificates/ca.crt",
            Content::Download(read_or_panic(Name::read, name)),
            owned_by("root", "root"),
        )
    };
    assert_eq!(bytes(&download("ca")), Ok(b"the authority\n".to_vec()));
    let pinned =
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"the authority\n"));
    let held =
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"another authority\n"));
    assert_eq!(
        bytes_of(&download("tampered")),
        Err(format!(
            "/usr/local/share/ca-certificates/ca.crt is the download tampered, and the bytes \
             the cache handed over are not those its pin names: SHA-256 {held}, pinned {pinned}"
        ))
    );
    assert_eq!(
        bytes_of(&download("unpinned")),
        Err(
            "/usr/local/share/ca-certificates/ca.crt is the download unpinned, which the lock \
             pins no digest for: `atomos lock` pins it"
                .to_owned()
        )
    );
    let mut empty = Answering::default();
    empty.cached.clear();
    assert_eq!(
        realised_through(&download("ca"), &mut empty)
            .map_err(|refusal| atomos_error::said(&refusal)),
        Err(
            "the download ca is not had as the lock pins it: `atomos lock` pins it, and the \
             build fetches what it pins"
                .to_owned()
        )
    );
}

/// The place a daemon's or a udev link file's drop-ins are in, as a
/// refusal names it.
const DROP_INS: &str =
    "a drop-in directory of a systemd daemon's configuration or of a udev link file";

/// Each place another kind keeps, by a path in it, with the place and
/// what is declared instead, as a refusal names them.
fn kept_places() -> Vec<(&'static str, &'static str, String)> {
    let instead = |kinds: &str| {
        format!("declare it as a resource of the kind {kinds}, whose realiser writes it")
    };
    let drop_in = |path: &'static str| (path, DROP_INS, instead("drop-in"));
    vec![
        (
            "/etc/sysctl.d/99-mine.conf",
            "a directory the kernel is set by at boot, or a file linked into one",
            instead("sysctl"),
        ),
        (
            "/etc/sysctl.conf",
            "a directory the kernel is set by at boot, or a file linked into one",
            instead("sysctl"),
        ),
        (
            "/lib/modprobe.d/mine.conf",
            "a directory the kernel is set by at boot, or a file linked into one",
            instead("kmod"),
        ),
        (
            "/etc/modules-load.d/mine.conf",
            "a directory the kernel is set by at boot, or a file linked into one",
            instead("kmod"),
        ),
        (
            "/etc/systemd/system/kea.service.d/mine.conf",
            "a directory systemd reads units from",
            instead("unit or drop-in or enablement"),
        ),
        (
            "/lib/systemd/system/mine.service",
            "a directory systemd reads units from",
            instead("unit or drop-in or enablement"),
        ),
        (
            "/usr/lib/systemd/system-preset/90-mine.preset",
            "a directory systemd reads presets from",
            instead("enablement"),
        ),
        (
            "/etc/systemd/system-generators/mine",
            "a directory systemd runs programs from, as root and outside every unit",
            instead("unit"),
        ),
        (
            "/usr/lib/systemd/system-shutdown/mine",
            "a directory systemd runs programs from, as root and outside every unit",
            instead("unit"),
        ),
        drop_in("/etc/systemd/journald.conf.d/mine.conf"),
        drop_in("/etc/systemd/journald.conf.d"),
        drop_in("/usr/local/lib/systemd/logind.conf.d/mine.conf"),
        drop_in("/etc/systemd/network/99-default.link.d/mtu.conf"),
        drop_in("/etc/systemd/network/99-default.link.d"),
        drop_in("/usr/lib/systemd/network/10-wan.link.d/name.conf"),
        (
            "/usr/lib/tmpfiles.d/mine.conf",
            "a directory systemd-tmpfiles reads lines from",
            instead("tmpfiles"),
        ),
        (
            "/etc/pam.d/login",
            "a directory Linux-PAM reads a service's stack from",
            "contribute to the aggregate pam, whose owner composes it".to_owned(),
        ),
        (
            "/etc/nsswitch.conf",
            "the name service switch's file",
            "contribute to the aggregate nsswitch, whose owner composes it".to_owned(),
        ),
        (
            "/etc/shadow",
            "the accounts' databases",
            instead("account or group"),
        ),
        (
            "/etc/sudoers.d/mine",
            "sudo's rules",
            "sudo never comes (Q-364): becoming root is run0, for the project's administrators \
             alone"
                .to_owned(),
        ),
        (
            "/etc/systemd",
            "a place above a directory systemd or the kernel reads",
            "a file or a link there decides what is read below it; put it somewhere of its own"
                .to_owned(),
        ),
    ]
}

/// Verifies: REQ-RESOURCE-81. Technique: partition -- a place of every
/// row of the table, in either spelling of merged `/usr` -- and a breaker:
/// a file into `sysctl.d` is refused naming `sysctl`. Oracle: Q-099 and the
/// primitivesplan study §2.10 (review B1): each place's content has its own
/// kind, named; a place no kind keeps takes a file.
#[test]
fn a_file_or_a_link_where_another_kind_keeps_the_place_is_refused_naming_the_kind() {
    let cases = kept_places();
    for (path, place, what) in cases {
        let normal = read_or_panic(NormalPath::read, path);
        let said_of = |kind: &str| {
            format!("a {kind} at {normal} lies in {place}, which another kind keeps: {what}")
        };
        assert_eq!(
            bytes_of(&file_of(
                path,
                Content::Lines(Vec::new()),
                owned_by("root", "root")
            )),
            Err(said_of("file")),
            "{path}"
        );
        let link = Resource::Link(Link {
            path: normal.clone(),
            target: read_or_panic(TreePath::read, "/dev/null"),
            replaces: false,
        });
        assert_eq!(
            realised_through(&link, &mut Answering::default())
                .map_err(|refusal| atomos_error::said(&refusal)),
            Err(said_of("link")),
            "{path}"
        );
    }
    for free in [
        "/etc/motd",
        "/usr/lib/os-release",
        "/etc/systemd/journald.conf",
        "/etc/sysctl.dx/a",
        "/etc/pam.conf.d/a",
        "/srv/etc/systemd/system/a.service",
        "/etc/systemd/network/99-default.link",
        "/srv/systemd/network/99-default.link.d/a",
        "/etc/systemd/journald.conf.d.old/a",
    ] {
        assert!(
            bytes_of(&file_of(
                free,
                Content::Lines(Vec::new()),
                owned_by("root", "root")
            ))
            .is_ok(),
            "{free}"
        );
    }
}

/// Verifies: REQ-RESOURCE-79, REQ-RESOURCE-81. Technique: partition -- a
/// directory that holds what is declared within it alone and one that does
/// not; one in a kept place and one above; an owner the composition lacks. Oracle: decision 0275 point 2 (a directory with
/// its mode and owner; containment is its claim's, never its realiser's).
#[test]
fn a_directory_is_its_mode_and_owner_whether_it_holds_others_or_not() {
    for exclusive in [false, true] {
        let declared = Resource::Directory(Directory {
            path: read_or_panic(NormalPath::read, "/srv/site"),
            mode: read_or_panic(Mode::read, "2750"),
            owner: owned_by("www-data", "adm"),
            exclusive,
        });
        let made = realised_through(&declared, &mut Answering::default())
            .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
        assert_eq!(
            entry(&made, "/srv/site"),
            Entry {
                body: Body::Directory,
                mode: read_or_panic(Mode::read, "2750"),
                uid: 33,
                gid: 4,
            }
        );
    }
    // In a place another kind keeps, a directory is refused as a file is;
    // above one -- `/etc`, `/etc/systemd` -- it decides nothing below it.
    let at = |path: &str| {
        Resource::Directory(Directory {
            path: read_or_panic(NormalPath::read, path),
            mode: read_or_panic(Mode::read, "0755"),
            owner: owned_by("root", "root"),
            exclusive: true,
        })
    };
    assert_eq!(
        realised_through(&at("/etc/sudoers.d"), &mut Answering::default())
            .map_err(|refusal| atomos_error::said(&refusal)),
        Err(
            "a directory at /etc/sudoers.d lies in sudo's rules, which another kind keeps: sudo \
             never comes (Q-364): becoming root is run0, for the project's administrators alone"
                .to_owned()
        )
    );
    assert_eq!(
        realised_through(
            &at("/etc/systemd/system/mine.service.d"),
            &mut Answering::default()
        )
        .map_err(|refusal| atomos_error::said(&refusal)),
        Err(
            "a directory at /etc/systemd/system/mine.service.d lies in a directory systemd \
             reads units from, which another kind keeps: declare it as a resource of the kind \
             unit or drop-in or enablement, whose realiser writes it"
                .to_owned()
        )
    );
    for above in ["/etc", "/etc/systemd"] {
        realised_through(&at(above), &mut Answering::default())
            .unwrap_or_else(|refusal| panic!("{above}: {}", atomos_error::said(&refusal)));
    }
    let unowned = Resource::Directory(Directory {
        path: read_or_panic(NormalPath::read, "/srv/site"),
        mode: read_or_panic(Mode::read, "0755"),
        owner: owned_by("nobody-here", "root"),
        exclusive: false,
    });
    assert_eq!(
        realised_through(&unowned, &mut Answering::default())
            .map_err(|refusal| atomos_error::said(&refusal)),
        Err(
            "/srv/site is owned by the account nobody-here, which the composition does not have"
                .to_owned()
        )
    );
}

/// Verifies: REQ-RESOURCE-79. Technique: partition -- a target in `/usr`
/// and one in `/usr/share`, with and without `replaces`. Oracle:
/// symlink(7) (a link holds its target as written; its mode is not
/// consulted) and decision 0275 point 2.
#[test]
fn a_link_holds_its_target_as_written_root_s_and_0777() {
    for (target, replaces) in [
        ("/usr/lib/os-release", true),
        ("/usr/share/zoneinfo/Europe/Berlin", false),
    ] {
        let declared = Resource::Link(Link {
            path: read_or_panic(NormalPath::read, "/etc/link"),
            target: read_or_panic(TreePath::read, target),
            replaces,
        });
        let made = realised_through(&declared, &mut Answering::default())
            .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
        assert_eq!(
            entry(&made, "/etc/link"),
            Entry {
                body: Body::Link(read_or_panic(TreePath::read, target)),
                mode: Mode::LINK,
                uid: 0,
                gid: 0,
            }
        );
    }
}

/// A file of any content a composition's view answers.
fn any_file() -> impl Strategy<Value = Resource> {
    let line = prop::sample::select(vec!["", "a", "key = value", "# comment", "a=\"b c\""]);
    let piece = prop_oneof![
        line.clone()
            .prop_map(|text| Piece::Text(read_or_panic(Line::read, text))),
        prop::sample::select(vec!["kea", "www-data"])
            .prop_map(|name| Piece::Uid(read_or_panic(Name::read, name))),
        prop::sample::select(vec!["adm", "www-data"])
            .prop_map(|name| Piece::Gid(read_or_panic(Name::read, name))),
    ];
    let content = prop_oneof![
        prop::collection::vec(prop::collection::vec(piece, 0..4).prop_map(Value), 0..5)
            .prop_map(Content::Lines),
        prop::sample::select(vec!["site/index.html"])
            .prop_map(|path| Content::Project(read_or_panic(ProjectPath::read, path))),
        prop::sample::select(vec!["ca"])
            .prop_map(|name| Content::Download(read_or_panic(Name::read, name))),
        line.prop_map(|text| Content::Structured {
            format: Format::KeyValue,
            value: map(vec![("A", text_value(text))]),
        }),
    ];
    (
        prop::sample::select(vec!["/etc/a", "/srv/b/c", "/usr/lib/d"]),
        content,
        prop::sample::select(vec![
            ("root", "root"),
            ("kea", "adm"),
            ("www-data", "www-data"),
        ]),
    )
        .prop_map(|(path, content, (user, group))| file_of(path, content, owned_by(user, group)))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-RESOURCE-79. Technique: property -- determinism and
    /// idempotence over any file. Oracle: decision 0275 point 1 (a
    /// realisation is a pure function of its parameters and what it
    /// reads): realised twice through one composition, one patch; realised
    /// again over its own patch's place, the same patch; and what it read is
    /// exactly what its footprint declares.
    #[test]
    fn a_file_s_realisation_is_a_function_of_its_parameters_and_its_reads(declared in any_file()) {
        let first = realised_through(&declared, &mut Answering::default());
        let again = realised_through(&declared, &mut Answering::default());
        prop_assert_eq!(&first, &again);
        let Resource::File(File { path, .. }) = &declared else {
            panic!("{declared:?} is no file");
        };
        let entries: BTreeSet<&NormalPath> = first
            .as_ref()
            .map_or_else(|_| BTreeSet::new(), |patch| patch.entries().keys().collect());
        prop_assert_eq!(entries, BTreeSet::from([path]));
        let reads: BTreeSet<Read> = declared.footprint().reads;
        let recorded = Realisers::built()
            .realise(&declared, &mut Answering::default())
            .map(|realised| realised.reads);
        prop_assert_eq!(recorded, Ok(reads));
    }
}

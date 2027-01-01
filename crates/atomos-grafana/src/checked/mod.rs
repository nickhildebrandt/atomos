// SPDX-License-Identifier: Apache-2.0

//! A dashboard file a person wrote, read as hostile input (decision 0278
//! section 7) and rewritten into the file Grafana is given.
//!
//! [`read`] takes the file's bytes and what the file may name -- the
//! workload's own data sources and the project's public domain
//! ([`Admission`]) -- and ends in a [`Checked`] dashboard or in an
//! [`Error`] that names the rule broken and the JSON path it was broken at,
//! never in a panic. It reads Grafana's classic dashboard model and schema
//! v2's resource (`dashboard.grafana.app/v2...`), and refuses:
//!
//! - a file above [`LARGEST`]; one that is no JSON, or no dashboard of
//!   either model; an object that names one member twice, in any case
//!   (JavaScript keeps the last, Go matches a field in any case: a name
//!   written twice is read two ways);
//! - a data source that is not one of the workload's own, or Grafana's
//!   built-in mixed, dashboard or expression sources; a variable of type
//!   `datasource`, and a variable in a data source's place (`${...}`,
//!   `$name`, `[[name]]`), since either chooses a data source when the page
//!   loads, past any check of the file; a query that names no data source,
//!   which Grafana would read from its default one; Grafana's own source
//!   (`-- Grafana --`), which searches every dashboard and annotation of
//!   the instance, but in the one built-in annotation that reads this
//!   dashboard's own;
//! - a panel outside [`PANELS`], text in any mode but Markdown, a table's
//!   cell shown as an image, whose address comes from the data, and a
//!   library panel, which Grafana fetches from its database by uid;
//! - visualisation actions (`actions`), which make HTTP calls (Q-359);
//! - an absolute URL whose authority is not exactly a host of the project's
//!   domain or a name under it, with a port at most -- in a link exactly,
//!   and in every other string wherever `//` or `www.` begins a host -- a
//!   character reference other than the five of XML and `&nbsp;` in
//!   rendered text, which could spell one, and a variable there, which a
//!   link to the page could fill; and `__user` anywhere, which would put a
//!   viewer's identity into a request.
//!
//! What it accepts, [`Checked::rewritten`] gives back with atomos's uid in
//! place of the file's, every `__inputs` entry bound -- a data source's by
//! its plugin to the workload's source of that plugin, a constant to its
//! value -- since Grafana's file provisioning resolves none of them, and
//! the export's own lists (`__inputs`, `__requires`, `__elements`) taken
//! out.

mod json;

use std::collections::BTreeMap;

use atomos_jsonpath::NormalizedPath;
use atomos_uri::{Authority, Host, Reference, percent};

use crate::provisioning::{DataSource, Plugin};
use crate::uid::Uid;
use json::Json;

/// The largest file read: 4 MiB (decision 0278 section 7).
pub const LARGEST: usize = 4 * 1024 * 1024;

/// The panels a file may hold (decision 0278 section 7): Grafana's own
/// that display and neither fetch nor act; `row` is the classic model's
/// group of panels, which displays nothing itself.
pub const PANELS: &[&str] = &[
    "timeseries",
    "stat",
    "gauge",
    "bargauge",
    "barchart",
    "table",
    "heatmap",
    "histogram",
    "state-timeline",
    "status-history",
    "piechart",
    "logs",
    "traces",
    "text",
    "row",
];

/// Grafana's built-in sources a file may name beside the workload's own,
/// by uid, with their type: mixed, which takes each query's own source;
/// the dashboard's, which reuses another panel's result of this
/// dashboard; and expressions, computed over this panel's queries.
const BUILT_IN: &[(&str, &str)] = &[
    ("-- Mixed --", "datasource"),
    ("-- Dashboard --", "datasource"),
    ("__expr__", "__expr__"),
];

/// Grafana's own source, by its uids and type.
const GRAFANA: &[&str] = &["grafana", "-- Grafana --"];

/// The variables of the classic model a file may hold, by `type`, and
/// whether each reads a data source.
const VARIABLES: &[(&str, bool)] = &[
    ("query", true),
    ("adhoc", true),
    ("groupby", true),
    ("custom", false),
    ("constant", false),
    ("textbox", false),
    ("interval", false),
];

/// The variables of schema v2 a file may hold, by `kind`, and whether
/// each reads a data source.
const KINDS_OF_VARIABLE: &[(&str, bool)] = &[
    ("QueryVariable", true),
    ("AdhocVariable", true),
    ("GroupByVariable", true),
    ("CustomVariable", false),
    ("ConstantVariable", false),
    ("TextVariable", false),
    ("IntervalVariable", false),
];

/// The members whose string is a query's expression, sent to the
/// workload's own source and never shown or fetched: the one place a URL
/// may stand as data -- a log line's address searched for -- and is not
/// read as one.
const EXPRESSIONS: &[&str] = &["expr", "query"];

/// The version of schema v2 a resource is read in: Grafana 13.4.1's
/// (`dashboard.grafana.app/v2`), whose structure this reader knows; an
/// alpha or beta of it puts panels and sources elsewhere.
const API_VERSION: &str = "dashboard.grafana.app/v2";

/// The members of a v2 resource's top.
const RESOURCE: &[&str] = &["apiVersion", "kind", "metadata", "spec"];

/// The character references rendered text may hold, each a character that
/// spells no address: XML's five and the no-break space.
const REFERENCES: &[(&str, char)] = &[
    ("amp", '&'),
    ("lt", '<'),
    ("gt", '>'),
    ("quot", '"'),
    ("apos", '\''),
    ("nbsp", '\u{a0}'),
];

/// The bytes RFC 3986 writes as themselves in a URI (sections 2.2 and 2.3):
/// the unreserved characters and the reserved ones. A link is read with
/// every other byte escaped, `%` among them.
const WRITTEN: percent::Bare = percent::UNRESERVED.with(b":/?#[]@!$&'()*+,;=");

/// The members whose string a browser renders as Markdown or HTML, with
/// the dashboard's variables put in.
const RENDERED: &[&str] = &["content", "description"];

/// The one transformation that makes a request: the field lookup, which
/// fetches its gazetteer from any address the file names (Grafana
/// 13.4.1, `fieldLookup.ts`).
const LOOKUP: &str = "fieldLookup";

/// The types of a table's cell shown, Grafana 13.4.1's
/// `TableCellDisplayMode` less those that reach out or render: each draws
/// the value itself, as text, a colour, a gauge, a pill, a sparkline, its
/// JSON, its geometry as text, or the file's own data links. Refused:
/// `image`, `markdown`, `actions` and `custom`, whose component a plugin
/// gives and a file cannot.
pub const CELLS: &[&str] = &[
    "auto",
    "basic",
    "color-background",
    "color-background-solid",
    "color-text",
    "data-links",
    "gauge",
    "geo",
    "gradient-gauge",
    "json-view",
    "lcd-gauge",
    "pill",
    "sparkline",
];

/// The model a file is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Model {
    /// Grafana's classic dashboard JSON, as its export and its Save dialog
    /// give it.
    Classic,
    /// Schema v2, as Grafana 13's resource (`dashboard.grafana.app/v2...`).
    V2,
}

impl Model {
    /// As a message names it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Classic => "classic",
            Self::V2 => "schema v2",
        }
    }
}

/// What a file may name.
#[derive(Debug, Clone, Copy)]
pub struct Admission<'a> {
    /// The workload's own data sources.
    pub sources: &'a [DataSource],
    /// The project's domain, under which its public names are; none where
    /// it has none, and then no absolute URL is admitted.
    pub domain: Option<&'a str>,
}

/// Where in the file a rule was broken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// The file as a whole.
    File,
    /// A line and column of its text, where it is no JSON.
    Text {
        /// The line, from 1.
        line: usize,
        /// The column, from 1.
        column: usize,
    },
    /// A node, by its Normalized Path (RFC 9535).
    Path(NormalizedPath),
}

impl std::fmt::Display for Place {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File => formatter.write_str("the file"),
            Self::Text { line, column } => write!(formatter, "line {line}, column {column}"),
            Self::Path(path) => write!(formatter, "{path}"),
        }
    }
}

atomos_error::error! {
    /// The rule a file broke.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// The file is larger than [`LARGEST`].
        #[error("more than the 4 MiB a dashboard may take: {size} bytes read")]
        TooLarge {
            /// Its size in bytes.
            size: usize,
        },
        /// The file is no JSON.
        #[error("unreadable: {why}")]
        NotJson {
            /// What `atomos-json` said, in its words without its place: the
            /// place is the refusal's [`Place::Text`], said once (clarity-r23
            /// C23-a).
            why: &'static str,
        },
        /// The file is JSON and no dashboard of either model.
        #[error("no dashboard of Grafana's classic model or of schema v2: {why}")]
        NotADashboard {
            /// What it lacks.
            why: &'static str,
        },
        /// An object names one member twice, in one case or two.
        #[error("the member {name:?} written twice, which Grafana's server and its page read two ways")]
        NameTwice {
            /// The name.
            name: String,
        },
        /// A data source that is not the workload's own.
        #[error("the data source {found:?}, which is not one of the workload's own")]
        ForeignDataSource {
            /// The source as written.
            found: String,
        },
        /// A data source chosen when the page loads: a variable in its place.
        #[error("the data source {found:?}, a variable that chooses one when the page loads")]
        ChosenDataSource {
            /// The source as written.
            found: String,
        },
        /// A variable of type `datasource`.
        #[error("a variable that chooses a data source when the page loads")]
        DataSourceVariable,
        /// A query that names no data source, read from Grafana's default.
        #[error("a query that names no data source, which Grafana would read from its default one")]
        DefaultDataSource,
        /// An entry of `__inputs` that binds to none of the workload's sources.
        #[error("the input {name:?} of {kind:?}, which binds to none of the workload's data sources")]
        UnboundInput {
            /// The input's name.
            name: String,
            /// Its plugin, or its type where it is no data source.
            kind: String,
        },
        /// A panel outside [`PANELS`].
        #[error("a panel of type {kind:?}, which is not among those a dashboard may hold")]
        RefusedPanel {
            /// Its type.
            kind: String,
        },
        /// A variable outside the variables a file may hold.
        #[error("a variable of kind {kind:?}, which is not among those a dashboard may hold")]
        RefusedVariable {
            /// Its type or kind.
            kind: String,
        },
        /// Text in a mode other than Markdown.
        #[error("text in the mode {mode:?}, where only Markdown is rendered safely")]
        TextMode {
            /// The mode.
            mode: String,
        },
        /// A table's cell of a type outside [`CELLS`]: an image, fetched from
        /// its value's address; Markdown, which renders the data as HTML whose
        /// images load from anywhere; actions; or one Grafana 13.4.1 does not
        /// have.
        #[error(
            "a table's cell of the type {kind:?}, where only the types that draw the value itself are \
             shown: an image is fetched from the data's address, Markdown renders the data as HTML"
        )]
        RefusedCell {
            /// The type.
            kind: String,
        },
        /// The field lookup, which fetches its gazetteer from an address.
        #[error("the field lookup, which fetches its gazetteer from an address the file names")]
        FetchingTransformation,
        /// A library panel, fetched from Grafana's database.
        #[error("a library panel, which Grafana fetches from its database past the file")]
        LibraryPanel,
        /// Visualisation actions.
        #[error("actions, which make HTTP calls from a panel: Grafana displays and never acts")]
        Action,
        /// An absolute URL to a host that is none of the project's.
        #[error("the address {found:?}, which leads to a host outside the project's domain")]
        ForeignAddress {
            /// The address as written.
            found: String,
        },
        /// `__user` in any form.
        #[error("{found:?}, which would put the viewer's identity into a request")]
        UserVariable {
            /// The string it is in.
            found: String,
        },
        /// A variable in text a browser renders, whose value a link to the
        /// page sets (`?var-<name>=`) past any check of the file.
        #[error(
            "{found:?}, a variable in rendered text, which a link to the page could fill with anything"
        )]
        VariableInText {
            /// The text.
            found: String,
        },
        /// A character reference or an entity in text a browser renders, which
        /// could spell an address the check does not see.
        #[error("{found:?}, a character reference in rendered text, which could spell an address")]
        CharacterReference {
            /// The text.
            found: String,
        },
    }
}

atomos_error::error! {
    /// A file refused: the rule, and where.
    #[error("at {place}: {refusal}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// Where.
        pub place: Place,
        /// The rule.
        pub refusal: Refusal,
    }
}

/// A file read and checked.
#[derive(Debug, Clone, PartialEq)]
pub struct Checked {
    model: Model,
    title: String,
    document: Json,
}

impl Checked {
    /// The model it is written in.
    #[must_use]
    pub fn model(&self) -> Model {
        self.model
    }

    /// Its title.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// The file Grafana is given: `uid` in place of the file's, in
    /// `folder` -- by the resource's folder annotation in schema v2, by
    /// its provider in the classic model -- as JSON two spaces deep, its
    /// members in the order of their names.
    #[must_use]
    pub fn rewritten(&self, uid: &Uid, folder: &Uid) -> Vec<u8> {
        let mut document = self.document.clone();
        // What atomos writes in place of the file's, under any case the
        // file wrote it in: one member of each name.
        let (replaced, name, written): (&[&str], &str, Json) = match self.model {
            Model::Classic => (&["id", "uid"], "uid", Json::String(uid.text().to_owned())),
            Model::V2 => (
                &["metadata"],
                "metadata",
                Json::Object(vec![
                    ("name".to_owned(), Json::String(uid.text().to_owned())),
                    (
                        "annotations".to_owned(),
                        Json::Object(vec![(
                            "grafana.app/folder".to_owned(),
                            Json::String(folder.text().to_owned()),
                        )]),
                    ),
                ]),
            ),
        };
        document.retain(|(member, _)| {
            !replaced
                .iter()
                .any(|replaced| member.eq_ignore_ascii_case(replaced))
        });
        document.push(name, written);
        let value = document.value();
        // A value of atomos-json's own is written without fail.
        let mut written = atomos_json::to_vec_pretty(&value).unwrap_or_default();
        written.push(b'\n');
        written
    }
}

/// A path while walking, kept as its steps so that one can be asked
/// whether it lies under another.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Steps(Vec<Step>);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Name(String),
    Index(usize),
}

impl Steps {
    fn member(&self, name: &str) -> Self {
        let mut steps = self.0.clone();
        steps.push(Step::Name(name.to_owned()));
        Self(steps)
    }

    fn element(&self, index: usize) -> Self {
        let mut steps = self.0.clone();
        steps.push(Step::Index(index));
        Self(steps)
    }

    fn under(&self, other: &Self) -> bool {
        self.0.starts_with(&other.0)
    }

    fn normalized(&self) -> NormalizedPath {
        self.0
            .iter()
            .fold(NormalizedPath::root(), |path, step| match step {
                Step::Name(name) => path.member(name),
                Step::Index(index) => path.element(*index),
            })
    }

    fn refused(&self, refusal: Refusal) -> Error {
        Error {
            place: Place::Path(self.normalized()),
            refusal,
        }
    }
}

/// Read `bytes` as a dashboard file a person wrote, check it against what
/// `admission` lets it name, and bind its `__inputs`.
///
/// # Errors
///
/// The first rule the file breaks, with where.
pub fn read(bytes: &[u8], admission: &Admission<'_>) -> Result<Checked, Error> {
    if bytes.len() > LARGEST {
        return Err(Error {
            place: Place::File,
            refusal: Refusal::TooLarge { size: bytes.len() },
        });
    }
    let mut document = json::read(bytes).map_err(|error| Error {
        place: Place::Text {
            line: error.line(),
            column: error.column(),
        },
        refusal: Refusal::NotJson { why: error.fault() },
    })?;
    let root = Steps::default();
    once(&document, &root)?;
    let model = model(&document)?;
    bind(&mut document, admission)?;
    let title = title(&document, model)?;
    let mut checking = Checking {
        admission,
        model,
        grafana: Vec::new(),
    };
    checking.structure(&document, model)?;
    checking.everywhere(&document, &root, None)?;
    Ok(Checked {
        model,
        title,
        document,
    })
}

/// Every object of `value` with each member's name once, in any case.
fn once(value: &Json, path: &Steps) -> Result<(), Error> {
    match value {
        Json::Object(members) => {
            let mut seen = std::collections::HashSet::with_capacity(members.len());
            for (name, member) in members {
                if !seen.insert(name.to_ascii_lowercase()) {
                    return Err(path.refused(Refusal::NameTwice { name: name.clone() }));
                }
                once(member, &path.member(name))?;
            }
            Ok(())
        }
        Json::Array(elements) => elements
            .iter()
            .enumerate()
            .try_for_each(|(index, element)| once(element, &path.element(index))),
        _ => Ok(()),
    }
}

/// The model `document` is written in.
fn model(document: &Json) -> Result<Model, Error> {
    let not = |why| Error {
        place: Place::File,
        refusal: Refusal::NotADashboard { why },
    };
    let Json::Object(members) = document else {
        return Err(not("its top is no object"));
    };
    // A resource's own members in another case, which Go's decoder could
    // read as the resource's and this reader would not.
    if members.iter().any(|(name, _)| {
        RESOURCE
            .iter()
            .any(|known| name != known && name.eq_ignore_ascii_case(known))
    }) {
        return Err(not("a member of a v2 resource written in another case"));
    }
    match document.get("apiVersion") {
        None => Ok(Model::Classic),
        Some(version) => {
            let version = version.text().unwrap_or_default();
            if version != API_VERSION {
                return Err(not(
                    "a resource of another version than v2: write the classic model, or v2's resource",
                ));
            }
            if document.get("kind").and_then(Json::text) != Some("Dashboard") {
                return Err(not("a v2 resource whose kind is not Dashboard"));
            }
            if !matches!(document.get("spec"), Some(Json::Object(_))) {
                return Err(not("a v2 resource without its spec"));
            }
            Ok(Model::V2)
        }
    }
}

/// Its title, a string that is not empty.
fn title(document: &Json, model: Model) -> Result<String, Error> {
    let holder = match model {
        Model::Classic => Some(document),
        Model::V2 => document.get("spec"),
    };
    match holder
        .and_then(|holder| holder.get("title"))
        .and_then(Json::text)
    {
        Some(title) if !title.trim().is_empty() => Ok(title.to_owned()),
        _ => Err(Error {
            place: Place::File,
            refusal: Refusal::NotADashboard {
                why: "it has no title",
            },
        }),
    }
}

/// Bind `__inputs`: each data source's input to the workload's source of
/// its plugin, each constant to its value; then every `${<name>}` of them
/// replaced in every string, and the export's own lists taken out.
fn bind(document: &mut Json, admission: &Admission<'_>) -> Result<(), Error> {
    let root = Steps::default();
    let inputs = root.member("__inputs");
    let mut bound: BTreeMap<String, String> = BTreeMap::new();
    for (index, input) in document
        .get("__inputs")
        .map_or(&[][..], Json::elements)
        .iter()
        .enumerate()
    {
        let at = inputs.element(index);
        let name = input.get("name").and_then(Json::text).unwrap_or_default();
        let kind = input.get("type").and_then(Json::text).unwrap_or_default();
        let value = match kind {
            "datasource" => {
                let plugin = input
                    .get("pluginId")
                    .and_then(Json::text)
                    .unwrap_or_default();
                Plugin::of(plugin)
                    .and_then(|plugin| {
                        admission
                            .sources
                            .iter()
                            .find(|source| source.plugin == plugin)
                    })
                    .map(|source| source.uid.text().to_owned())
                    .ok_or_else(|| {
                        at.refused(Refusal::UnboundInput {
                            name: name.to_owned(),
                            kind: plugin.to_owned(),
                        })
                    })?
            }
            "constant" => input
                .get("value")
                .and_then(Json::text)
                .map(str::to_owned)
                .ok_or_else(|| {
                    at.refused(Refusal::UnboundInput {
                        name: name.to_owned(),
                        kind: kind.to_owned(),
                    })
                })?,
            _ => {
                return Err(at.refused(Refusal::UnboundInput {
                    name: name.to_owned(),
                    kind: kind.to_owned(),
                }));
            }
        };
        bound.insert(format!("${{{name}}}"), value);
    }
    if let Some(elements) = document.get("__elements")
        && !matches!(elements, Json::Object(members) if members.is_empty())
    {
        return Err(root.member("__elements").refused(Refusal::LibraryPanel));
    }
    document.retain(|(name, _)| !matches!(name.as_str(), "__inputs" | "__requires" | "__elements"));
    substitute(document, &bound);
    Ok(())
}

/// Every string of `value` with each of `bound`'s placeholders replaced,
/// in one pass over the string.
fn substitute(value: &mut Json, bound: &BTreeMap<String, String>) {
    match value {
        Json::String(text) => {
            if bound.is_empty() || !text.contains("${") {
                return;
            }
            let mut out = String::with_capacity(text.len());
            let mut rest = text.as_str();
            while let Some(start) = rest.find("${") {
                out.push_str(&rest[..start]);
                let after = &rest[start..];
                let placeholder = after.find('}').map(|end| &after[..=end]);
                if let Some((placeholder, replacement)) = placeholder.and_then(|placeholder| {
                    bound.get(placeholder).map(|value| (placeholder, value))
                }) {
                    out.push_str(replacement);
                    rest = &after[placeholder.len()..];
                } else {
                    out.push_str("${");
                    rest = &after[2..];
                }
            }
            out.push_str(rest);
            *text = out;
        }
        Json::Array(elements) => elements
            .iter_mut()
            .for_each(|element| substitute(element, bound)),
        Json::Object(members) => members
            .iter_mut()
            .for_each(|(_, member)| substitute(member, bound)),
        Json::Null | Json::Bool(_) | Json::Number(_) => {}
    }
}

/// A walk of one document.
struct Checking<'a> {
    admission: &'a Admission<'a>,
    /// The model the file is written in, which says where a reference
    /// names its source.
    model: Model,
    /// The subtrees where Grafana's own source is admitted: the built-in
    /// annotation that reads this dashboard's own.
    grafana: Vec<Steps>,
}

impl Checking<'_> {
    /// The model's own structure: its panels, variables and annotations.
    fn structure(&mut self, document: &Json, model: Model) -> Result<(), Error> {
        match model {
            Model::Classic => self.classic(document),
            Model::V2 => self.v2(document),
        }
    }

    /// The classic model's panels -- at its top, in its rows' and in the
    /// legacy `rows` -- its variables and its annotations.
    fn classic(&mut self, document: &Json) -> Result<(), Error> {
        let root = Steps::default();
        let panels = root.member("panels");
        for (index, panel) in document
            .get("panels")
            .map_or(Ok(&[][..]), |list| list_of(list, &panels))?
            .iter()
            .enumerate()
        {
            let at = panels.element(index);
            Self::classic_panel(panel, &at)?;
            let nested = at.member("panels");
            for (inner, row_panel) in panel
                .get("panels")
                .map_or(Ok(&[][..]), |list| list_of(list, &nested))?
                .iter()
                .enumerate()
            {
                Self::classic_panel(row_panel, &nested.element(inner))?;
            }
        }
        let rows = root.member("rows");
        for (row, entry) in document
            .get("rows")
            .map_or(Ok(&[][..]), |list| list_of(list, &rows))?
            .iter()
            .enumerate()
        {
            let nested = rows.element(row).member("panels");
            for (inner, panel) in entry
                .get("panels")
                .map_or(Ok(&[][..]), |list| list_of(list, &nested))?
                .iter()
                .enumerate()
            {
                Self::classic_panel(panel, &nested.element(inner))?;
            }
        }
        let templating = root.member("templating").member("list");
        let variables = document
            .get("templating")
            .and_then(|templating| templating.get("list"));
        for (index, variable) in variables
            .map_or(Ok(&[][..]), |list| list_of(list, &templating))?
            .iter()
            .enumerate()
        {
            let kind = variable
                .get("type")
                .and_then(Json::text)
                .unwrap_or_default();
            variable_of(kind, variable, &templating.element(index))?;
        }
        let annotations = root.member("annotations").member("list");
        let list = document
            .get("annotations")
            .and_then(|annotations| annotations.get("list"));
        for (index, annotation) in list
            .map_or(Ok(&[][..]), |list| list_of(list, &annotations))?
            .iter()
            .enumerate()
        {
            let at = annotations.element(index);
            let built_in = matches!(annotation.get("builtIn"), Some(Json::Number(number)) if number.as_u64() == Some(1))
                || annotation.get("builtIn") == Some(&Json::Bool(true));
            // What it reads: `dashboard`, this dashboard's own; a
            // target of any other type -- `tags`, or none, which
            // Grafana sends to the search by tags -- reads every
            // dashboard's of the organisation.
            let target = matches!(type_of(Some(annotation)), None | Some("dashboard"))
                && match annotation.get("target") {
                    None | Some(Json::Null) => true,
                    target => type_of(target) == Some("dashboard"),
                };
            if built_in && target {
                self.grafana.push(at);
            } else {
                named(annotation.get("datasource"), &at)?;
            }
        }
        Ok(())
    }

    /// Schema v2's elements, variables and annotations.
    fn v2(&mut self, document: &Json) -> Result<(), Error> {
        let root = Steps::default();
        let spec = root.member("spec");
        let body = document.get("spec");
        let elements = spec.member("elements");
        match body.and_then(|body| body.get("elements")) {
            Some(Json::Object(members)) => {
                for (key, element) in members {
                    Self::v2_element(element, &elements.member(key))?;
                }
            }
            None | Some(Json::Null) => {}
            Some(_) => {
                return Err(elements.refused(Refusal::NotADashboard {
                    why: "elements written as another kind of value than an object",
                }));
            }
        }
        let variables = spec.member("variables");
        for (index, variable) in body
            .and_then(|body| body.get("variables"))
            .map_or(Ok(&[][..]), |list| list_of(list, &variables))?
            .iter()
            .enumerate()
        {
            let at = variables.element(index);
            let kind = variable
                .get("kind")
                .and_then(Json::text)
                .unwrap_or_default();
            let query = variable.get("spec").and_then(|spec| spec.get("query"));
            // A query variable names its source in its query; a group-by
            // and an ad hoc variable at its kind (schema v2).
            let source = query
                .and_then(|query| query.get("datasource"))
                .or_else(|| variable.get("datasource"));
            if kind == "DatasourceVariable" {
                return Err(at.refused(Refusal::DataSourceVariable));
            }
            match KINDS_OF_VARIABLE.iter().find(|(known, _)| *known == kind) {
                None => {
                    return Err(at.refused(Refusal::RefusedVariable {
                        kind: kind.to_owned(),
                    }));
                }
                Some((_, true)) => named(source, &at)?,
                Some((_, false)) => {}
            }
        }
        let annotations = spec.member("annotations");
        for (index, annotation) in body
            .and_then(|body| body.get("annotations"))
            .map_or(Ok(&[][..]), |list| list_of(list, &annotations))?
            .iter()
            .enumerate()
        {
            let at = annotations.element(index);
            let inner = annotation.get("spec");
            let built_in = inner.and_then(|inner| inner.get("builtIn")) == Some(&Json::Bool(true));
            let query = inner.and_then(|inner| inner.get("query"));
            // What the built-in annotation reads: `dashboard`, this
            // dashboard's own, as Grafana writes it in
            // `legacyOptions`; `tags` reads every dashboard's.
            let legacy = inner
                .and_then(|inner| inner.get("legacyOptions"))
                .and_then(|options| options.get("type"))
                .and_then(Json::text);
            let asked = query
                .and_then(|query| query.get("spec"))
                .and_then(|spec| spec.get("type"))
                .and_then(Json::text);
            let target_type = inner
                .and_then(|inner| inner.get("legacyOptions"))
                .and_then(|options| options.get("target"))
                .map(|target| target.get("type").and_then(Json::text));
            let own = matches!(legacy, None | Some("dashboard"))
                && matches!(asked, None | Some("dashboard"))
                && matches!(target_type, None | Some(Some("dashboard")));
            if built_in && own {
                self.grafana.push(at);
            } else {
                let source = query
                    .and_then(|query| query.get("datasource"))
                    .or_else(|| inner.and_then(|inner| inner.get("datasource")));
                named(source, &at)?;
            }
        }
        Ok(())
    }

    /// A panel of the classic model: its type, its text's mode, and a
    /// source for every query it runs.
    fn classic_panel(panel: &Json, at: &Steps) -> Result<(), Error> {
        let kind = panel.get("type").and_then(Json::text).unwrap_or_default();
        admitted_panel(kind, at)?;
        if kind == "text" {
            markdown(
                panel.get("options").and_then(|options| options.get("mode")),
                &at.member("options").member("mode"),
            )?;
            markdown(panel.get("mode"), &at.member("mode"))?;
            return Ok(());
        }
        if kind == "row" {
            return Ok(());
        }
        // A mixed panel runs each query against the query's own source,
        // and one without any against Grafana's default.
        let own = panel
            .get("datasource")
            .filter(|source| **source != Json::Null && !mixed(source));
        let targets = at.member("targets");
        let written = panel
            .get("targets")
            .map_or(Ok(&[][..]), |list| list_of(list, &targets))?;
        // A panel without queries is given one by Grafana's page, `A`, of
        // the panel's source or the default one.
        if written.is_empty() {
            return named(own, at);
        }
        for (index, target) in written.iter().enumerate() {
            // A query whose own source is mixed has none of its own.
            let source = target
                .get("datasource")
                .filter(|source| **source != Json::Null && !mixed(source))
                .or(own);
            named(source, &targets.element(index))?;
        }
        Ok(())
    }

    /// An element of schema v2: a panel, never a library panel; its
    /// visualisation, its text's mode, and a source for every query.
    fn v2_element(element: &Json, at: &Steps) -> Result<(), Error> {
        match element.get("kind").and_then(Json::text) {
            Some("Panel") => {}
            Some("LibraryPanel") => return Err(at.refused(Refusal::LibraryPanel)),
            _ => {
                return Err(at.refused(Refusal::NotADashboard {
                    why: "an element that is no panel",
                }));
            }
        }
        let spec = element.get("spec");
        let visualisation = spec.and_then(|spec| spec.get("vizConfig"));
        let kind = visualisation
            .and_then(|visualisation| {
                visualisation
                    .get("group")
                    .or_else(|| visualisation.get("kind"))
            })
            .and_then(Json::text)
            .unwrap_or_default();
        let place = at.member("spec").member("vizConfig");
        if kind == "row" {
            return Err(place.refused(Refusal::RefusedPanel {
                kind: kind.to_owned(),
            }));
        }
        admitted_panel(kind, &place)?;
        if kind == "text" {
            let mode = visualisation
                .and_then(|visualisation| visualisation.get("spec"))
                .and_then(|spec| spec.get("options"))
                .and_then(|options| options.get("mode"));
            return markdown(mode, &place.member("spec").member("options").member("mode"));
        }
        let data = spec
            .and_then(|spec| spec.get("data"))
            .and_then(|data| data.get("spec"));
        let queries = at
            .member("spec")
            .member("data")
            .member("spec")
            .member("queries");
        let written = data
            .and_then(|data| data.get("queries"))
            .map_or(Ok(&[][..]), |list| list_of(list, &queries))?;
        // As in the classic model: a panel without queries is given one of
        // the default source.
        if written.is_empty() {
            return named(None, &queries);
        }
        for (index, query) in written.iter().enumerate() {
            let inner = query.get("spec");
            let source = inner
                .and_then(|inner| inner.get("query"))
                .and_then(|query| query.get("datasource"))
                .or_else(|| inner.and_then(|inner| inner.get("datasource")))
                .filter(|source| **source != Json::Null);
            named(source, &queries.element(index))?;
        }
        Ok(())
    }

    /// The rules that hold wherever a node stands: no action, no library
    /// panel, no image cell, every data source admitted, every string
    /// without `__user` and without a foreign address.
    fn everywhere(&self, value: &Json, path: &Steps, member: Option<&str>) -> Result<(), Error> {
        self.walk(value, path, member, false)
    }

    /// [`Self::everywhere`] below `path`; `queried` where the node is a
    /// query's, sent to the workload's source and never rendered: the one
    /// place an expression may hold an address as data, a log line's
    /// address searched for.
    fn walk(
        &self,
        value: &Json,
        path: &Steps,
        member: Option<&str>,
        queried: bool,
    ) -> Result<(), Error> {
        match value {
            Json::Object(members) => {
                for (name, inner) in members {
                    let at = path.member(name);
                    match name.as_str() {
                        "actions" => return Err(at.refused(Refusal::Action)),
                        "libraryPanel" => return Err(at.refused(Refusal::LibraryPanel)),
                        // A query's source, and a data link's, opened in
                        // Explore on the source it names.
                        "datasource" | "datasourceUid" | "datasourceName" => {
                            self.source(inner, &at)?;
                        }
                        "transformations" => {
                            if let Some(index) =
                                inner.elements().iter().position(|transformation| {
                                    transformation
                                        .get("id")
                                        .or_else(|| transformation.get("group"))
                                        .and_then(Json::text)
                                        == Some(LOOKUP)
                                })
                            {
                                return Err(at
                                    .element(index)
                                    .refused(Refusal::FetchingTransformation));
                            }
                        }
                        "cellOptions" => {
                            if let Some(kind) = refused_cell(inner.get("type")) {
                                return Err(at.refused(Refusal::RefusedCell { kind }));
                            }
                        }
                        // A table's cells in the spelling before
                        // `cellOptions`, which Grafana migrates; elsewhere
                        // `displayMode` is a bar gauge's or a legend's.
                        "displayMode" if member == Some("custom") => {
                            if let Some(kind) = refused_cell(Some(inner)) {
                                return Err(at.refused(Refusal::RefusedCell { kind }));
                            }
                        }
                        "url" => {
                            if let Some(text) = inner.text() {
                                self.link(text, &at)?;
                            }
                        }
                        _ => {}
                    }
                    // An override of a table's cells, in today's spelling
                    // and in the one before it, which Grafana migrates.
                    let cell = match (name.as_str(), inner.text()) {
                        ("id", Some("custom.cellOptions")) => {
                            refused_cell(value.get("value").and_then(|cell| cell.get("type")))
                        }
                        ("id", Some("custom.displayMode")) => refused_cell(value.get("value")),
                        _ => None,
                    };
                    if let Some(kind) = cell {
                        return Err(path.member("value").refused(Refusal::RefusedCell { kind }));
                    }
                    let below = queried || matches!(name.as_str(), "targets" | "queries");
                    self.walk(inner, &at, Some(name), below)?;
                }
                Ok(())
            }
            Json::Array(elements) => {
                elements
                    .iter()
                    .enumerate()
                    .try_for_each(|(index, element)| {
                        self.walk(element, &path.element(index), None, queried)
                    })
            }
            Json::String(text) => {
                if text.contains("__user") {
                    return Err(path.refused(Refusal::UserVariable {
                        found: text.clone(),
                    }));
                }
                if queried && member.is_some_and(|member| EXPRESSIONS.contains(&member)) {
                    return Ok(());
                }
                if member.is_some_and(|member| RENDERED.contains(&member)) && variable_in(text) {
                    return Err(path.refused(Refusal::VariableInText {
                        found: text.clone(),
                    }));
                }
                self.addresses(text, path)
            }
            Json::Null | Json::Bool(_) | Json::Number(_) => Ok(()),
        }
    }

    /// A data source as written, at `at`: the workload's own, by uid or
    /// name and of its type where one is written; a built-in source of
    /// [`BUILT_IN`]; Grafana's own in the built-in annotation; or none
    /// (`null`), which [`named`] judges where a query needs one.
    fn source(&self, written: &Json, at: &Steps) -> Result<(), Error> {
        let (reference, kind) = match written {
            Json::Null => return Ok(()),
            Json::String(text) => (text.as_str(), None),
            Json::Object(_) => {
                // The member Grafana resolves the reference by: the classic
                // model's `uid`, schema v2's `name`. A reference that names
                // both is read one way here and could be read the other.
                let (read, other) = match self.model {
                    Model::Classic => ("uid", "name"),
                    Model::V2 => ("name", "uid"),
                };
                if let Some(other) = written.get(other).filter(|other| **other != Json::Null) {
                    return Err(at.member(read).refused(Refusal::ForeignDataSource {
                        found: other.value().to_string(),
                    }));
                }
                let reference = written.get(read).and_then(Json::text);
                let kind = written.get("type").and_then(Json::text);
                match reference {
                    Some(reference) => (reference, kind),
                    None => return Err(at.refused(Refusal::DefaultDataSource)),
                }
            }
            Json::Bool(_) | Json::Number(_) | Json::Array(_) => {
                return Err(at.refused(Refusal::ForeignDataSource {
                    found: written.value().to_string(),
                }));
            }
        };
        if reference.contains('$') || reference.contains("[[") {
            return Err(at.refused(Refusal::ChosenDataSource {
                found: reference.to_owned(),
            }));
        }
        let foreign = || {
            at.refused(Refusal::ForeignDataSource {
                found: reference.to_owned(),
            })
        };
        if let Some(own) = self
            .admission
            .sources
            .iter()
            .find(|source| source.uid.text() == reference || source.name == reference)
        {
            return match kind {
                Some(kind) if kind != own.plugin.word() => Err(foreign()),
                _ => Ok(()),
            };
        }
        if let Some((_, built_in)) = BUILT_IN.iter().find(|(uid, _)| *uid == reference) {
            return match kind {
                Some(kind) if kind != *built_in => Err(foreign()),
                _ => Ok(()),
            };
        }
        if GRAFANA.contains(&reference) && self.grafana.iter().any(|admitted| at.under(admitted)) {
            return Ok(());
        }
        Err(foreign())
    }

    /// A link's address: empty, relative to Grafana's own page, or
    /// `https://` to a host of the project's.
    fn link(&self, text: &str, at: &Steps) -> Result<(), Error> {
        let address = browsed(text);
        let refused = || {
            at.refused(Refusal::ForeignAddress {
                found: text.to_owned(),
            })
        };
        if address.is_empty() || address.starts_with(['?', '#']) {
            return Ok(());
        }
        // A variable before the first `/`, `?` or `#` writes the scheme or
        // the host: `http${t}` is `https://elsewhere/` to a link that sets
        // `t`.
        let head = address.split(['/', '?', '#']).next().unwrap_or_default();
        if head.contains('$') || head.contains("[[") {
            return Err(refused());
        }
        // An address of a host, with a scheme or after `//`: read as a URI
        // reference by the one reader of them (RFC 3986), every byte it
        // writes no character of escaped first, as a browser escapes most
        // of them -- a template's `${...}` in a path or a query among them.
        // The browser ends the authority where RFC 3986 does, at `/`, `?`
        // or `#`, a backslash read as `/` above; a byte escaped within the
        // authority leaves no host that is admitted.
        if address.starts_with("//") || head.contains(':') {
            let admitted =
                Reference::read(&percent::write(address.as_bytes(), WRITTEN)).is_ok_and(|link| {
                    link.scheme().is_none_or(|scheme| scheme == "https")
                        && link
                            .authority()
                            .is_some_and(|authority| self.admitted_authority(authority))
                });
            return if admitted { Ok(()) } else { Err(refused()) };
        }
        if let Some(rest) = address.strip_prefix('/') {
            // `/${host}` becomes `//host` when the variable begins with a
            // slash: the page's own path, never a variable, comes first.
            return if rest.starts_with('$') || rest.starts_with("[[") {
                Err(refused())
            } else {
                Ok(())
            };
        }
        Ok(())
    }

    /// Every host a string names after `//` or as `www.`, admitted, and
    /// only over `https:` or without a scheme.
    fn addresses(&self, text: &str, at: &Steps) -> Result<(), Error> {
        let refused = || {
            at.refused(Refusal::ForeignAddress {
                found: text.to_owned(),
            })
        };
        let Some(decoded) = referenced(text) else {
            return Err(at.refused(Refusal::CharacterReference {
                found: text.to_owned(),
            }));
        };
        let address = browsed(&decoded).to_ascii_lowercase();
        let mut from = 0;
        while let Some(found) = address[from..].find("//") {
            let start = from + found;
            let end = address[start..]
                .find(|character: char| character != '/')
                .map_or(address.len(), |past| start + past);
            from = end;
            let rest = &address[end..];
            if host(rest).is_empty() {
                continue;
            }
            match address[..start].chars().next_back() {
                // A scheme's: `https:` alone, to a host of the project's.
                Some(':') => {
                    let scheme_start = address[..start - 1]
                        .rfind(|character: char| {
                            !(character.is_ascii_alphanumeric() || "+-.".contains(character))
                        })
                        .map_or(0, |before| before + 1);
                    if &address[scheme_start..start] != "https:" || !self.admitted_in_text(rest) {
                        return Err(refused());
                    }
                }
                // Within a path, `a//b`: the page's own host.
                Some(before) if before.is_ascii_alphanumeric() || "-._~%".contains(before) => {}
                // Where an address begins: without a scheme, the page's
                // scheme to the host it names.
                _ => {
                    if !self.admitted_in_text(rest) {
                        return Err(refused());
                    }
                }
            }
        }
        let mut from = 0;
        while let Some(found) = address[from..].find("www.") {
            let start = from + found;
            from = start + 4;
            let bounded = address[..start]
                .chars()
                .next_back()
                .is_none_or(|before| !(before.is_ascii_alphanumeric() || "-.".contains(before)));
            if bounded && !self.admitted_in_text(&address[start..]) {
                return Err(refused());
            }
        }
        Ok(())
    }

    /// Whether the authority `rest` begins with, as it stands in text
    /// ([`in_text`]), is read by the one reader of an authority (RFC 3986)
    /// and admitted.
    fn admitted_in_text(&self, rest: &str) -> bool {
        Authority::read(in_text(rest)).is_ok_and(|authority| self.admitted_authority(&authority))
    }

    /// Whether `authority`, as atomos-uri reads it, is exactly a host of the
    /// project's, with a port at most. The project's public names are its
    /// domain and every name under it, which are the owner's whether or
    /// not a block declares them yet (decision 0278 section 7, as the
    /// coordinator ruled on 2026-12-26). Exactly: no user, a name and not
    /// an address, nothing but ASCII letters, digits, dots and hyphens in
    /// it -- a browser reads `%2e`, an ideographic full stop and a
    /// backslash as parts of a host, which atomos-uri refuses in one, and
    /// `_` too -- and nothing a variable could become.
    fn admitted_authority(&self, authority: &Authority) -> bool {
        let Some(Host::Name(name)) = authority.host().filter(|_| authority.userinfo().is_none())
        else {
            return false;
        };
        let name = name.as_str();
        name.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
            && self.admission.domain.is_some_and(|domain| {
                let domain = domain.to_ascii_lowercase();
                name == domain
                    || name
                        .strip_suffix(&domain)
                        .is_some_and(|below| below.ends_with('.'))
            })
    }
}

/// An authority as it stands in text: up to its path, query or fragment,
/// or where the text around it goes on -- a space, a quotation mark, a
/// bracket of Markdown's or HTML's -- and never shorter than that, so that
/// whatever a browser would read as part of the host is in it.
fn in_text(rest: &str) -> &str {
    let end = rest
        .find(|character: char| {
            "/?#\"'<>()` ".contains(character) || character.is_whitespace() || character == ']'
        })
        .unwrap_or(rest.len());
    &rest[..end]
}

/// `text` with its character references put in -- a numeric one, `&#47;`
/// or `&#x2f;`, and those of [`REFERENCES`] -- as a browser renders it;
/// none where it holds another named reference, which this reader does
/// not know the character of.
fn referenced(text: &str) -> Option<String> {
    if !text.contains('&') {
        return Some(text.to_owned());
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(numeric) = after.strip_prefix('#') {
            let (digits, radix, skip) = match numeric.strip_prefix(['x', 'X']) {
                Some(hex) => (hex, 16, 2),
                None => (numeric, 10, 1),
            };
            let length = digits
                .find(|character: char| !character.is_digit(radix))
                .unwrap_or(digits.len());
            let character = u32::from_str_radix(&digits[..length], radix)
                .ok()
                .and_then(char::from_u32);
            match character {
                Some(character) if length > 0 => {
                    out.push(character);
                    let consumed = skip + length + usize::from(digits[length..].starts_with(';'));
                    rest = &after[consumed..];
                }
                // A reference too long for a character, or none at all.
                _ if length > 0 => return None,
                _ => {
                    out.push('&');
                    rest = after;
                }
            }
            continue;
        }
        let length = after
            .find(|character: char| !character.is_ascii_alphanumeric())
            .unwrap_or(after.len());
        if length == 0 {
            out.push('&');
            rest = after;
            continue;
        }
        let name = &after[..length];
        match REFERENCES.iter().find(|(known, _)| *known == name) {
            Some((_, character)) => {
                out.push(*character);
                rest = &after[length + usize::from(after[length..].starts_with(';'))..];
            }
            // `&name;`, a reference this reader does not know; `&name`
            // without one is text, as HTML reads all but a few.
            None if after[length..].starts_with(';') => return None,
            None => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    Some(out)
}

/// Whether `text` names a variable of the dashboard's, `${name}`,
/// `$name` or `[[name]]`, which Grafana fills in before it renders it.
/// The type a table's cell is shown by where it is none of [`CELLS`]:
/// none written is Grafana's `auto`.
fn refused_cell(written: Option<&Json>) -> Option<String> {
    match written {
        None => None,
        Some(kind) => match kind.text() {
            Some(text) if CELLS.contains(&text) => None,
            Some(text) => Some(text.to_owned()),
            None => Some(kind.value().to_string()),
        },
    }
}

fn variable_in(text: &str) -> bool {
    text.contains("${")
        || text.contains("[[")
        || text.match_indices('$').any(|(at, _)| {
            text[at + 1..]
                .starts_with(|character: char| character.is_ascii_alphabetic() || character == '_')
        })
}

/// The host a text begins with: its letters, digits, dots and hyphens.
fn host(text: &str) -> &str {
    let end = text
        .find(|character: char| !(character.is_ascii_alphanumeric() || ".-".contains(character)))
        .unwrap_or(text.len());
    &text[..end]
}

/// `text` as a browser reads an address: tabs and line ends taken out,
/// control characters and spaces trimmed from both ends, and every
/// backslash a slash, as the URL standard reads one in a special scheme.
fn browsed(text: &str) -> String {
    text.chars()
        .filter(|character| !matches!(character, '\t' | '\n' | '\r'))
        .collect::<String>()
        .trim_matches(|character: char| character <= ' ')
        .replace('\\', "/")
}

/// The elements of a list the model reads, `null` as none; any other
/// value in a list's place refused, as Grafana's page reads some of them
/// as lists and some as objects past any check here.
fn list_of<'j>(list: &'j Json, at: &Steps) -> Result<&'j [Json], Error> {
    match list {
        Json::Array(elements) => Ok(elements),
        Json::Null => Ok(&[]),
        _ => Err(at.refused(Refusal::NotADashboard {
            why: "a list written as another kind of value",
        })),
    }
}

/// The `type` a holder writes, where it writes one.
fn type_of(holder: Option<&Json>) -> Option<&str> {
    holder
        .and_then(|holder| holder.get("type"))
        .and_then(Json::text)
}

/// A panel's type admitted.
fn admitted_panel(kind: &str, at: &Steps) -> Result<(), Error> {
    if PANELS.contains(&kind) {
        Ok(())
    } else {
        Err(at.member("type").refused(Refusal::RefusedPanel {
            kind: kind.to_owned(),
        }))
    }
}

/// Text's mode: absent, which Grafana reads as Markdown, or Markdown.
fn markdown(mode: Option<&Json>, at: &Steps) -> Result<(), Error> {
    match mode.map(|mode| mode.text()) {
        None | Some(Some("markdown")) => Ok(()),
        Some(written) => Err(at.refused(Refusal::TextMode {
            mode: written.unwrap_or_default().to_owned(),
        })),
    }
}

/// A variable of the classic model: one a file may hold, and with a
/// source where it reads one.
fn variable_of(kind: &str, variable: &Json, at: &Steps) -> Result<(), Error> {
    if kind == "datasource" {
        return Err(at.refused(Refusal::DataSourceVariable));
    }
    match VARIABLES.iter().find(|(name, _)| *name == kind) {
        None => Err(at.refused(Refusal::RefusedVariable {
            kind: kind.to_owned(),
        })),
        Some((_, true)) => named(variable.get("datasource"), at),
        Some((_, false)) => Ok(()),
    }
}

/// Whether a source as written is Grafana's mixed one.
fn mixed(source: &Json) -> bool {
    source
        .text()
        .or_else(|| source.get("uid").and_then(Json::text))
        == Some("-- Mixed --")
}

/// A query's source named: a source that is no `null`, which
/// [`Checking::source`] judges.
fn named(source: Option<&Json>, at: &Steps) -> Result<(), Error> {
    match source {
        None | Some(Json::Null) => Err(at.refused(Refusal::DefaultDataSource)),
        Some(_) => Ok(()),
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The authority's table, [`LAID`](atomos_authority_model::table::LAID),
//! compiled as the journal's catalogue is made ([`super::catalogue`]): by
//! atomos's own Rust, over the finished tree, from a view of its input
//! files alone (decision 0297 point 4;
//! roadmap M4.125, M15.102). atomos's own polkit reads it at its start: no
//! XML is read at run time.
//!
//! **What it is made from.** The image's actions' files ([`ACTIONS`],
//! `*.policy`), its packages' rules files ([`RULES`], `*.rules`), its
//! `/etc/passwd` and `/etc/group`, and what the project declares: the
//! administrators who hold `full` (decision 0096) and have an account on
//! the machine -- one without an account has no process here to authorise
//! -- and its persons, by [`atomos_authority_model::table::compile`]. It is
//! made where the image holds the authority's program, and nowhere else.
//!
//! **What it passes over.** An actions' file of a mechanism the image does
//! not hold -- no activation file of the system bus, unit or Varlink socket
//! answers under its name ([`MECHANISMS`]) -- is a package file no machine
//! runs, as `org.freedesktop.timesync1.policy`, which systemd's own package
//! lays while the daemon that answers under its name is on no image, and
//! whose owner has no account here (the coordinator, 2026-12-27); and
//! systemd-networkd's rules, which would grant its account the machine's
//! host name: networkd runs on no image (D-20261226-1707). Both are left
//! out of the table, and the files stay where their package laid them:
//! block unusedfiles, which leaves the package files no machine runs out
//! of the image, takes them over.
//!
//! **The build fails** where the model refuses -- an actions' file that does
//! not read, an action no row classifies that a person could be granted, a
//! rule that would grant root to anybody but the administrators -- before
//! the image is.

use atomos_authority_model::table::{self, ACTIONS, RULES, Sources};
use atomos_config::schema::Config;
use atomos_modulekit::rootfs::{Content, Rootfs, Unresolvable};

use super::Error;
use super::view::View;

/// Where the image's mechanisms say the names they answer under: the
/// system bus's activation files (`Name=`), and the system manager's units
/// -- a service's `BusName=`, a socket's address, whose last part is a
/// Varlink service's name.
const MECHANISMS: [&str; 3] = [
    "/usr/share/dbus-1/system-services",
    "/usr/lib/systemd/system",
    "/etc/systemd/system",
];

/// The image's accounts and groups, as the table reads them.
const PASSWD: &str = "/etc/passwd";
/// See [`PASSWD`].
const GROUP: &str = "/etc/group";

/// systemd-networkd's polkit rules, which grant its account the machine's
/// host name, time zone and product UUID: passed over, networkd running on
/// no image (D-20261226-1707).
const NETWORKD_RULES: &str = "/usr/share/polkit-1/rules.d/systemd-networkd.rules";

/// Who the project declares for the table: the administrators who hold
/// `full` and its persons, each by their account's name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Declared {
    /// The administrators who hold `full` (decision 0096).
    pub administrators: Vec<String>,
    /// The persons, whose session units the login daemon starts.
    pub persons: Vec<String>,
}

impl Declared {
    /// Who `config` declares.
    #[must_use]
    pub fn of(config: &Config) -> Self {
        Self {
            administrators: config
                .administration
                .iter()
                .flat_map(|administration| &administration.administrators)
                .cloned()
                .collect(),
            persons: config
                .desktop
                .iter()
                .flat_map(|desktop| &desktop.value.users)
                .map(|person| person.value.clone())
                .collect(),
        }
    }
}

/// What the table is made from: its files and directories, and the
/// authority's program, without which there is none to make.
///
/// # Errors
///
/// [`Unresolvable`] where a path of them goes round the tree's links.
pub(crate) fn view(tree: &Rootfs) -> Result<View<'_>, Unresolvable> {
    let files = [PASSWD, GROUP, atomos_programs::AUTHORITY.path].map(str::to_owned);
    let directories: Vec<String> = [ACTIONS]
        .into_iter()
        .chain(RULES)
        .chain(MECHANISMS)
        .map(str::to_owned)
        .collect();
    View::of(tree, &files, &directories)
}

/// The files directly in `directory` whose names end in `suffix`, each by
/// its name and its bytes, in the order of their names: a link, which no
/// package lays here, passed over.
fn files<'v>(view: &'v View<'_>, directory: &str, suffix: &str) -> Vec<(&'v str, &'v [u8])> {
    let Some(key) = view.directory(directory) else {
        return Vec::new();
    };
    view.children(&key)
        .filter_map(|(name, entry)| match &entry.content {
            Content::File(bytes) if name.ends_with(suffix) => Some((name, bytes.as_slice())),
            _ => None,
        })
        .collect()
}

/// The names the image's mechanisms answer under ([`MECHANISMS`]), in
/// lower case.
fn mechanisms(view: &View<'_>) -> Vec<String> {
    MECHANISMS
        .iter()
        .flat_map(|directory| files(view, directory, ""))
        .flat_map(|(_, bytes)| {
            String::from_utf8_lossy(bytes)
                .lines()
                .filter_map(|line| {
                    let line = line.trim();
                    line.strip_prefix("Name=")
                        .or_else(|| line.strip_prefix("BusName="))
                        .or_else(|| {
                            line.strip_prefix("ListenStream=")
                                .and_then(|address| address.rsplit('/').next())
                        })
                        .map(str::to_ascii_lowercase)
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Whether the actions' file `name` is of a mechanism the image holds: one
/// that answers under the file's name, or a name it begins -- polkit's
/// files are named for their mechanism, as
/// `org.freedesktop.NetworkManager.policy`, in another case, as
/// `org.freedesktop.upower.policy` for `org.freedesktop.UPower`, or
/// shorter, as `org.freedesktop.color.policy` for
/// `org.freedesktop.ColorManager`. A doubt keeps the file: kept, an owner
/// that is no account still fails the build; passed over, its actions
/// would be refused as not registered.
fn served(name: &str, mechanisms: &[String]) -> bool {
    let stem = name
        .strip_suffix(".policy")
        .unwrap_or(name)
        .to_ascii_lowercase();
    mechanisms
        .iter()
        .any(|mechanism| mechanism.starts_with(&stem))
}

/// The table `view` and `declared` make, as JSON; none where the image
/// holds no authority to read it.
///
/// # Errors
///
/// [`Error::Authority`] where the model refuses what the image holds.
pub(crate) fn made(view: &View<'_>, declared: &Declared) -> Result<Option<Vec<u8>>, Error> {
    if view.read(atomos_programs::AUTHORITY.path).is_none() {
        return Ok(None);
    }
    let text = |path: &str| String::from_utf8_lossy(view.read(path).unwrap_or_default());
    let (passwd, group) = (text(PASSWD), text(GROUP));
    // An administrator with no account here has no process to authorise.
    let accounts: Vec<&str> = passwd
        .lines()
        .filter_map(|line| line.split(':').next())
        .collect();
    let administrators: Vec<&str> = declared
        .administrators
        .iter()
        .map(String::as_str)
        .filter(|name| accounts.contains(name))
        .collect();
    let persons: Vec<&str> = declared.persons.iter().map(String::as_str).collect();
    let mechanisms = mechanisms(view);
    let policies: Vec<(&str, &[u8])> = files(view, ACTIONS, ".policy")
        .into_iter()
        .filter(|(name, _)| served(name, &mechanisms))
        .collect();
    let scripts: Vec<(&str, &[u8])> = RULES
        .iter()
        .flat_map(|directory| {
            files(view, directory, ".rules")
                .into_iter()
                .filter(move |(name, _)| format!("{directory}/{name}") != NETWORKD_RULES)
        })
        .collect();
    table::compile(&Sources {
        policies: &policies,
        scripts: &scripts,
        passwd: &passwd,
        group: &group,
        administrators: &administrators,
        // The signed list's field that declares the prompt's absence is
        // M4.125's item 3: nobody is declared without it yet.
        unprompted: &[],
        persons: &persons,
        groups: &[],
        ordinary: &[],
    })
    .and_then(|table| table.json())
    .map(|json| Some(json.into_bytes()))
    .map_err(|why| Error::Authority(Box::new(why)))
}

#[cfg(test)]
mod tests {
    use atomos_authority_model::table::LAID;
    use atomos_modulekit::rootfs::Rootfs;

    use super::{ACTIONS, Declared, NETWORKD_RULES, made, view};
    use crate::image_caches::Error;

    /// logind's console switch, as an actions' file declares it: written
    /// for atomos's tests from logind's documented action, with the
    /// defaults systemd v263 ships
    /// (src/login/org.freedesktop.login1.policy:405-413).
    const CHVT: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE policyconfig PUBLIC \"-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN\"\n\
        \"https://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd\">\n\
<policyconfig>\n\
  <action id=\"org.freedesktop.login1.chvt\">\n\
    <description>Change Session</description>\n\
    <message>Authentication is required to change the virtual terminal.</message>\n\
    <defaults>\n\
      <allow_any>auth_admin_keep</allow_any>\n\
      <allow_inactive>yes</allow_inactive>\n\
      <allow_active>yes</allow_active>\n\
    </defaults>\n\
  </action>\n\
</policyconfig>\n";

    /// The image's accounts: root, an administrator `ada` and the login
    /// daemon's account.
    const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\n\
                          ada:x:1000:1000:Ada:/home/ada:/bin/bash\n\
                          atomos-login:x:990:990::/:/usr/sbin/nologin\n";

    /// `contents` written at `path` of `image`.
    fn written(image: &mut Rootfs, path: &str, contents: &[u8]) {
        image.write(path, contents, 0o644).expect("written");
    }

    /// An image holding the authority's program and the accounts
    /// [`PASSWD`] names, its packages' units beside its actions.
    fn with_the_authority() -> Rootfs {
        let mut image = crate::image_caches::tests::packaged();
        written(&mut image, atomos_programs::AUTHORITY.path, b"\x7fELF");
        written(&mut image, "/etc/passwd", PASSWD.as_bytes());
        written(&mut image, "/etc/group", b"root:x:0:\n");
        image
    }

    /// The system bus's activation file of `name` laid on `image`: a
    /// mechanism the image holds.
    fn activated_on_the_bus(image: &mut Rootfs, name: &str) {
        written(
            image,
            &format!("/usr/share/dbus-1/system-services/{name}.service"),
            format!("[D-BUS Service]\nName={name}\nExec=/bin/false\nUser=root\n").as_bytes(),
        );
    }

    /// An actions' file declaring `action`, an administrator's, its owner
    /// `owner` where one is given.
    fn declaring(action: &str, owner: Option<&str>) -> String {
        let annotation = owner.map_or_else(String::new, |owner| {
            format!(
                r#"<annotate key="org.freedesktop.policykit.owner">unix-user:{owner}</annotate>"#
            )
        });
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
        "https://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <action id="{action}">
    <description>An action</description>
    <message>An action is asked.</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin</allow_active>
    </defaults>
    {annotation}
  </action>
</policyconfig>
"#
        )
    }

    /// The table `image` and `declared` make, read back, or the refusal
    /// said.
    fn table_of(
        image: &Rootfs,
        declared: &Declared,
    ) -> Result<Option<atomos_authority_model::table::Table>, String> {
        let view = view(image).expect("a view");
        made(&view, declared)
            .map(|made| made.map(|json| atomos_authority_model::table::read(&json).expect("read")))
            .map_err(|error: Error| atomos_error::said(&error))
    }

    /// Requirement: the authority's table is compiled from the image as it
    /// holds when every package is in -- its actions' files, nothing else
    /// in their directory -- with the administrators who hold `full` and
    /// have an account here, where the image holds the authority, and the
    /// build fails where the model refuses (decision 0297 point 4).
    /// Technique: the phase's table made of images of each kind. Oracle:
    /// the model's own compilation of the same files.
    #[test]
    fn the_image_s_actions_are_compiled_into_the_authority_s_table() {
        let mut image = with_the_authority();
        written(
            &mut image,
            &format!("{ACTIONS}/org.freedesktop.login1.policy"),
            CHVT.as_bytes(),
        );
        activated_on_the_bus(&mut image, "org.freedesktop.login1");
        // Neither an actions' file nor a file at all: not read as one.
        written(&mut image, &format!("{ACTIONS}/README"), b"not XML");
        image
            .link(&format!("{ACTIONS}/linked.policy"), "elsewhere")
            .expect("linked");
        let declared = Declared {
            administrators: vec!["ada".to_owned(), "grace".to_owned()],
            persons: vec!["ada".to_owned()],
        };
        let table = table_of(&image, &declared)
            .expect("compiled")
            .expect("made");
        // grace holds `full` and has no account here: nobody to authorise.
        assert_eq!(table.administrators.into_iter().collect::<Vec<_>>(), [1000]);
        assert_eq!(
            table.actions.keys().map(String::as_str).collect::<Vec<_>>(),
            ["org.freedesktop.login1.chvt"]
        );
        // An image without the authority has no table to make.
        image
            .remove(atomos_programs::AUTHORITY.path)
            .expect("removed");
        assert_eq!(table_of(&image, &declared), Ok(None));
        // A file of a mechanism the image holds that does not read fails
        // the build, saying which.
        let mut broken = with_the_authority();
        written(
            &mut broken,
            &format!("{ACTIONS}/org.example.Broken.policy"),
            b"<policyconfig",
        );
        activated_on_the_bus(&mut broken, "org.example.Broken");
        let why = table_of(&broken, &Declared::default()).expect_err("refused");
        assert!(
            why.starts_with(&format!(
                "the image's polkit actions do not compile into the authority's table at {LAID}: \
                 the actions' file org.example.Broken.policy does not read"
            )),
            "{why}"
        );
    }

    /// An image of five actions' files, timesync1's of no mechanism here
    /// and four of mechanisms each answering its own way, with networkd's
    /// rules.
    fn of_five_mechanisms_files() -> Rootfs {
        let mut image = with_the_authority();
        let files = [
            (
                "org.freedesktop.timesync1",
                "org.freedesktop.timesync1.set-runtime-servers",
                Some("systemd-timesync"),
            ),
            (
                "org.freedesktop.upower",
                "org.freedesktop.upower.suspend",
                None,
            ),
            (
                "org.freedesktop.color",
                "org.freedesktop.color-manager.create-device",
                None,
            ),
            (
                "io.systemd.credentials",
                "io.systemd.credentials.encrypt",
                None,
            ),
            (
                "org.freedesktop.hostname1",
                "org.freedesktop.hostname1.set-hostname",
                None,
            ),
        ];
        for (file, action, owner) in files {
            written(
                &mut image,
                &format!("{ACTIONS}/{file}.policy"),
                declaring(action, owner).as_bytes(),
            );
        }
        // Each way a mechanism answers: a service's bus name, in another
        // case; a longer bus name the file's begins; a Varlink socket; and
        // a unit of the machine's own beside the packages'.
        for (unit, line) in [
            (
                "/usr/lib/systemd/system/upower.service",
                "BusName=org.freedesktop.UPower",
            ),
            (
                "/usr/lib/systemd/system/colord.service",
                "BusName=org.freedesktop.ColorManager",
            ),
            (
                "/usr/lib/systemd/system/systemd-creds.socket",
                "ListenStream=/run/systemd/io.systemd.Credentials",
            ),
            (
                "/etc/systemd/system/hostnamed.service",
                "BusName=org.freedesktop.hostname1",
            ),
        ] {
            written(
                &mut image,
                unit,
                format!("[Unit]\n[Service]\n  {line}\n").as_bytes(),
            );
        }
        // networkd's rules, which would grant its account the machine's
        // host name: networkd runs on no image (D-20261226-1707).
        written(
            &mut image,
            NETWORKD_RULES,
            b"polkit.addRule(function(action, subject) {\n    \
              if (action.id == \"org.freedesktop.hostname1.set-hostname\" &&\n        \
              subject.user == \"systemd-network\") {\n        \
              return polkit.Result.YES;\n    }\n});\n",
        );
        image
    }

    /// Requirement: an actions' file of a mechanism the image does not hold
    /// -- no activation file, unit or Varlink socket answers under its
    /// name -- is a package file no machine runs, and is left out of the
    /// table: timesync1's, whose owner has no account on any image, and
    /// networkd's rules; a file of a mechanism the image holds is kept,
    /// its name matched in any case or as the beginning of the
    /// mechanism's, and its owner without an account still fails the build
    /// (the coordinator, 2026-12-27; M4.124). Technique: equivalence
    /// classes of the ways a mechanism answers. Oracle: the table's
    /// actions.
    #[test]
    fn an_actions_file_of_no_mechanism_here_is_left_out_and_any_other_kept() {
        let mut image = of_five_mechanisms_files();
        let table = table_of(&image, &Declared::default())
            .expect("compiled")
            .expect("made");
        assert_eq!(
            table.actions.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                "io.systemd.credentials.encrypt",
                "org.freedesktop.color-manager.create-device",
                "org.freedesktop.hostname1.set-hostname",
                "org.freedesktop.upower.suspend",
            ]
        );
        // Kept, a file whose owner has no account here fails the build
        // still.
        written(
            &mut image,
            &format!("{ACTIONS}/org.freedesktop.hostname1.policy"),
            declaring(
                "org.freedesktop.hostname1.set-hostname",
                Some("systemd-hostname"),
            )
            .as_bytes(),
        );
        let why = table_of(&image, &Declared::default()).expect_err("refused");
        assert!(why.contains("systemd-hostname is no account"), "{why}");
    }
}

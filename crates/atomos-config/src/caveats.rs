// SPDX-License-Identifier: Apache-2.0

//! What a configuration may say and should not, said every time it is built.
//!
//! Not a refusal: the owner of the machine decided it, in so many words, for a
//! reason this project cannot see -- a kiosk that drives hardware only root
//! may touch. But not silence either (§6a): `validate` and `build` both say it
//! as a warning, and the record of every build keeps it.

use crate::schema::Config;

/// Every caveat this configuration carries, in a settled order.
#[must_use]
pub fn derive(config: &Config) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(kiosk) = &config.kiosk
        && let Some(root) = &kiosk.value.needs_root
        && root.value
    {
        out.push(format!(
            "the kiosk runs as root (kiosk.needs_root, line {}): what it shows, and whoever gets \
             at it through the screen, has the whole machine. Only hardware nothing else may \
             touch needs that; a service account is enough for everything else",
            root.defined.line()
        ));
    }
    // Two names that lead to one id (Q-125): the second by name is given
    // another, and keeps it only while the first is there.
    for (name, own, given, holder) in crate::accounts::displaced(&config.users) {
        out.push(format!(
            "the account {name:?} has id {given} rather than {own}, the one its name leads to: \
             {holder:?} comes before it by name and leads there too. It keeps {given} while \
             {holder:?} is declared, and moves to {own} -- with its files on a pool now owned \
             by a number nobody has -- if {holder:?} goes"
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_kiosk_as_root_is_said_and_one_as_an_account_is_not() {
        let root = crate::parse(
            "k.yaml",
            "name: k\nkiosk:\n  needs_root: true\n  command: [/usr/bin/app]\n  \
             display: console\n",
        )
        .expect("parses");
        let said = super::derive(&root);
        assert_eq!(said.len(), 1);
        assert!(said[0].starts_with("the kiosk runs as root (kiosk.needs_root, line 3)"));
        let account = crate::parse(
            "k.yaml",
            "name: k\nusers:\n  - name: kiosk\n    service: true\nkiosk:\n  user: \
             kiosk\n  command: [/usr/bin/app]\n",
        )
        .expect("parses");
        assert_eq!(super::derive(&account), Vec::<String>::new());
    }

    #[test]
    fn an_account_given_another_id_than_its_own_is_said() {
        let config = crate::parse(
            "u.yaml",
            "name: gw\nusers:\n  - name: svcaal\n    service: true\n  - name: svcaai\n    \
             service: true\n",
        )
        .expect("parses");
        let said = super::derive(&config);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with("the account \"svcaal\" has id 506 rather than 505"),
            "{}",
            said[0]
        );
        assert!(said[0].contains("\"svcaai\" comes before it by name"));
    }
}

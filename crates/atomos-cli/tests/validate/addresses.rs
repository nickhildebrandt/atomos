// SPDX-License-Identifier: Apache-2.0

//! The refusals of every field that holds a URL (REQ-CONFIG-727), cases of
//! `every_kind_of_refusal_is_shown_with_its_line_its_place_and_its_mend`:
//! a URL with a user and a password, with a token in its query, and as the
//! reader refuses it -- a password cut at its `#` -- none of them said.

use super::Change;

/// Each case's name, its golden's under `tests/golden/refusals/`, and the
/// changes that break the office example so.
pub(super) const ADDRESSES: &[(&str, &[Change])] = &[
    (
        "telemetryuser",
        &[(
            "atomos.project.yaml",
            "name: office\n",
            "name: office\ntelemetry:\n  to: https://ship:XYZZY-s3cret@telemetry.office.example.com:4318\n",
        )],
    ),
    (
        "telemetryquery",
        &[(
            "atomos.project.yaml",
            "name: office\n",
            "name: office\ntelemetry:\n  to: https://telemetry.office.example.com:4318/v1?token=XYZZY-token\n",
        )],
    ),
    (
        "telemetryread",
        &[(
            "atomos.project.yaml",
            "name: office\n",
            "name: office\ntelemetry:\n  to: https://ship:XYZZY#cut@telemetry.office.example.com:4318\n",
        )],
    ),
    (
        "collectionuser",
        &[(
            "atomos.project.yaml",
            "threats:\n",
            "threats:\n  - collection: https://ship:XYZZY-s3cret@cti.example.org/taxii2/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/\n    key: vault:cti\n",
        )],
    ),
    (
        "collectionquery",
        &[(
            "atomos.project.yaml",
            "threats:\n",
            "threats:\n  - collection: https://cti.example.org/taxii2/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/?token=XYZZY-token\n    key: vault:cti\n",
        )],
    ),
    (
        "collectionread",
        &[(
            "atomos.project.yaml",
            "threats:\n",
            "threats:\n  - collection: https://ship:XYZZY#cut@cti.example.org/taxii2/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/\n    key: vault:cti\n",
        )],
    ),
    (
        "dyndns2user",
        &[(
            "gw01.atomos.yaml",
            "keyboard: de\n",
            "keyboard: de\ndyndns:\n  dyndns2: https://ship:XYZZY-s3cret@dyndns.example.net/nic/update\n  username: office\n  password: vault:dyndns\n",
        )],
    ),
    (
        "dyndns2query",
        &[(
            "gw01.atomos.yaml",
            "keyboard: de\n",
            "keyboard: de\ndyndns:\n  dyndns2: https://dyndns.example.net/nic/update?token=XYZZY-token\n  username: office\n  password: vault:dyndns\n",
        )],
    ),
    (
        "dyndns2read",
        &[(
            "gw01.atomos.yaml",
            "keyboard: de\n",
            "keyboard: de\ndyndns:\n  dyndns2: https://ship:XYZZY#cut@dyndns.example.net/nic/update\n  username: office\n  password: vault:dyndns\n",
        )],
    ),
    (
        "addressfromuser",
        &[(
            "gw01.atomos.yaml",
            "keyboard: de\n",
            "keyboard: de\ndyndns:\n  dyndns2: https://dyndns.example.net/nic/update\n  username: office\n  password: vault:dyndns\n  address_from: https://ship:XYZZY-s3cret@checkip.example.net/\n",
        )],
    ),
    (
        "addressfromquery",
        &[(
            "gw01.atomos.yaml",
            "keyboard: de\n",
            "keyboard: de\ndyndns:\n  dyndns2: https://dyndns.example.net/nic/update\n  username: office\n  password: vault:dyndns\n  address_from: http://checkip.example.net/?token=XYZZY-token\n",
        )],
    ),
    (
        "addressfromread",
        &[(
            "gw01.atomos.yaml",
            "keyboard: de\n",
            "keyboard: de\ndyndns:\n  dyndns2: https://dyndns.example.net/nic/update\n  username: office\n  password: vault:dyndns\n  address_from: https://ship:XYZZY#cut@checkip.example.net/\n",
        )],
    ),
    (
        "httpuser",
        &[(
            "gw01.atomos.yaml",
            "keyboard: de\n",
            "keyboard: de\ntests:\n  - name: page\n    http: https://ship:XYZZY-s3cret@gw01.lan.office.example.com/health\n    from: private\n",
        )],
    ),
    (
        "httpquery",
        &[(
            "gw01.atomos.yaml",
            "keyboard: de\n",
            "keyboard: de\ntests:\n  - name: page\n    http: ftp://gw01.lan.office.example.com/health?token=XYZZY-token\n    from: private\n",
        )],
    ),
    (
        "httpread",
        &[(
            "gw01.atomos.yaml",
            "keyboard: de\n",
            "keyboard: de\ntests:\n  - name: page\n    http: https://ship:XYZZY#cut@gw01.lan.office.example.com/health\n    from: private\n",
        )],
    ),
    (
        "kioskuser",
        &[(
            "gw01.atomos.yaml",
            "keyboard: de\n",
            "keyboard: de\nkiosk:\n  user: nick\n  url: ftp://ship:XYZZY-s3cret@intranet.example.com/lobby\n",
        )],
    ),
    (
        "kioskquery",
        &[(
            "gw01.atomos.yaml",
            "keyboard: de\n",
            "keyboard: de\nkiosk:\n  user: nick\n  url: ftp://intranet.example.com/lobby?token=XYZZY-token\n",
        )],
    ),
    (
        "kioskread",
        &[(
            "gw01.atomos.yaml",
            "keyboard: de\n",
            "keyboard: de\nkiosk:\n  user: nick\n  url: https://ship:XYZZY#cut@intranet.example.com/lobby\n",
        )],
    ),
    (
        "allowuser",
        &[(
            "gw01.atomos.yaml",
            "keyboard: de\n",
            "keyboard: de\nkiosk:\n  user: nick\n  url: https://intranet.example.com/lobby\n  allow: [https://*.ship:XYZZY-s3cret@example.com/]\n",
        )],
    ),
    (
        "allowquery",
        &[(
            "gw01.atomos.yaml",
            "keyboard: de\n",
            "keyboard: de\nkiosk:\n  user: nick\n  url: https://intranet.example.com/lobby\n  allow: [https://example.com/?token=XYZZY-token]\n",
        )],
    ),
    (
        "allowread",
        &[(
            "gw01.atomos.yaml",
            "keyboard: de\n",
            "keyboard: de\nkiosk:\n  user: nick\n  url: https://intranet.example.com/lobby\n  allow: [https://ship:XYZZY#cut@example.com/]\n",
        )],
    ),
];

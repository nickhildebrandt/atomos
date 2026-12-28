// SPDX-License-Identifier: Apache-2.0

//! A network's step without what serving it needs -- the domain, a pool's
//! subdomain, a neighbour's card, a static address -- a neighbour of no
//! name or no address, and
//! a backend the module does not know, each refused by the module rather
//! than guessed at or served at none.

use atomos_modulekit::sources::Sources;

use super::common;

#[test]
fn a_served_network_s_step_without_the_domain_is_refused_rather_than_guessed_at() {
    // The instance's domain, and the machine's whole name under it, which a
    // served network always has (Q-278).
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &common::sandboxes::Nothing,
        written: &atomos_modulekit::written::Written::default(),
    };
    // And what is served on it (roadmap M3.172), which every served
    // network's step says.
    for missing in ["instance", "full_name", "served"] {
        let mut step = Step::new(
            atomos_modules::networks::ID,
            "serve something",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("network", "lan")
        .with("address", "192.168.10.1/24")
        .with("host", "gw")
        .with("instance", "office.example.com")
        .with("full_name", "gw.office.example.com")
        .with("served", "dns ntp");
        step.inputs.remove(missing);
        let Err(error) = atomos_modules::networks::Networks.run(&step, &mut build) else {
            panic!("a step with no {missing} in it should be refused");
        };
        assert!(
            error.to_string().contains(&format!("no {missing} in it")),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_pooled_network_s_step_without_its_subdomain_is_refused_rather_than_named_under_the_domain() {
    // Decision 0076: a lease's name is under its network's own subdomain,
    // which a network with a pool always has -- never the instance's domain,
    // where a client's name could be a public one.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &common::sandboxes::Nothing,
        written: &atomos_modulekit::written::Written::default(),
    };
    let step = Step::new(
        atomos_modules::networks::ID,
        "serve something",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("network", "lan")
    .with("address", "192.168.10.1/24")
    .with("host", "gw")
    .with("instance", "office.example.com")
    .with("full_name", "gw.office.example.com")
    .with("served", "dhcp dns ntp")
    .with("pool", "192.168.10.100-192.168.10.200");
    let Err(error) = atomos_modules::networks::Networks.run(&step, &mut build) else {
        panic!("a pooled step with no domain in it should be refused");
    };
    assert!(
        error.to_string().contains("no domain in it"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_neighbour_without_its_card_s_field_is_refused_rather_than_named_for_anybody() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &common::sandboxes::Nothing,
        written: &atomos_modulekit::written::Written::default(),
    };
    // A neighbour as a step held one before its card was said: refused, as a
    // name bound to nothing would be a name anybody takes (decision 0076).
    let Err(error) = atomos_modules::networks::Networks.run(
        &Step::new(
            atomos_modules::networks::ID,
            "serve something",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("network", "lan")
        .with("address", "192.168.10.1/24")
        .with("host", "gw")
        .with("instance", "office.example.com")
        .with("full_name", "gw.office.example.com")
        .with("neighbours", "desk -"),
        &mut build,
    ) else {
        panic!("a neighbour without its card's field should be refused");
    };
    assert!(
        error
            .to_string()
            .contains("\"desk -\" is no neighbour as a step holds one"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_neighbour_of_no_name_or_no_address_is_refused_rather_than_answered() {
    // A record of Unbound's `local-data` is a name and an IPv4 address, as
    // the planner writes them: a neighbour of anything else, which only a
    // step it did not make holds, is refused by what it is not.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    for (neighbour, said) in [
        (
            "a..b 192.168.10.5 -",
            "\"a..b\" is no name to answer, which the planner does not produce: an empty label \
             at byte 2",
        ),
        (
            "desk 192.168.10.x -",
            "\"192.168.10.x\" is no IPv4 address to answer \"desk\" with",
        ),
    ] {
        let mut image = common::image();
        let mut build = Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &common::sandboxes::Nothing,
            written: &atomos_modulekit::written::Written::default(),
        };
        let Err(error) = atomos_modules::networks::Networks.run(
            &Step::new(
                atomos_modules::networks::ID,
                "serve something",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .with("network", "lan")
            .with("address", "192.168.10.1/24")
            .with("host", "gw")
            .with("instance", "office.example.com")
            .with("full_name", "gw.office.example.com")
            .with("served", "dns")
            .with("neighbours", neighbour),
            &mut build,
        ) else {
            panic!("{neighbour:?} should be refused");
        };
        assert!(
            atomos_error::said(&error).contains(said),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_served_network_without_a_fixed_address_is_refused_rather_than_served_at_none() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &common::sandboxes::Nothing,
        written: &atomos_modulekit::written::Written::default(),
    };
    // A network the machine serves is at the address its configuration
    // fixes; one handed out is no address a resolver or a pool is on.
    let Err(error) = atomos_modules::networks::Networks.run(
        &Step::new(
            atomos_modules::networks::ID,
            "serve something",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("network", "lan")
        .with("address", "dhcp")
        .with("host", "gw")
        .with("instance", "office.example.com")
        .with("full_name", "gw.office.example.com"),
        &mut build,
    ) else {
        panic!("a served network handed its address should be refused");
    };
    assert!(
        error
            .to_string()
            .contains("\"dhcp\" is no served network's address with its prefix length"),
        "{}",
        atomos_error::said(&error)
    );
}

/// Runs `step` through the networks module on an empty image and asserts it
/// is refused, `saying` what it lacks; `refusal` is the panic's word when it
/// is not.
fn refused_by_the_module(step: &atomos_modulekit::step::Step, refusal: &str, saying: &str) {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;

    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &common::sandboxes::Nothing,
        written: &atomos_modulekit::written::Written::default(),
    };
    let Err(error) = atomos_modules::networks::Networks.run(step, &mut build) else {
        panic!("{refusal}");
    };
    assert!(
        error.to_string().contains(saying),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::step::Step;

    refused_by_the_module(
        &Step::new(
            atomos_modules::networks::ID,
            "serve something",
            atomos_modulekit::limit::Limit::minutes(1),
        ),
        "a step with no network in it should be refused",
        "no network",
    );
    refused_by_the_module(
        &Step::new(
            atomos_modules::networks::ID,
            "serve something",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("network", "lan"),
        "a step with no address in it should be refused",
        "no address",
    );
    // And the backend's step without the one thing that decides what it writes.
    // A machine whose resolver file was picked by a default is a machine that
    // asks somewhere nobody chose (Q-053), so it is refused rather than guessed.
    refused_by_the_module(
        &Step::new(
            atomos_modules::networks::ID,
            "let NetworkManager own the interfaces",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("backend", "networkmanager"),
        "a backend step with no resolution in it should be refused",
        "resolution",
    );

    // Nor whether it dials, which decides what NetworkManager may open (Q-112).
    refused_by_the_module(
        &Step::new(
            atomos_modules::networks::ID,
            "let NetworkManager own the interfaces",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("backend", "networkmanager")
        .with("resolution", "whoever answers"),
        "a backend step that does not say whether it dials should be refused",
        "dialling",
    );

    // Nor whether a network is a WLAN, which decides whether its radios are
    // NetworkManager's at all (CIS 3.1.2).
    refused_by_the_module(
        &Step::new(
            atomos_modules::networks::ID,
            "let NetworkManager own the interfaces",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("backend", "networkmanager")
        .with("resolution", "whoever answers")
        .with("dials", "nothing"),
        "a backend step that does not say whether there is a WLAN should be refused",
        "wireless",
    );

    // Nor which networks keep their addresses while their cables are out:
    // left out, a served network's resolver could be gone after a cable was
    // pulled (measurement 0058).
    refused_by_the_module(
        &Step::new(
            atomos_modules::networks::ID,
            "let NetworkManager own the interfaces",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("backend", "networkmanager")
        .with("resolution", "whoever answers")
        .with("dials", "nothing")
        .with("wireless", "none"),
        "a backend step that does not say which addresses are written should be refused",
        "addresses written",
    );

    // Nor which store a resolver asked over TLS proves its name against:
    // left to a default, an organisation's authority the machine's people
    // trust could answer for it (Q-568).
    refused_by_the_module(
        &Step::new(
            atomos_modules::networks::ID,
            "ask upstream",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("upstream", "9.9.9.9")
        .with("tls", "dns.quad9.net"),
        "a step that asks over TLS and names no store should be refused",
        "no trust_store",
    );
}

#[test]
fn the_atomos_network_manager_s_step_and_an_unknown_backend_are_refused() {
    use atomos_modulekit::step::Step;

    // Requirement: decision 0338 item 2 and Q-053 -- the atomos Network
    // Manager's step without who answers the machine's questions about
    // names is refused, and so is a backend nothing knows. Technique: error
    // guessing, one input missing or unknown at a time. Oracle: the
    // refusal's words.
    refused_by_the_module(
        &Step::new(
            atomos_modules::networks::ID,
            "let the atomos Network Manager own the interfaces",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("backend", "atomos-network-manager"),
        "the atomos Network Manager's step with no resolution in it should be refused",
        "resolution",
    );
    refused_by_the_module(
        &Step::new(
            atomos_modules::networks::ID,
            "let something own the interfaces",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("backend", "systemd-networkd")
        .with("resolution", "this machine"),
        "a backend step of a backend nothing knows should be refused",
        "a step with no backend it knows in it",
    );
}

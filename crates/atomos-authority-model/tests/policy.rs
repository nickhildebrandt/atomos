// SPDX-License-Identifier: Apache-2.0

//! An actions' file held to polkit's DTD: every element and value it does
//! not define refused by its name, at build.

use atomos_authority_model::action::{Implicit, LONGEST_IDENTIFIER, Unknown, identifier};
use atomos_authority_model::policy::read;

/// `actions` inside a file's root element.
fn wrapped(actions: &str) -> String {
    format!("<policyconfig>{actions}</policyconfig>")
}

/// An action of `body`, `org.example.A`.
fn action(body: &str) -> String {
    wrapped(&format!(
        "<action id=\"org.example.A\"><description>d</description><message>m</message>{body}</action>"
    ))
}

fn refusal(text: &str) -> String {
    atomos_error::said(&read(text.as_bytes()).expect_err("refused"))
}

/// Each breaker of the reader's rules outside an action's body, and what
/// its refusal says.
fn file_breakers() -> Vec<(String, &'static str)> {
    vec![
        (
            "<busconfig/>".to_owned(),
            "its root element is \"busconfig\", where polkit's is policyconfig",
        ),
        (
            wrapped("<other/>"),
            "policyconfig holds \"other\", which polkit's DTD does not have there",
        ),
        (
            "<policyconfig x=\"1\"/>".to_owned(),
            "policyconfig has the attribute \"x\", which polkit's DTD does not have there",
        ),
        (
            wrapped("<vendor>a</vendor><vendor>b</vendor>"),
            "the file gives its vendor twice",
        ),
        (
            wrapped("<action><description>d</description><message>m</message></action>"),
            "an action's identifier \"\" is none: words of letters, digits, - and _ apart by dots",
        ),
        (
            wrapped("<action id=\"a..b\"/>"),
            "an action's identifier \"a..b\" is none: words of letters, digits, - and _ apart by dots",
        ),
        (
            wrapped("<action id=\"a.b\" other=\"1\"/>"),
            "action has the attribute \"other\", which polkit's DTD does not have there",
        ),
        (
            wrapped("<action id=\"a.b\"><message>m</message></action>"),
            "a.b has no description",
        ),
        (
            wrapped("<action id=\"a.b\"><description>d</description></action>"),
            "a.b has no message",
        ),
        (
            wrapped(
                "<action id=\"a.b\"><description xml:lang=\"de\">d</description><message>m</message></action>",
            ),
            "a.b has no description",
        ),
        (
            wrapped("<x:action xmlns:x=\"urn:x\" id=\"a.b\"/>"),
            "policyconfig holds \"action\", which polkit's DTD does not have there",
        ),
    ]
}

/// Each breaker of the reader's rules within an action, and what its
/// refusal says.
fn action_breakers() -> Vec<(String, &'static str)> {
    vec![
        (
            action("<foo/>"),
            "action holds \"foo\", which polkit's DTD does not have there",
        ),
        (
            action("<defaults/><defaults/>"),
            "org.example.A gives its defaults twice",
        ),
        (
            action("<defaults><allow_any>maybe</allow_any></defaults>"),
            "org.example.A's allow_any says \"maybe\": no implicit authorisation is called so: no, yes, auth_self, auth_self_keep, auth_admin and auth_admin_keep are",
        ),
        (
            action(
                "<defaults><allow_active>yes</allow_active><allow_active>no</allow_active></defaults>",
            ),
            "org.example.A gives its allow_active twice",
        ),
        (
            action("<defaults><allow_all>yes</allow_all></defaults>"),
            "defaults holds \"allow_all\", which polkit's DTD does not have there",
        ),
        (
            action("<defaults x=\"1\"/>"),
            "defaults has the attribute \"x\", which polkit's DTD does not have there",
        ),
        (
            action("<defaults><allow_any x=\"1\">no</allow_any></defaults>"),
            "defaults has the attribute \"x\", which polkit's DTD does not have there",
        ),
        (
            action("<annotate key=\"k\">1</annotate><annotate key=\"k\">2</annotate>"),
            "org.example.A gives its k twice",
        ),
        (
            action("<annotate key=\"k\" x=\"1\">1</annotate>"),
            "annotate has the attribute \"x\", which polkit's DTD does not have there",
        ),
        (
            action("<annotate key=\"org.freedesktop.policykit.imply\">a.b c..d</annotate>"),
            "org.example.A implies \"c..d\", which is no action's identifier",
        ),
        (
            action("<annotate key=\"org.freedesktop.policykit.owner\">unix-group:wheel</annotate>"),
            "org.example.A's owner \"unix-group:wheel\" is no unix-user:<name>",
        ),
        (
            action("<annotate key=\"org.freedesktop.policykit.owner\">unix-user:</annotate>"),
            "org.example.A's owner \"unix-user:\" is no unix-user:<name>",
        ),
        (
            action("<vendor>a</vendor><vendor>b</vendor>"),
            "org.example.A gives its vendor twice",
        ),
        (
            action("<icon_name x=\"1\">i</icon_name>"),
            "action has the attribute \"x\", which polkit's DTD does not have there",
        ),
        (
            action("<description>again</description>"),
            "org.example.A gives its description twice",
        ),
        (
            action("<message xml:lang=\"de\">a</message><message xml:lang=\"de\">b</message>"),
            "org.example.A gives its message twice",
        ),
        (
            action("<message x=\"1\">a</message>"),
            "message has the attribute \"x\", which polkit's DTD does not have there",
        ),
        (
            action("<description xml:lang=\"de\"><b/></description>"),
            "description holds \"b\", which polkit's DTD does not have there",
        ),
        (
            action("<x:vendor xmlns:x=\"urn:x\"/>"),
            "action holds \"vendor\", which polkit's DTD does not have there",
        ),
        (
            action("<defaults><x:allow_any xmlns:x=\"urn:x\">no</x:allow_any></defaults>"),
            "defaults holds \"allow_any\", which polkit's DTD does not have there",
        ),
    ]
}

/// Verifies: REQ-SEC-8. Every form the DTD does not define is refused with
/// what it is, so that a malformed file fails the build. Technique: one
/// breaker per rule of the reader, each beside a control that reads.
/// Oracle: polkit's DTD (`policyconfig.dtd`) and polkit(8).
#[test]
fn every_form_the_dtd_does_not_define_is_refused_by_its_name() {
    assert!(read(action("").as_bytes()).is_ok());
    let cases = [file_breakers(), action_breakers()].concat();
    for (text, expected) in &cases {
        assert_eq!(refusal(text), *expected, "{text}");
    }
    let twice = wrapped(
        "<action id=\"a.b\"><description>d</description><message>m</message></action>\
         <action id=\"a.b\"><description>d</description><message>m</message></action>",
    );
    assert_eq!(refusal(&twice), "a.b is declared twice");
    assert!(refusal("<policyconfig>").starts_with("it is no XML of polkit's actions: "));
    let other_type = "<!DOCTYPE busconfig PUBLIC \"a\" \"b\"><policyconfig/>";
    assert_eq!(
        refusal(other_type),
        "it is no XML of polkit's actions: the XML document, at line 1, column 1: the \
         document declares the document type `busconfig`, where `policyconfig` is read"
    );
}

/// An action's own vendor, icon and gettext domain stand before its
/// file's, and an attribute of XML's own namespace other than `xml:lang` on
/// a text is refused.
#[test]
fn an_action_s_own_vendor_and_domain_stand_before_its_file_s() {
    let text = "<policyconfig gettext-domain=\"file\"><vendor>F</vendor><icon_name>f</icon_name>\
                <action id=\"a.b\" gettext-domain=\"action\"><description>d</description>\
                <message gettext-domain=\"own\">m</message><vendor>A</vendor>\
                <vendor_url>u</vendor_url><icon_name>i</icon_name></action></policyconfig>";
    let declared = read(text.as_bytes()).expect("read");
    let declared_action = &declared[0].action;
    assert_eq!(declared_action.vendor, "A");
    assert_eq!(declared_action.vendor_url, "u");
    assert_eq!(declared_action.icon_name, "i");
    assert_eq!(declared_action.description.domain, "action");
    assert_eq!(declared_action.message.domain, "own");
    assert_eq!(declared[0].owners, Vec::<String>::new());
    let space = action("<message xml:space=\"preserve\">m2</message>");
    assert_eq!(
        refusal(&space),
        "message has the attribute \"space\", which polkit's DTD does not have there"
    );
}

#[test]
fn an_identifier_is_dotted_words_within_its_length() {
    for good in [
        "org.freedesktop.login1.chvt",
        "com.1password.1Password.authorizeSshAgent",
        "a",
        "a_b.c-d",
    ] {
        assert!(identifier(good), "{good}");
    }
    for bad in ["", ".a", "a.", "a..b", "a b", "a/b", "\u{e9}"] {
        assert!(!identifier(bad), "{bad:?}");
    }
    assert!(identifier(&"a".repeat(LONGEST_IDENTIFIER)));
    assert!(!identifier(&"a".repeat(LONGEST_IDENTIFIER + 1)));
}

#[test]
fn an_implicit_authorisation_is_read_from_its_word_and_says_whether_it_keeps() {
    for implicit in Implicit::ALL {
        assert_eq!(implicit.word().parse(), Ok(implicit));
    }
    assert_eq!(
        Implicit::ALL.map(Implicit::keeps),
        [false, false, false, true, false, true]
    );
    assert_eq!("Yes".parse::<Implicit>(), Err(Unknown));
}

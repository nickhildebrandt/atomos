// SPDX-License-Identifier: Apache-2.0

//! The server half driven by the client half and by requests of a test's
//! own, against the reference store and authority.

use atomos_cryptography::base64::encode_url;
use atomos_cryptography::jose::Signer as _;
use atomos_cryptography::mac;
use atomos_http::{Response, StatusLine};
use atomos_testkit::withheld::{part_said, secret, secret_number};
use jiff::{SignedDuration, Timestamp};
use proptest::prelude::{prop_assert, prop_assert_eq};

use super::{Server, Settings, Unsettled, Work};
use crate::attestation;
use crate::client::{Client, Exchange, Failure, Issued, Payload, Plan, Step};
use crate::harness::{Memory, Open, Software, inbound};
use crate::json;
use crate::jws::sign;
use crate::nonce::Nonce;
use crate::problem::{Kind, Problem};
use crate::renewal::{CertificateIdentifier, RenewalInformation, Window};
use crate::resource::{
    Account, Authorization, Challenge, ChallengeKind, Directory, Identifier, IdentifierKind, Meta,
    Order, Url,
};
use crate::status::{AccountStatus, AuthorizationStatus, ChallengeStatus, OrderStatus, Undrawn};

/// The base every resource lives below.
const BASE: &str = "https://ca.example/acme";

/// The chain a test's CA issues.
const CHAIN: &[u8] = b"-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";

/// The instant a test runs at.
fn now() -> Timestamp {
    "2026-12-25T12:00:00Z".parse().expect("an instant")
}

/// A request by `method` to `url`, with `body` where it is a POST's, as
/// the client writes one.
fn request(method: &str, url: Url, body: Option<Vec<u8>>) -> Exchange {
    Exchange::to(method, url, body).expect("an https URL")
}

/// A response as a test reads and changes it: its status, its head and its
/// body.
#[derive(Debug, Clone)]
struct Got {
    status: u16,
    head: Response,
    body: Vec<u8>,
}

impl Got {
    /// A response of `status`, the fields `fields` and `body`.
    fn new(status: u16, fields: &[(&str, &str)], body: &[u8]) -> Self {
        let head = fields.iter().fold(
            Response::new(StatusLine::new(status).expect("a status")),
            |head, (name, value)| head.with(name, value).expect("a field"),
        );
        Self {
            status,
            head,
            body: body.to_vec(),
        }
    }

    /// The value of its first field `name`.
    fn header(&self, name: &str) -> Option<&str> {
        self.head.fields().text(name)
    }

    /// The same, without its fields `name`.
    fn without(self, name: &str) -> Self {
        let head = self
            .head
            .fields()
            .iter()
            .filter(|field| !field.named(name))
            .fold(Response::new(self.head.line().clone()), |head, field| {
                head.with(field.name(), field.value()).expect("a field")
            });
        Self { head, ..self }
    }

    /// The step `client` takes after it, come now.
    fn to(&self, client: &mut Client<Software>) -> Result<Step, Failure> {
        client.receive(&self.head, &self.body, now())
    }
}

/// `request` answered by `server` at `at`, as the CA's HTTP server hands it
/// on and sends the answer back: its head read as a connection carries it.
fn answered(
    server: &Server,
    store: &mut Memory,
    authority: &dyn super::Authority,
    request: &Exchange,
    at: Timestamp,
) -> (Got, Option<Work>) {
    let read = inbound(&request.head).expect("a head that reads");
    let handled = server
        .handle(store, authority, &read, &request.body, at)
        .expect("an answer HTTP carries");
    let got = Got {
        status: handled.response.status(),
        head: handled.response,
        body: handled.body,
    };
    (got, handled.work)
}

/// `request` answered by `server` now, its work aside.
fn served(
    server: &Server,
    store: &mut Memory,
    authority: &dyn super::Authority,
    request: &Exchange,
) -> Got {
    answered(server, store, authority, request, now()).0
}

/// The settings of a test's server below `base`, of `meta`.
fn settings(base: &str, meta: Meta) -> Settings {
    Settings {
        base: Url::new(base),
        meta,
        order_lifetime: SignedDuration::from_hours(24),
        authorization_lifetime: SignedDuration::from_hours(48),
        nonce_lifetime: NONCE_LIFETIME,
        retry_after: 3,
    }
}

/// A test server's nonce key.
fn nonce_key() -> mac::Key {
    mac::Key::new(&atomos_secret::SecretBox::new(Box::new([9; 32]))).expect("a key")
}

/// A server of `meta`.
fn server(meta: Meta) -> Server {
    Server::new(settings(BASE, meta), nonce_key()).expect("a base")
}

/// How long a test server's nonce is good.
const NONCE_LIFETIME: SignedDuration = SignedDuration::from_mins(5);

/// A plan for `identifiers`, answered by `challenge`.
fn plan(identifiers: Vec<Identifier>, challenge: ChallengeKind) -> Plan {
    Plan {
        directory: Url::new(format!("{BASE}/directory")),
        identifiers,
        challenge,
        request: vec![0x30, 0x03, 0x02, 0x01, 0x00],
        contact: vec!["mailto:admin@example.org".to_owned()],
        terms_of_service_agreed: true,
        replaces: None,
        profile: None,
        pause: 1,
        patience: 5,
    }
}

fn dns(name: &str) -> Identifier {
    Identifier {
        kind: IdentifierKind::Dns,
        value: name.to_owned(),
    }
}

/// What a drive saw.
#[derive(Debug, Default)]
struct Seen {
    work: Vec<Work>,
    waits: Vec<u64>,
    answered: Vec<ChallengeKind>,
}

/// `client` driven against `server` until it is done or fails: each
/// challenge validated as `validate` says, each order issued, each answer
/// made with `payload`.
fn drive(
    server: &Server,
    store: &mut Memory,
    authority: &Open,
    client: &mut Client<Software>,
    validate: &dyn Fn(&super::Validation) -> Result<(), Problem>,
    payload: &dyn Fn() -> Payload,
) -> (Result<Issued, Failure>, Seen) {
    let mut seen = Seen::default();
    let mut step = client.start();
    for _ in 0..200 {
        step = match step {
            Ok(Step::Send(request)) => {
                let (got, work) = answered(server, store, authority, &request, now());
                if let Some(work) = work {
                    match &work {
                        Work::Validate(validation) => server
                            .settle_challenge(
                                store,
                                &validation.challenge,
                                validate(validation),
                                now(),
                            )
                            .expect("settled"),
                        Work::Issue(issuance) => server
                            .settle_order(store, &issuance.order, Ok(CHAIN.to_vec()))
                            .expect("issued"),
                    }
                    seen.work.push(work);
                }
                got.to(client)
            }
            Ok(Step::Wait(pause)) => {
                seen.waits.push(pause);
                client.resume()
            }
            Ok(Step::Answer(task)) => {
                seen.answered.push(task.kind);
                client.answer(payload())
            }
            Ok(Step::Done(issued)) => return (Ok(issued), seen),
            Err(failure) => return (Err(failure), seen),
        };
    }
    panic!("the drive did not end in 200 steps");
}

/// Verifies: REQ-ACME-15, REQ-ACME-11, REQ-ACME-12, REQ-ACME-13, REQ-ACME-6. Technique: scenario, state-transition. Oracle: specification.
#[test]
fn a_client_gets_a_certificate_for_two_names_from_the_server_by_http_01() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut client = Client::new(
        Software::new().expect("a key"),
        plan(
            vec![dns("example.org"), dns("*.example.org")],
            ChallengeKind::Http01,
        ),
    );
    let (issued, seen) = drive(
        &server,
        &mut store,
        &authority,
        &mut client,
        &|_| Ok(()),
        &|| Payload::Ready,
    );
    let issued = issued.expect("issued");
    assert_eq!(issued.chain, CHAIN);
    assert!(
        issued
            .account
            .as_str()
            .starts_with(&format!("{BASE}/account/"))
    );
    assert!(issued.order.as_str().starts_with(&format!("{BASE}/order/")));
    assert_eq!(
        seen.answered,
        [ChallengeKind::Http01, ChallengeKind::Http01]
    );
    let validations: Vec<_> = seen
        .work
        .iter()
        .filter_map(|work| match work {
            Work::Validate(validation) => Some(validation),
            Work::Issue(_) => None,
        })
        .collect();
    assert_eq!(validations.len(), 2);
    // The wildcard's authorization is for the base name (RFC 8555 section
    // 7.1.4).
    assert!(
        validations
            .iter()
            .all(|validation| validation.identifier == dns("example.org"))
    );
    for validation in &validations {
        assert!(
            validation
                .key_authorization
                .as_str()
                .ends_with(&format!(".{}", client_key_thumbprint(&store)))
        );
        assert_eq!(validation.attestation, None);
    }
    let Some(Work::Issue(issuance)) = seen.work.last() else {
        panic!("the last work is the issuance");
    };
    assert_eq!(issuance.request, [0x30, 0x03, 0x02, 0x01, 0x00]);
    assert_eq!(
        issuance.identifiers,
        [dns("example.org"), dns("*.example.org")]
    );
    assert_eq!(seen.waits, [1, 1, 3]);
    // Only the nonces spent are kept: one each POST of the drive.
    assert!(store.spent() > 0);
}

/// The thumbprint of the one account `store` holds.
fn client_key_thumbprint(store: &Memory) -> String {
    use super::Store as _;
    let name = drawn_names()
        .find(|name| store.account(name).is_some())
        .expect("an account");
    store
        .account(&name)
        .expect("the account")
        .key
        .thumbprint()
        .to_string()
}

/// Verifies: REQ-ACME-16, REQ-ACME-15, REQ-ACME-5. Technique: scenario. Oracle: specification.
#[test]
fn a_device_attests_by_device_attest_01_and_the_ca_is_handed_the_attestation() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let device = Identifier {
        kind: IdentifierKind::PermanentIdentifier,
        value: "urn:atomos:device:1".to_owned(),
    };
    let mut client = Client::new(
        Software::new().expect("a key"),
        plan(vec![device.clone()], ChallengeKind::DeviceAttest01),
    );
    let object = attestation::tests::device();
    let written = attestation::write(&object);
    let (issued, seen) = drive(
        &server,
        &mut store,
        &authority,
        &mut client,
        &|validation| {
            // The CA's check of the qualifying data stands in here: what
            // TPM2_Certify signed is the key authorization's digest.
            assert_eq!(validation.kind, ChallengeKind::DeviceAttest01);
            assert_eq!(validation.attestation, Some(attestation::tests::device()));
            Ok(())
        },
        &|| Payload::Attestation(written.clone()),
    );
    assert_eq!(issued.expect("issued").chain, CHAIN);
    assert_eq!(seen.answered, [ChallengeKind::DeviceAttest01]);
}

/// Verifies: REQ-ACME-12, REQ-ACME-11, REQ-ACME-15. Technique: state-transition, scenario. Oracle: specification.
#[test]
fn a_failed_validation_makes_the_authorization_and_the_order_invalid() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut client = Client::new(
        Software::new().expect("a key"),
        plan(vec![dns("example.org")], ChallengeKind::Dns01),
    );
    let (issued, _) = drive(
        &server,
        &mut store,
        &authority,
        &mut client,
        &|_| Err(Problem::new(Kind::Dns, "no TXT record")),
        &|| Payload::Ready,
    );
    match issued {
        Err(Failure::Failed {
            what,
            status,
            problem,
        }) => {
            assert_eq!((what, status), ("authorization", "invalid"));
            assert_eq!(problem.map(|problem| problem.kind), Some(Kind::Dns));
        }
        other => panic!("{other:?}"),
    }
}

/// Verifies: REQ-ACME-15. Technique: boundary. Oracle: specification.
#[test]
fn a_challenge_never_settled_ends_the_client_at_its_patience() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut client = Client::new(
        Software::new().expect("a key"),
        plan(vec![dns("example.org")], ChallengeKind::TlsAlpn01),
    );
    let mut step = client.start().expect("the directory");
    let mut waits = 0;
    let failure = loop {
        let next = match step {
            Step::Send(request) => {
                served(&server, &mut store, &authority, &request).to(&mut client)
            }
            Step::Wait(_) => {
                waits += 1;
                client.resume()
            }
            Step::Answer(_) => client.answer(Payload::Ready),
            Step::Done(_) => panic!("never settled, never issued"),
        };
        match next {
            Ok(next) => step = next,
            Err(failure) => break failure,
        }
    };
    assert!(
        matches!(failure, Failure::Impatient("an authorization")),
        "{failure:?}"
    );
    assert_eq!(waits, 5);
}

/// A test's own requester: a key, its account once made, and the server.
struct Requester<'a> {
    server: &'a Server,
    store: &'a mut Memory,
    authority: &'a dyn super::Authority,
    key: Software,
    account: Option<Url>,
}

impl Requester<'_> {
    /// A fresh nonce, as `newNonce` hands it out.
    fn nonce(&mut self) -> Nonce {
        self.nonce_at(now())
    }

    /// A fresh nonce, as `newNonce` hands it out at `at`.
    fn nonce_at(&mut self, at: Timestamp) -> Nonce {
        let asked = request("HEAD", Url::new(format!("{BASE}/new-nonce")), None);
        let (response, _) = answered(self.server, self.store, self.authority, &asked, at);
        Nonce::read(response.header("Replay-Nonce").expect("a nonce")).expect("base64url")
    }

    fn send(&mut self, request: &Exchange) -> Got {
        served(self.server, self.store, self.authority, request)
    }

    /// `payload` signed with a fresh nonce for `url` and sent there.
    fn post(&mut self, url: &str, payload: Option<&[u8]>) -> Got {
        let nonce = self.nonce();
        let url = Url::new(url);
        let jws = sign(&self.key, self.account.as_ref(), &nonce, &url, payload).expect("signed");
        self.send(&request("POST", url, Some(json::write(&jws))))
    }

    /// The account made, its URL kept.
    fn register(&mut self) -> Got {
        let response = self.post(
            &format!("{BASE}/new-account"),
            Some(br#"{"termsOfServiceAgreed": true}"#),
        );
        self.account = response.header("Location").map(Url::new);
        response
    }

    /// An order for `example.org`.
    fn order(&mut self) -> (Url, Order) {
        let response = self.post(
            &format!("{BASE}/new-order"),
            Some(br#"{"identifiers": [{"type": "dns", "value": "example.org"}]}"#),
        );
        assert_eq!(response.status, 201);
        let order: Order = json::read_bytes("an order", &response.body).expect("an order");
        (
            Url::new(response.header("Location").expect("its URL")),
            order,
        )
    }
}

fn problem_of(response: &Got) -> Problem {
    assert_eq!(
        response.header("Content-Type"),
        Some("application/problem+json")
    );
    let problem = Problem::read(&response.body).expect("a problem");
    assert_eq!(problem.http_status(), response.status);
    problem
}

/// Verifies: REQ-ACME-6. Technique: state-transition. Oracle: specification.
#[test]
fn a_nonce_is_taken_once_and_a_request_sent_again_is_refused_with_bad_nonce() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut requester = Requester {
        server: &server,
        store: &mut store,
        authority: &authority,
        key: Software::new().expect("a key"),
        account: None,
    };
    let nonce = requester.nonce();
    let url = Url::new(format!("{BASE}/new-account"));
    let jws = sign(&requester.key, None, &nonce, &url, Some(b"{}")).expect("signed");
    let sent = request("POST", url, Some(json::write(&jws)));
    let first = requester.send(&sent);
    assert_eq!(first.status, 201);
    let again = requester.send(&sent);
    let problem = problem_of(&again);
    assert_eq!((again.status, problem.kind), (400, Kind::BadNonce));
    // The refusal carries a fresh nonce to sign again with (RFC 8555
    // section 6.5).
    assert!(again.header("Replay-Nonce").and_then(Nonce::read).is_some());
    let forged = sign(
        &requester.key,
        None,
        &Nonce::new(b"never handed out"),
        &Url::new(format!("{BASE}/new-account")),
        Some(b"{}"),
    )
    .expect("signed");
    let refused = requester.send(&request(
        "POST",
        Url::new(format!("{BASE}/new-account")),
        Some(json::write(&forged)),
    ));
    assert_eq!(problem_of(&refused).kind, Kind::BadNonce);
}

/// Verifies: REQ-ACME-15, REQ-ACME-6. Technique: fault-injection. Oracle: specification.
#[test]
fn a_client_refused_with_bad_nonce_signs_again_with_the_refusal_s_nonce() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut client = Client::new(
        Software::new().expect("a key"),
        plan(vec![dns("example.org")], ChallengeKind::Http01),
    );
    let Ok(Step::Send(directory)) = client.start() else {
        panic!("the directory first")
    };
    let response = served(&server, &mut store, &authority, &directory);
    // The directory's response carries no nonce: one is asked for.
    assert_eq!(response.header("Replay-Nonce"), None);
    let Ok(Step::Send(asked)) = response.to(&mut client) else {
        panic!("a nonce next")
    };
    assert_eq!(
        (asked.head.method(), asked.url.as_str()),
        ("HEAD", format!("{BASE}/new-nonce").as_str())
    );
    let response = served(&server, &mut store, &authority, &asked);
    let Ok(Step::Send(account)) = response.to(&mut client) else {
        panic!("the account next")
    };
    // The request arrives after its nonce ran out.
    let late = now() + NONCE_LIFETIME;
    let refused = answered(&server, &mut store, &authority, &account, late).0;
    assert_eq!(problem_of(&refused).kind, Kind::BadNonce);
    let Ok(Step::Send(again)) = refused.to(&mut client) else {
        panic!("signed again")
    };
    assert_eq!(again.url, account.url);
    assert_ne!(again.body, account.body);
    assert_eq!(
        answered(&server, &mut store, &authority, &again, late)
            .0
            .status,
        201
    );
}

/// Verifies: REQ-ACME-8, REQ-ACME-10. Technique: partition, state-transition. Oracle: specification.
#[test]
fn a_request_by_kid_for_another_account_is_refused() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let (first, order) = {
        let mut a = Requester {
            server: &server,
            store: &mut store,
            authority: &authority,
            key: Software::new().expect("a key"),
            account: None,
        };
        assert_eq!(a.register().status, 201);
        let (order, _) = a.order();
        (a.account.clone().expect("an account"), order)
    };
    let mut b = Requester {
        server: &server,
        store: &mut store,
        authority: &authority,
        key: Software::new().expect("a key"),
        account: None,
    };
    assert_eq!(b.register().status, 201);
    // b signs with its key and names a's account: the signature is not a's.
    let own = b.account.replace(first.clone());
    let refused = b.post(first.as_str(), None);
    assert_eq!(problem_of(&refused).kind, Kind::Malformed);
    assert_eq!(
        problem_of(&refused).detail,
        "the signature does not verify with the account's key"
    );
    // b, as itself, asks for a's order and a's account.
    b.account = own;
    let refused = b.post(order.as_str(), None);
    assert_eq!(
        (refused.status, problem_of(&refused).kind),
        (403, Kind::Unauthorized)
    );
    let refused = b.post(first.as_str(), None);
    assert_eq!(
        problem_of(&refused).detail,
        "an account reads and changes itself alone"
    );
    b.account = Some(Url::new(format!("{BASE}/account/nobody")));
    assert_eq!(
        problem_of(&b.post(order.as_str(), None)).kind,
        Kind::AccountDoesNotExist
    );
    b.account = Some(Url::new("https://elsewhere.example/account/1"));
    assert_eq!(
        problem_of(&b.post(order.as_str(), None)).kind,
        Kind::AccountDoesNotExist
    );
}

/// Verifies: REQ-ACME-14, REQ-ACME-11. Technique: state-transition. Oracle: specification.
#[test]
fn an_order_finalised_before_its_authorizations_are_valid_is_refused() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut a = Requester {
        server: &server,
        store: &mut store,
        authority: &authority,
        key: Software::new().expect("a key"),
        account: None,
    };
    a.register();
    let (_, order) = a.order();
    assert_eq!(order.status, OrderStatus::Pending);
    let refused = a.post(order.finalize.as_str(), Some(br#"{"csr": "MAA"}"#));
    let problem = problem_of(&refused);
    assert_eq!((refused.status, problem.kind), (403, Kind::OrderNotReady));
    assert_eq!(problem.detail, "the order is pending, not ready");
}

/// Verifies: REQ-ACME-7, REQ-ACME-8. Technique: partition. Oracle: specification.
#[test]
fn a_request_signed_for_another_url_or_by_the_wrong_signatory_is_refused() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut a = Requester {
        server: &server,
        store: &mut store,
        authority: &authority,
        key: Software::new().expect("a key"),
        account: None,
    };
    let nonce = a.nonce();
    let jws = sign(
        &a.key,
        None,
        &nonce,
        &Url::new(format!("{BASE}/new-order")),
        Some(b"{}"),
    )
    .expect("signed");
    let refused = a.send(&request(
        "POST",
        Url::new(format!("{BASE}/new-account")),
        Some(json::write(&jws)),
    ));
    assert_eq!(
        (refused.status, problem_of(&refused).kind),
        (403, Kind::Unauthorized)
    );
    // An order signed by the key itself.
    let refused = a.post(&format!("{BASE}/new-order"), Some(b"{}"));
    assert_eq!(
        problem_of(&refused).detail,
        "a request of an account names it by its URL, `kid`"
    );
    a.register();
    // A new account signed by an account's URL.
    let refused = a.post(&format!("{BASE}/new-account"), Some(b"{}"));
    assert_eq!(
        problem_of(&refused).detail,
        "a new account is signed by its key itself, `jwk`"
    );
    let refused = a.send(&request(
        "POST",
        Url::new(format!("{BASE}/new-order")),
        Some(b"not JSON".to_vec()),
    ));
    assert_eq!(problem_of(&refused).kind, Kind::Malformed);
}

/// Verifies: REQ-ACME-10. Technique: partition, state-transition. Oracle: specification.
#[test]
fn an_account_is_found_by_its_key_changed_and_deactivated() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut a = Requester {
        server: &server,
        store: &mut store,
        authority: &authority,
        key: Software::new().expect("a key"),
        account: None,
    };
    let missing = a.post(
        &format!("{BASE}/new-account"),
        Some(br#"{"onlyReturnExisting": true}"#),
    );
    assert_eq!(problem_of(&missing).kind, Kind::AccountDoesNotExist);
    let made = a.register();
    assert_eq!(made.status, 201);
    let made_at = made.header("Location").map(str::to_owned);
    a.account = None;
    let found = a.post(
        &format!("{BASE}/new-account"),
        Some(br#"{"onlyReturnExisting": true}"#),
    );
    assert_eq!(
        (found.status, found.header("Location").map(str::to_owned)),
        (200, made_at.clone())
    );
    a.account = made_at.map(Url::new);
    let url = a.account.clone().expect("an account");
    let read = a.post(url.as_str(), None);
    let account: Account = json::read_bytes("an account", &read.body).expect("an account");
    assert_eq!(
        (account.status, account.terms_of_service_agreed),
        (AccountStatus::Valid, Some(true))
    );
    let changed = a.post(
        url.as_str(),
        Some(br#"{"contact": ["mailto:b@example.org"]}"#),
    );
    let account: Account = json::read_bytes("an account", &changed.body).expect("an account");
    assert_eq!(account.contact, ["mailto:b@example.org"]);
    let refused = a.post(url.as_str(), Some(br#"{"contact": ["tel:+1"]}"#));
    assert_eq!(problem_of(&refused).kind, Kind::UnsupportedContact);
    let refused = a.post(url.as_str(), Some(br#"{"status": "revoked"}"#));
    assert_eq!(
        problem_of(&refused).detail,
        "an account's state is changed only to deactivated"
    );
    let refused = a.post(url.as_str(), Some(br#"{"status": 7}"#));
    assert_eq!(problem_of(&refused).kind, Kind::Malformed);
    let ended = a.post(url.as_str(), Some(br#"{"status": "deactivated"}"#));
    let account: Account = json::read_bytes("an account", &ended.body).expect("an account");
    assert_eq!(account.status, AccountStatus::Deactivated);
    // A deactivated account is answered 401 (RFC 8555 section 7.3.6),
    // asked by its URL or found again by its key.
    let refused = a.post(&format!("{BASE}/new-order"), Some(b"{}"));
    assert_eq!(
        (refused.status, problem_of(&refused).detail.as_str()),
        (401, "the account is deactivated")
    );
    a.account = None;
    let refused = a.post(&format!("{BASE}/new-account"), Some(b"{}"));
    assert_eq!(
        (refused.status, problem_of(&refused).kind),
        (401, Kind::Unauthorized)
    );
}

/// Verifies: REQ-ACME-10, REQ-ACME-18. Technique: decision-table. Oracle: specification.
#[test]
fn an_account_is_made_only_as_the_directory_s_terms_and_binding_say() {
    let meta = Meta {
        terms_of_service: Some(Url::new("https://ca.example/terms")),
        external_account_required: true,
        ..Meta::default()
    };
    let server = server(meta);
    let mut store = Memory::default();
    let secret = mac::Key::new(&atomos_secret::SecretBox::new(Box::new([5; 32]))).expect("a key");
    let authority = Open {
        bindings: [("cluster".to_owned(), secret)].into(),
        ..Open::default()
    };
    let mut a = Requester {
        server: &server,
        store: &mut store,
        authority: &authority,
        key: Software::new().expect("a key"),
        account: None,
    };
    let refused = a.post(
        &format!("{BASE}/new-account"),
        Some(br#"{"termsOfServiceAgreed": true}"#),
    );
    assert_eq!(
        (refused.status, problem_of(&refused).kind),
        (403, Kind::ExternalAccountRequired)
    );
    let url = Url::new(format!("{BASE}/new-account"));
    let key = authority.bindings.get("cluster").expect("the key");
    let binding = crate::binding::bind("cluster", key, a.key.key(), &url).expect("bound");
    let unagreed = json::write(&crate::resource::NewAccount {
        external_account_binding: Some(binding.clone()),
        ..crate::resource::NewAccount::default()
    });
    let refused = a.post(url.as_str(), Some(&unagreed));
    assert_eq!(
        problem_of(&refused).detail,
        "the account does not agree to the terms of service"
    );
    let bound = json::write(&crate::resource::NewAccount {
        terms_of_service_agreed: Some(true),
        external_account_binding: Some(binding),
        ..crate::resource::NewAccount::default()
    });
    assert_eq!(a.post(url.as_str(), Some(&bound)).status, 201);
    // A device's client carries no code: against a CA that asks for a
    // binding it makes no account (Q-484).
    let mut client = Client::new(
        Software::new().expect("a key"),
        plan(vec![dns("example.org")], ChallengeKind::Http01),
    );
    let (refused, _) = drive(
        &server,
        a.store,
        &authority,
        &mut client,
        &|_| Ok(()),
        &|| Payload::Ready,
    );
    match refused {
        Err(Failure::Refused { during, problem }) => {
            assert_eq!(
                (during, problem.kind),
                ("the account", Kind::ExternalAccountRequired)
            );
        }
        other => panic!("{other:?}"),
    }
}

/// Verifies: REQ-ACME-12, REQ-ACME-11, REQ-ACME-13. Technique: state-transition. Oracle: specification.
#[test]
fn a_deactivated_authorization_makes_its_order_invalid_and_answers_no_more() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut a = Requester {
        server: &server,
        store: &mut store,
        authority: &authority,
        key: Software::new().expect("a key"),
        account: None,
    };
    a.register();
    let (order_url, order) = a.order();
    let authorization_url = order.authorizations.first().expect("one").clone();
    let read = a.post(authorization_url.as_str(), None);
    let authorization: Authorization =
        json::read_bytes("an authorization", &read.body).expect("read");
    assert_eq!(authorization.status, AuthorizationStatus::Pending);
    assert_eq!(authorization.challenges.len(), 3);
    let challenge = authorization
        .challenges
        .first()
        .expect("a challenge")
        .clone();
    let fetched = a.post(challenge.url.as_str(), None);
    let up = format!("<{authorization_url}>;rel=\"up\"");
    assert!(
        fetched
            .head
            .fields()
            .all("Link")
            .any(|value| value == up.as_bytes())
    );
    let refused = a.post(authorization_url.as_str(), Some(br#"{"status": "valid"}"#));
    assert_eq!(
        problem_of(&refused).detail,
        "an authorization's state is changed only to deactivated"
    );
    let ended = a.post(
        authorization_url.as_str(),
        Some(br#"{"status": "deactivated"}"#),
    );
    let authorization: Authorization =
        json::read_bytes("an authorization", &ended.body).expect("read");
    assert_eq!(authorization.status, AuthorizationStatus::Deactivated);
    let again = a.post(
        authorization_url.as_str(),
        Some(br#"{"status": "deactivated"}"#),
    );
    assert_eq!(
        problem_of(&again).detail,
        "no transition from `deactivated` by deactivation"
    );
    let answered = a.post(challenge.url.as_str(), Some(b"{}"));
    assert_eq!(
        problem_of(&answered).detail,
        "the authorization is deactivated"
    );
    let order: Order =
        json::read_bytes("an order", &a.post(order_url.as_str(), None).body).expect("an order");
    assert_eq!(order.status, OrderStatus::Invalid);
    assert!(order.error.is_some());
}

/// Verifies: REQ-ACME-13, REQ-ACME-16. Technique: partition, state-transition. Oracle: specification.
#[test]
fn a_challenge_is_answered_once_and_an_attestation_that_is_none_is_refused() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut a = Requester {
        server: &server,
        store: &mut store,
        authority: &authority,
        key: Software::new().expect("a key"),
        account: None,
    };
    a.register();
    let response = a.post(&format!("{BASE}/new-order"), Some(br#"{"identifiers": [{"type": "permanent-identifier", "value": "d1"}, {"type": "dns", "value": "example.org"}]}"#));
    let order: Order = json::read_bytes("an order", &response.body).expect("an order");
    let challenge_of = |a: &mut Requester<'_>, index: usize| {
        let url = order
            .authorizations
            .get(index)
            .expect("an authorization")
            .clone();
        let authorization: Authorization =
            json::read_bytes("an authorization", &a.post(url.as_str(), None).body).expect("read");
        authorization
            .challenges
            .first()
            .expect("a challenge")
            .url
            .clone()
    };
    let device = challenge_of(&mut a, 0);
    let problem = problem_of(&a.post(device.as_str(), Some(br#"{"attObj": "="}"#)));
    assert_eq!(
        (problem.kind, problem.detail.as_str()),
        (Kind::Malformed, "the attestation object is not base64url")
    );
    let problem = problem_of(&a.post(device.as_str(), Some(b"{}")));
    assert_eq!(problem.kind, Kind::Malformed);
    assert!(
        problem
            .detail
            .starts_with("an attestation, at line 1, column "),
        "{}",
        problem.detail
    );
    let web = challenge_of(&mut a, 1);
    let refused = a.post(web.as_str(), Some(b"[]"));
    assert_eq!(problem_of(&refused).kind, Kind::Malformed);
    let answered = a.post(web.as_str(), Some(b"{}"));
    assert_eq!(answered.status, 200);
    let again = a.post(web.as_str(), Some(b"{}"));
    assert_eq!(
        problem_of(&again).detail,
        "no transition from `processing` by an answer"
    );
}

/// Verifies: REQ-ACME-23, REQ-ACME-12. Technique: state-transition. Oracle: specification.
///
/// An answer whose attestation object fails -- CBOR's empty array, no
/// attestation object -- is refused with `badAttestationStatement`, and
/// the challenge is invalid, the problem kept on it
/// (draft-ietf-acme-device-attest-10 section 5); its authorization is
/// invalid with it (RFC 8555 section 7.1.6), and so its order; a device's
/// own attestation sent after it is refused, the challenge still invalid.
#[test]
fn an_attestation_that_fails_makes_its_challenge_invalid_and_answered_no_more() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut a = Requester {
        server: &server,
        store: &mut store,
        authority: &authority,
        key: Software::new().expect("a key"),
        account: None,
    };
    a.register();
    let response = a.post(
        &format!("{BASE}/new-order"),
        Some(br#"{"identifiers": [{"type": "permanent-identifier", "value": "d1"}]}"#),
    );
    assert_eq!(response.status, 201);
    let order_url = Url::new(response.header("Location").expect("its URL"));
    let order: Order = json::read_bytes("an order", &response.body).expect("an order");
    let authorization_url = order.authorizations.first().expect("one").clone();
    let fetched = |a: &mut Requester<'_>| -> (Challenge, Authorization, Order) {
        let read = a.post(authorization_url.as_str(), None);
        let authorization: Authorization =
            json::read_bytes("an authorization", &read.body).expect("read");
        let url = authorization
            .challenges
            .iter()
            .find(|challenge| challenge.kind == ChallengeKind::DeviceAttest01)
            .expect("a device-attest-01 challenge")
            .url
            .clone();
        let read = a.post(url.as_str(), None);
        let challenge: Challenge = json::read_bytes("a challenge", &read.body).expect("read");
        let read = a.post(order_url.as_str(), None);
        let order: Order = json::read_bytes("an order", &read.body).expect("read");
        (challenge, authorization, order)
    };
    let (challenge, ..) = fetched(&mut a);
    assert_eq!(challenge.status, ChallengeStatus::Pending);
    let refused = problem_of(&a.post(challenge.url.as_str(), Some(br#"{"attObj": "gA"}"#)));
    assert_eq!(
        (&refused.kind, refused.detail.as_str()),
        (
            &Kind::BadAttestationStatement,
            "`the attestation object` is not of its type"
        )
    );
    let (challenge, authorization, order) = fetched(&mut a);
    assert_eq!(challenge.status, ChallengeStatus::Invalid);
    assert_eq!(
        challenge.error.map(|kept| (kept.kind, kept.detail)),
        Some((refused.kind, refused.detail))
    );
    assert_eq!(authorization.status, AuthorizationStatus::Invalid);
    assert_eq!(order.status, OrderStatus::Invalid);
    let object = attestation::write(&attestation::tests::device());
    let written = atomos_cryptography::base64::encode_url(&object);
    let answer = format!(r#"{{"attObj": "{written}"}}"#);
    let again = problem_of(&a.post(challenge.url.as_str(), Some(answer.as_bytes())));
    assert_eq!(
        (again.kind, again.detail.as_str()),
        (Kind::Malformed, "the authorization is invalid")
    );
    let (challenge, ..) = fetched(&mut a);
    assert_eq!(challenge.status, ChallengeStatus::Invalid);
}

/// Verifies: REQ-ACME-13, REQ-ACME-11. Technique: state-transition, boundary. Oracle: specification.
#[test]
fn settlements_follow_the_diagrams_and_an_order_runs_out() {
    use super::Store as _;
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut a = Requester {
        server: &server,
        store: &mut store,
        authority: &authority,
        key: Software::new().expect("a key"),
        account: None,
    };
    a.register();
    let (order_url, _) = a.order();
    let order_name = order_url
        .as_str()
        .rsplit('/')
        .next()
        .expect("a name")
        .to_owned();
    assert_eq!(
        server.settle_challenge(a.store, "nothing", Ok(()), now()),
        Err(Unsettled::Unknown("challenge"))
    );
    assert_eq!(
        server.settle_order(a.store, "nothing", Ok(Vec::new())),
        Err(Unsettled::Unknown("order"))
    );
    assert_eq!(
        server.settle_order(a.store, &order_name, Ok(Vec::new())),
        Err(Unsettled::Undrawn(Undrawn {
            from: "pending",
            event: "an issuance"
        }))
    );
    let challenge = (1_u128..100)
        .map(|counter| atomos_cryptography::base64::encode_url(&counter.to_be_bytes()))
        .find(|name| a.store.challenge(name).is_some())
        .expect("a challenge");
    assert_eq!(
        server.settle_challenge(a.store, &challenge, Ok(()), now()),
        Err(Unsettled::Undrawn(Undrawn {
            from: "pending",
            event: "a validation"
        }))
    );
    // A day and a second later the order has run out.
    let later = now()
        .checked_add(SignedDuration::from_secs(86_401))
        .expect("later");
    // A nonce of that moment: one handed out a day before has run out.
    let nonce = a.nonce_at(later);
    let jws = sign(&a.key, a.account.as_ref(), &nonce, &order_url, None).expect("signed");
    let response = answered(
        &server,
        a.store,
        &authority,
        &request("POST", order_url, Some(json::write(&jws))),
        later,
    )
    .0;
    let order: Order = json::read_bytes("an order", &response.body).expect("an order");
    assert_eq!(order.status, OrderStatus::Invalid);
    assert_eq!(
        a.store.challenge(&challenge).map(|record| record.status),
        Some(ChallengeStatus::Pending)
    );
}

/// Verifies: REQ-ACME-11, REQ-ACME-20. Technique: partition. Oracle: specification.
#[test]
fn an_order_names_only_what_the_directory_and_the_authority_admit() {
    let meta = Meta {
        profiles: [("tlsserver".to_owned(), "the default".to_owned())].into(),
        ..Meta::default()
    };
    let server = server(meta);
    let mut store = Memory::default();
    let authority = Open::default();
    let mut a = Requester {
        server: &server,
        store: &mut store,
        authority: &authority,
        key: Software::new().expect("a key"),
        account: None,
    };
    a.register();
    let url = format!("{BASE}/new-order");
    for (payload, kind, detail) in [
        (
            &br#"{"identifiers": []}"#[..],
            Kind::Malformed,
            "an order names at least one identifier",
        ),
        (
            br#"{"identifiers": [{"type": "dns", "value": "a.example"}], "profile": "shortlived"}"#,
            Kind::Malformed,
            "the profile asked for is none the directory offers",
        ),
        (
            br#"{"identifiers": [{"type": "dns", "value": "a.example"}], "replaces": "nothing"}"#,
            Kind::Malformed,
            "a certificate's identifier is two parts of base64url, neither empty, joined by a full stop (RFC 9773 section 4.1)",
        ),
        (
            br#"{"identifiers": [{"type": "hardware-module", "value": "x"}]}"#,
            Kind::UnsupportedIdentifier,
            "no certificate names an identifier of this type here",
        ),
        // A type no registry names is an identifier the CA does not issue
        // for, not a malformed request (RFC 8555 section 7.4).
        (
            br#"{"identifiers": [{"type": "email", "value": "x"}]}"#,
            Kind::UnsupportedIdentifier,
            "an identifier's type is none of the registry's",
        ),
    ] {
        let problem = problem_of(&a.post(&url, Some(payload)));
        assert_eq!((problem.kind, problem.detail.as_str()), (kind, detail));
    }
    let placed = a.post(&url, Some(br#"{"identifiers": [{"type": "ip", "value": "192.0.2.1"}], "profile": "tlsserver", "replaces": "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"}"#));
    let order: Order = json::read_bytes("an order", &placed.body).expect("an order");
    assert_eq!(order.profile.as_deref(), Some("tlsserver"));
    assert_eq!(
        order.replaces.as_deref(),
        Some("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE")
    );
    let directory: Directory = json::read_bytes(
        "a directory",
        &a.send(&request("GET", Url::new(format!("{BASE}/directory")), None))
            .body,
    )
    .expect("a directory");
    assert_eq!(directory, server.directory());
    assert_eq!(
        directory.renewal_info,
        Some(Url::new(format!("{BASE}/renewal-info")))
    );
}

/// Verifies: REQ-ACME-17, REQ-ACME-20, REQ-ACME-6. Technique: partition. Oracle: specification.
#[test]
fn renewal_information_nonces_and_methods_are_answered_as_the_rfcs_say() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let identifier =
        CertificateIdentifier::read("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE").expect("an identifier");
    let information = RenewalInformation {
        suggested_window: Window::new(
            now(),
            now()
                .checked_add(SignedDuration::from_hours(24))
                .expect("later"),
        )
        .expect("a window"),
        explanation_url: None,
    };
    let authority = Open {
        renewals: [(identifier.clone(), information.clone())].into(),
        ..Open::default()
    };
    let get = |store: &mut Memory, method: &str, url: String| {
        served(
            &server,
            store,
            &authority,
            &request(method, Url::new(url), None),
        )
    };
    let answered = get(
        &mut store,
        "GET",
        identifier
            .url(&Url::new(format!("{BASE}/renewal-info")))
            .to_string(),
    );
    assert_eq!(
        (answered.status, answered.header("Retry-After")),
        (200, Some("3"))
    );
    assert_eq!(RenewalInformation::read(&answered.body), Ok(information));
    let unknown = get(&mut store, "GET", format!("{BASE}/renewal-info/AQ.AQ"));
    assert_eq!(unknown.status, 404);
    let malformed = get(&mut store, "GET", format!("{BASE}/renewal-info/x"));
    assert_eq!(
        (malformed.status, problem_of(&malformed).kind),
        (400, Kind::Malformed)
    );
    let head = get(&mut store, "HEAD", format!("{BASE}/new-nonce"));
    assert_eq!(
        (head.status, head.header("Cache-Control")),
        (200, Some("no-store"))
    );
    assert!(head.header("Replay-Nonce").and_then(Nonce::read).is_some());
    assert_eq!(
        get(&mut store, "GET", format!("{BASE}/new-nonce")).status,
        204
    );
    assert_eq!(
        head.header("Link"),
        Some(format!("<{BASE}/directory>;rel=\"index\"").as_str())
    );
    for (method, path, status) in [
        ("GET", "new-order", 405),
        ("POST", "directory", 405),
        ("HEAD", "directory", 405),
        ("GET", "nowhere", 404),
        ("GET", "order/", 404),
        ("GET", "order/a/b", 404),
        ("GET", "order//finalize", 404),
    ] {
        let response = get(&mut store, method, format!("{BASE}/{path}"));
        assert_eq!(response.status, status, "{path}");
        // Every refusal is a problem document, a HEAD's too: the body is
        // the answer's, which the HTTP server leaves unsent after a HEAD.
        assert_eq!(
            problem_of(&response).http_status(),
            status,
            "{method} {path}"
        );
        // A 405 says what is allowed (RFC 9110 section 15.5.6).
        let allowed = match path {
            "new-order" => Some("POST"),
            "directory" => Some("GET"),
            _ => None,
        };
        assert_eq!(response.header("Allow"), allowed, "{path}");
        // A GET draws no nonce, a request to newNonce aside (RFC 8555
        // section 6.5).
        assert_eq!(response.header("Replay-Nonce").is_some(), method == "POST");
    }
    assert_eq!(
        get(
            &mut store,
            "GET",
            "https://elsewhere.example/directory".to_owned()
        )
        .status,
        404
    );
    assert_eq!(
        get(&mut store, "GET", format!("{BASE}directory")).status,
        404
    );
}

/// Verifies: REQ-ACME-15. Technique: partition, fault-injection. Oracle: specification.
#[test]
fn a_client_stops_at_an_answer_it_cannot_read_or_a_call_out_of_turn() {
    let mut client = Client::new(
        Software::new().expect("a key"),
        plan(vec![dns("example.org")], ChallengeKind::Http01),
    );
    assert!(matches!(
        Got::new(200, &[], b"").to(&mut client),
        Err(Failure::OutOfTurn("a response"))
    ));
    assert!(matches!(
        client.answer(Payload::Ready),
        Err(Failure::OutOfTurn("an answer"))
    ));
    assert!(matches!(
        client.resume(),
        Err(Failure::OutOfTurn("a resumption"))
    ));
    let _ = client.start();
    let gateway = Got::new(502, &[], b"<html>")
        .to(&mut client)
        .expect_err("refused");
    match gateway {
        Failure::Refused { during, problem } => {
            assert_eq!(during, "the directory");
            assert_eq!(
                (problem.kind, problem.status),
                (Kind::Other("about:blank".to_owned()), Some(502))
            );
        }
        other => panic!("{other:?}"),
    }
    // A response that says a problem by its media type alone is one.
    let _ = client.start();
    let said = Got::new(
        200,
        &[("Content-Type", "application/problem+json")],
        br#"{"type": "urn:ietf:params:acme:error:rateLimited", "detail": "later"}"#,
    )
    .to(&mut client)
    .expect_err("a problem");
    match said {
        Failure::Refused { problem, .. } => assert_eq!(problem.kind, Kind::RateLimited),
        other => panic!("{other:?}"),
    }
    let _ = client.start();
    let unread = Got::new(200, &[], b"{}")
        .to(&mut client)
        .expect_err("no directory");
    assert_eq!(
        atomos_error::said(&unread).split(", at").next(),
        Some("the CA's answer to the directory is not its object: the directory")
    );
    // A directory, then a nonce response without a nonce.
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let Ok(Step::Send(request)) = client.start() else {
        panic!("the directory")
    };
    let response = served(&server, &mut store, &authority, &request).without("Replay-Nonce");
    let Ok(Step::Send(nonce)) = response.to(&mut client) else {
        panic!("a nonce")
    };
    assert_eq!(
        (nonce.head.method(), nonce.url),
        ("HEAD", Url::new(format!("{BASE}/new-nonce")))
    );
    let missing = Got::new(200, &[], b"")
        .to(&mut client)
        .expect_err("no nonce");
    assert_eq!(
        missing.to_string(),
        "the CA's answer to a nonce carries no `Replay-Nonce`"
    );
    // An authorization that offers no challenge of the plan's kind.
    let mut client = Client::new(
        Software::new().expect("a key"),
        plan(
            vec![dns("example.org")],
            ChallengeKind::Other("dns-account-01".to_owned()),
        ),
    );
    let (issued, _) = drive(
        &server,
        &mut store,
        &authority,
        &mut client,
        &|_| Ok(()),
        &|| Payload::Ready,
    );
    assert_eq!(
        issued.expect_err("no challenge").to_string(),
        "the authorization of `example.org` offers no `dns-account-01` challenge"
    );
}

/// Verifies: REQ-ACME-15. Technique: fault-injection. Oracle: specification.
#[test]
fn a_client_stops_where_the_ca_names_no_place_or_fails_the_issuance() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut client = Client::new(
        Software::new().expect("a key"),
        plan(vec![dns("example.org")], ChallengeKind::Http01),
    );
    let Ok(Step::Send(directory)) = client.start() else {
        panic!("the directory")
    };
    let Ok(Step::Send(nonce)) = served(&server, &mut store, &authority, &directory).to(&mut client)
    else {
        panic!("a nonce")
    };
    let Ok(Step::Send(account)) = served(&server, &mut store, &authority, &nonce).to(&mut client)
    else {
        panic!("an account")
    };
    let response = served(&server, &mut store, &authority, &account).without("Location");
    let missing = response.to(&mut client).expect_err("no Location");
    assert_eq!(
        missing.to_string(),
        "the CA's answer to the account carries no `Location`"
    );
    // An issuance the CA fails.
    let mut client = Client::new(
        Software::new().expect("a key"),
        plan(vec![dns("example.org")], ChallengeKind::Http01),
    );
    let mut step = client.start();
    let failure = loop {
        step = match step {
            Ok(Step::Send(request)) => {
                let (got, work) = answered(&server, &mut store, &authority, &request, now());
                match &work {
                    Some(Work::Validate(validation)) => server
                        .settle_challenge(&mut store, &validation.challenge, Ok(()), now())
                        .expect("settled"),
                    Some(Work::Issue(issuance)) => server
                        .settle_order(
                            &mut store,
                            &issuance.order,
                            Err(Problem::new(
                                Kind::BadCsr,
                                "the key is not the certified one",
                            )),
                        )
                        .expect("settled"),
                    None => {}
                }
                got.to(&mut client)
            }
            Ok(Step::Wait(_)) => client.resume(),
            Ok(Step::Answer(_)) => client.answer(Payload::Ready),
            Ok(Step::Done(_)) => panic!("not issued"),
            Err(failure) => break failure,
        };
    };
    match failure {
        Failure::Failed {
            what,
            status,
            problem,
        } => {
            assert_eq!((what, status), ("order", "invalid"));
            assert_eq!(problem.map(|problem| problem.kind), Some(Kind::BadCsr));
        }
        other => panic!("{other:?}"),
    }
}

/// Verifies: REQ-ACME-8, REQ-ACME-14. Technique: partition. Oracle: specification.
#[test]
fn a_resource_that_does_not_exist_and_a_request_that_is_no_csr_are_refused() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut client = Client::new(
        Software::new().expect("a key"),
        plan(vec![dns("example.org")], ChallengeKind::Http01),
    );
    let (issued, _) = drive(
        &server,
        &mut store,
        &authority,
        &mut client,
        &|_| Ok(()),
        &|| Payload::Ready,
    );
    assert!(issued.is_ok());
    let mut a = Requester {
        server: &server,
        store: &mut store,
        authority: &authority,
        key: Software::new().expect("a key"),
        account: None,
    };
    a.register();
    // A challenge whose authorization the store lost.
    {
        use super::Store as _;
        a.store.put_challenge(
            "orphan",
            super::ChallengeRecord {
                authorization_name: "lost".to_owned(),
                kind: ChallengeKind::Http01,
                token: crate::resource::Token::drawn(&[1; 16]),
                status: ChallengeStatus::Pending,
                validated: None,
                error: None,
            },
        );
    }
    assert!(format!("{:?}", a.key).starts_with("Software { public: Jwk { algorithm: Es384"));
    for path in [
        "certificate/none",
        "challenge/none",
        "authorization/none",
        "order/none",
        "challenge/orphan",
    ] {
        let refused = a.post(&format!("{BASE}/{path}"), None);
        assert_eq!(
            (refused.status, problem_of(&refused).kind),
            (404, Kind::Malformed),
            "{path}"
        );
    }
    // A ready order of a's own, finalized without a request.
    let mut ready = Client::new(
        Software::new().expect("a key"),
        Plan {
            request: Vec::new(),
            ..plan(vec![dns("example.org")], ChallengeKind::Http01)
        },
    );
    let (refused, _) = drive(
        &server,
        a.store,
        &authority,
        &mut ready,
        &|_| Ok(()),
        &|| Payload::Ready,
    );
    match refused {
        Err(Failure::Refused { during, problem }) => {
            assert_eq!(during, "the order's state");
            assert_eq!(
                (problem.kind, problem.detail.as_str()),
                (
                    Kind::BadCsr,
                    "the certificate signing request is not base64url"
                )
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(format!("{ready:?}").starts_with("Client { plan: Plan { directory: Url("));
}

/// No instant, written through `instant` alone: the field's `None`, which
/// a resource skips before `instant` is asked.
struct Absent;

impl serde::Serialize for Absent {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        crate::resource::instant::serialize(&None, serializer)
    }
}

/// Verifies: REQ-ACME-15, REQ-ACME-6. Technique: partition, fault-injection. Oracle: specification.
#[test]
fn a_client_asks_for_a_nonce_where_none_came_and_stops_at_a_challenge_without_a_token() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut client = Client::new(
        Software::new().expect("a key"),
        plan(vec![dns("example.org")], ChallengeKind::Http01),
    );
    let Ok(Step::Send(directory)) = client.start() else {
        panic!("the directory")
    };
    let response = served(&server, &mut store, &authority, &directory).without("Replay-Nonce");
    let mut step = response.to(&mut client).expect("a nonce asked for");
    let failure = loop {
        let Step::Send(request) = step else {
            panic!("only requests before the authorization")
        };
        let mut response = served(&server, &mut store, &authority, &request);
        if request.url.as_str().contains("/authorization/") {
            let mut authorization: Authorization =
                json::read_bytes("an authorization", &response.body).expect("read");
            for challenge in &mut authorization.challenges {
                challenge.token = None;
            }
            response.body = json::write(&authorization);
        }
        match response.to(&mut client) {
            Ok(next) => step = next,
            Err(failure) => break failure,
        }
    };
    assert_eq!(
        failure.to_string(),
        "the CA's answer to an authorization carries no `token`"
    );
    let written = json::write(&crate::resource::NewOrder {
        identifiers: Vec::new(),
        not_before: None,
        not_after: None,
        replaces: None,
        profile: None,
    });
    assert_eq!(written, br#"{"identifiers":[]}"#);
    assert_eq!(
        atomos_json::to_value(Absent).expect("written"),
        atomos_json::Value::Null
    );
}

/// The names a [`Memory`] drew, the first hundred.
fn drawn_names() -> impl Iterator<Item = String> {
    (1_u128..100).map(|counter| atomos_cryptography::base64::encode_url(&counter.to_be_bytes()))
}

/// Verifies: REQ-ACME-2, REQ-ACME-8, REQ-ACME-11. Technique: partition. Oracle: specification.
#[test]
fn a_request_not_sent_as_jose_or_a_fetch_with_a_payload_is_refused() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut a = Requester {
        server: &server,
        store: &mut store,
        authority: &authority,
        key: Software::new().expect("a key"),
        account: None,
    };
    a.register();
    let url = Url::new(format!("{BASE}/new-order"));
    let nonce = a.nonce();
    let jws = sign(
        &a.key,
        a.account.as_ref(),
        &nonce,
        &url,
        Some(br#"{"identifiers": [{"type": "dns", "value": "example.org"}]}"#),
    )
    .expect("signed");
    for media in [None, Some("application/json")] {
        // A POST's head without a `Content-Type`, or with another.
        let bare = request("POST", url.clone(), None);
        let head = match media {
            Some(media) => bare
                .head
                .clone()
                .with("Content-Type", media)
                .expect("a field"),
            None => bare.head.clone(),
        };
        let refused = a.send(&Exchange {
            head,
            body: json::write(&jws),
            ..bare
        });
        assert_eq!(
            (refused.status, problem_of(&refused).kind),
            (415, Kind::Malformed)
        );
        // The refusal of a POST carries a nonce to sign again with.
        assert!(
            refused
                .header("Replay-Nonce")
                .and_then(Nonce::read)
                .is_some()
        );
    }
    // The nonce was not taken by a request refused before it was read.
    assert_eq!(
        a.send(&request("POST", url, Some(json::write(&jws))))
            .status,
        201
    );
    // An order and a certificate are only read (RFC 8555 section 6.3).
    let (order_url, _) = a.order();
    for url in [
        order_url.as_str().to_owned(),
        format!("{BASE}/certificate/none"),
    ] {
        let refused = a.post(&url, Some(b"{}"));
        assert_eq!(
            problem_of(&refused).detail,
            "this resource is only read: by a POST-as-GET, its payload empty",
            "{url}"
        );
    }
}

/// Verifies: REQ-ACME-11, REQ-ACME-12. Technique: partition, fault-injection. Oracle: specification.
#[test]
fn a_wildcard_takes_one_label_off_and_an_order_missing_an_authorization_is_the_server_s_fault() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut a = Requester {
        server: &server,
        store: &mut store,
        authority: &authority,
        key: Software::new().expect("a key"),
        account: None,
    };
    a.register();
    let placed = a.post(
        &format!("{BASE}/new-order"),
        Some(br#"{"identifiers": [{"type": "dns", "value": "*.*.example.org"}, {"type": "ip", "value": "*.192.0.2.1"}]}"#),
    );
    let order: Order = json::read_bytes("an order", &placed.body).expect("an order");
    let read: Vec<Authorization> = order
        .authorizations
        .iter()
        .map(|url| {
            json::read_bytes("an authorization", &a.post(url.as_str(), None).body)
                .expect("an authorization")
        })
        .collect();
    assert_eq!(
        read.iter()
            .map(|authorization| (
                authorization.identifier.value.as_str(),
                authorization.wildcard
            ))
            .collect::<Vec<_>>(),
        // Only a domain name is a wildcard's (RFC 8555 section 7.1.3).
        [("*.example.org", Some(true)), ("*.192.0.2.1", None)]
    );
    // The store loses an authorization of the order: the order is not made
    // ready by the rest, it is refused as the server's own failure.
    let order_url = Url::new(placed.header("Location").expect("its URL"));
    let name = order_url
        .as_str()
        .rsplit('/')
        .next()
        .expect("a name")
        .to_owned();
    {
        use super::Store as _;
        let mut record = a.store.order(&name).expect("the order");
        record.authorization_names.push("lost".to_owned());
        a.store.put_order(&name, record);
    }
    let refused = a.post(order_url.as_str(), None);
    assert_eq!(
        (refused.status, problem_of(&refused).kind),
        (500, Kind::ServerInternal)
    );
}

/// Verifies: REQ-ACME-14. Technique: state-transition. Oracle: specification.
#[test]
fn a_signing_request_the_authority_refuses_is_bad_csr_and_leaves_the_order_ready() {
    use super::Store as _;
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open {
        refused_requests: Some(Problem::new(
            Kind::BadCsr,
            "the request names another identifier than the order",
        )),
        ..Open::default()
    };
    let mut client = Client::new(
        Software::new().expect("a key"),
        plan(vec![dns("example.org")], ChallengeKind::Http01),
    );
    let (refused, seen) = drive(
        &server,
        &mut store,
        &authority,
        &mut client,
        &|_| Ok(()),
        &|| Payload::Ready,
    );
    match refused {
        Err(Failure::Refused { during, problem }) => {
            assert_eq!(during, "the order's state");
            assert_eq!(
                (problem.kind, problem.detail.as_str()),
                (
                    Kind::BadCsr,
                    "the request names another identifier than the order"
                )
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(!seen.work.iter().any(|work| matches!(work, Work::Issue(_))));
    let orders: Vec<OrderStatus> = drawn_names()
        .filter_map(|name| store.order(&name))
        .map(|order| order.status)
        .collect();
    assert_eq!(orders, [OrderStatus::Ready]);
}

/// Verifies: REQ-ACME-6. Technique: boundary, fault-injection. Oracle: specification.
#[test]
fn a_flood_of_nonces_asked_for_drops_no_client_s_nonce_and_keeps_nothing() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut a = Requester {
        server: &server,
        store: &mut store,
        authority: &authority,
        key: Software::new().expect("a key"),
        account: None,
    };
    // A device holds a nonce while anybody asks for ten thousand more.
    let held = a.nonce();
    for _ in 0..10_000 {
        a.send(&request(
            "HEAD",
            Url::new(format!("{BASE}/new-nonce")),
            None,
        ));
    }
    assert_eq!(a.store.spent(), 0);
    let url = Url::new(format!("{BASE}/new-account"));
    let jws = sign(&a.key, None, &held, &url, Some(b"{}")).expect("signed");
    let sent = request("POST", url, Some(json::write(&jws)));
    assert_eq!(a.send(&sent).status, 201);
    assert_eq!(a.store.spent(), 1);
    // Spent once, it is refused, and a nonce it did not hand out too.
    assert_eq!(problem_of(&a.send(&sent)).kind, Kind::BadNonce);
    let forged = sign(
        &a.key,
        None,
        &Nonce::new(&[0; 56]),
        &Url::new(format!("{BASE}/new-account")),
        Some(b"{}"),
    )
    .expect("signed");
    let refused = a.send(&request(
        "POST",
        Url::new(format!("{BASE}/new-account")),
        Some(json::write(&forged)),
    ));
    assert_eq!(
        problem_of(&refused).detail,
        "the nonce was not handed out by this server, ran out, or was used"
    );
    assert_eq!(a.store.spent(), 1);
}

/// Verifies: REQ-ACME-6. Technique: boundary. Oracle: specification.
#[test]
fn the_reference_store_keeps_a_spent_nonce_until_it_runs_out() {
    use super::Store as _;
    let mut store = Memory::default();
    let expires = now() + NONCE_LIFETIME;
    assert!(store.spend_nonce([1; 16], expires, now()));
    assert!(!store.spend_nonce([1; 16], expires, now()));
    assert!(store.spend_nonce([2; 16], expires, now()));
    assert_eq!(store.spent(), 2);
    // At its end it is forgotten: its time refuses it from then on.
    assert!(store.spend_nonce([3; 16], expires + NONCE_LIFETIME, expires));
    assert_eq!(store.spent(), 1);
}

/// Verifies: REQ-ACME-15. Technique: fault-injection. Oracle: specification.
#[test]
fn a_client_whose_challenge_failed_stops_though_the_authorization_stays_pending() {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut client = Client::new(
        Software::new().expect("a key"),
        plan(vec![dns("example.org")], ChallengeKind::Dns01),
    );
    let mut step = client.start();
    let failure = loop {
        step = match step {
            Ok(Step::Send(request)) => {
                let (mut response, work) =
                    answered(&server, &mut store, &authority, &request, now());
                if let Some(Work::Validate(validation)) = &work {
                    server
                        .settle_challenge(
                            &mut store,
                            &validation.challenge,
                            Err(Problem::new(Kind::Dns, "no TXT record")),
                            now(),
                        )
                        .expect("settled");
                }
                // A server that leaves the authorization pending for another
                // try (RFC 8555 section 7.1.6 allows it).
                if let Ok(mut authorization) =
                    json::read_bytes::<Authorization>("an authorization", &response.body)
                {
                    authorization.status = AuthorizationStatus::Pending;
                    response.body = json::write(&authorization);
                }
                response.to(&mut client)
            }
            Ok(Step::Wait(_)) => client.resume(),
            Ok(Step::Answer(_)) => client.answer(Payload::Ready),
            Ok(Step::Done(_)) => panic!("a failed challenge issues nothing"),
            Err(failure) => break failure,
        };
    };
    match failure {
        Failure::Failed {
            what,
            status,
            problem,
        } => {
            assert_eq!((what, status), ("challenge", "invalid"));
            assert_eq!(problem.map(|problem| problem.kind), Some(Kind::Dns));
        }
        other => panic!("{other:?}"),
    }
}

/// An authority that takes every type of identifier and names no challenge
/// for the name `nothing.example`: what the server is to refuse itself.
struct Lenient(Open);

impl super::Authority for Lenient {
    fn challenges(&self, identifier: &Identifier) -> Result<Vec<ChallengeKind>, Problem> {
        Ok(if identifier.value == "nothing.example" {
            Vec::new()
        } else {
            vec![ChallengeKind::Http01]
        })
    }

    fn admit(&self, account: &str, order: &crate::resource::NewOrder) -> Result<(), Problem> {
        self.0.admit(account, order)
    }

    fn signing_request(&self, order: &super::OrderRecord, request: &[u8]) -> Result<(), Problem> {
        self.0.signing_request(order, request)
    }

    fn binding_key(&self, identifier: &str) -> Option<&mac::Key> {
        self.0.binding_key(identifier)
    }

    fn renewal_information(
        &self,
        certificate: &CertificateIdentifier,
    ) -> Option<RenewalInformation> {
        self.0.renewal_information(certificate)
    }
}

/// Verifies: REQ-ACME-11. Technique: partition, fault-injection. Oracle: specification.
#[test]
fn an_identifier_of_no_registry_or_one_nothing_proves_makes_no_order() {
    use super::{Authority as _, Store as _};
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Lenient(Open::default());
    let mut a = Requester {
        server: &server,
        store: &mut store,
        authority: &authority,
        key: Software::new().expect("a key"),
        account: None,
    };
    a.register();
    // The authority would prove both; the server refuses each itself.
    let placed = a.post(
        &format!("{BASE}/new-order"),
        Some(br#"{"identifiers": [{"type": "dns", "value": "example.org"}]}"#),
    );
    assert_eq!(placed.status, 201);
    for (payload, kind, detail) in [
        (
            &br#"{"identifiers": [{"type": "foo", "value": "x"}]}"#[..],
            Kind::UnsupportedIdentifier,
            "an identifier's type is none of the registry's",
        ),
        (
            br#"{"identifiers": [{"type": "dns", "value": "nothing.example"}]}"#,
            Kind::ServerInternal,
            "the CA names no challenge that proves the identifier",
        ),
    ] {
        let problem = problem_of(&a.post(&format!("{BASE}/new-order"), Some(payload)));
        // An identifier of a type the server knows is named back; one of a
        // type it knows not holds a word read, which is not.
        let named = kind == Kind::ServerInternal;
        assert_eq!((problem.kind, problem.detail.as_str()), (kind, detail));
        assert_eq!(problem.identifier.is_some(), named, "{detail}");
    }
    let name = placed
        .header("Location")
        .and_then(|url| url.rsplit('/').next())
        .expect("its name")
        .to_owned();
    let record = a.store.order(&name).expect("the order");
    assert_eq!(authority.signing_request(&record, &[0x30]), Ok(()));
    assert_eq!(authority.binding_key("none").map(|_| ()), None);
    assert_eq!(
        authority.renewal_information(&CertificateIdentifier::new(&[1], &[1])),
        None
    );
}

/// Verifies: REQ-ACME-12. Technique: fault-injection. Oracle: specification.
#[test]
fn an_authorization_whose_challenge_the_store_lost_is_the_server_s_fault() {
    use super::Store as _;
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut a = Requester {
        server: &server,
        store: &mut store,
        authority: &authority,
        key: Software::new().expect("a key"),
        account: None,
    };
    a.register();
    let (order_url, order) = a.order();
    let authorization_url = order.authorizations.first().expect("one").clone();
    let name = authorization_url
        .as_str()
        .rsplit('/')
        .next()
        .expect("a name")
        .to_owned();
    let mut record = a.store.authorization(&name).expect("the authorization");
    record.challenges.push("lost".to_owned());
    a.store.put_authorization(&name, record);
    for url in [authorization_url, order_url] {
        let refused = a.post(url.as_str(), None);
        assert_eq!(
            (refused.status, problem_of(&refused).kind),
            (500, Kind::ServerInternal),
            "{url:?}"
        );
    }
}

/// A request of `header`'s members, `payload` and a signature that holds
/// for no key: the server reads it no further than its header.
fn unsigned(header: &str, payload: &[u8]) -> Vec<u8> {
    json::write(&atomos_cryptography::jose::Jws {
        protected: encode_url(header.as_bytes()),
        payload: encode_url(payload),
        signature: encode_url(b"no signature"),
    })
}

/// The headers of requests for `url` with `nonce` refused for a member of
/// another type, a word none of the protocol's or a key of another kind,
/// each with `secret` or `number` in the refused place.
fn refused_headers(url: &str, nonce: &str, secret: &str, number: &str) -> Vec<String> {
    let key = r#""jwk":{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}"#;
    vec![
        format!(r#"{{"alg":"{secret}","nonce":"{nonce}","url":"{url}",{key}}}"#),
        format!(r#"{{"alg":{number},"nonce":"{nonce}","url":"{url}",{key}}}"#),
        format!(r#"{{"alg":"ES256","nonce":{number},"url":"{url}",{key}}}"#),
        format!(r#"{{"alg":"ES256","nonce":"{nonce}","url":["{secret}"],{key}}}"#),
        format!(
            r#"{{"alg":"ES256","nonce":"{nonce}","url":"{url}","jwk":{{"kty":"{secret}","crv":"P-256","x":"AA","y":"AA"}}}}"#
        ),
        format!(
            r#"{{"alg":"ES256","nonce":"{nonce}","url":"{url}","jwk":{{"kty":"EC","crv":"{secret}","x":"AA","y":"AA"}}}}"#
        ),
        format!(r#"{{"alg":"ES256","nonce":"{nonce}","url":"{url}","jwk":{number}}}"#),
        format!(r#"{{"alg":"ES256","nonce":"{nonce}","url":"{url}","crit":["{secret}"],{key}}}"#),
        format!(r#"{{"alg":"ES256","alg":"{secret}","nonce":"{nonce}","url":"{url}",{key}}}"#),
        format!(r#"{{"alg":"ES256","nonce":"{nonce}","url":"{url}",{key}}} "{secret}""#),
    ]
}

/// The payloads of a new account refused for a member of another type, a
/// contact of another scheme or an External Account Binding of another
/// form, each with `secret` or `number` in the refused place; `url` is the
/// URL the binding is for.
fn refused_accounts(url: &str, secret: &str, number: &str) -> Vec<String> {
    let binding = |header: &str| {
        format!(
            r#"{{"termsOfServiceAgreed":true,"externalAccountBinding":{{"protected":"{}","payload":"AA","signature":"AA"}}}}"#,
            encode_url(header.as_bytes())
        )
    };
    vec![
        format!(r#"{{"termsOfServiceAgreed":"{secret}"}}"#),
        format!(r#"{{"termsOfServiceAgreed":{number}}}"#),
        format!(r#"{{"termsOfServiceAgreed":true,"contact":["{secret}"]}}"#),
        format!(r#"{{"termsOfServiceAgreed":true,"contact":[{number}]}}"#),
        format!(r#"{{"termsOfServiceAgreed":true,"onlyReturnExisting":"{secret}"}}"#),
        format!(r#"{{"termsOfServiceAgreed":true,"externalAccountBinding":"{secret}"}}"#),
        format!(
            r#"{{"termsOfServiceAgreed":true,"externalAccountBinding":{{"protected":"{secret}","payload":"AA","signature":"AA"}}}}"#
        ),
        format!(
            r#"{{"termsOfServiceAgreed":true,"externalAccountBinding":{{"protected":{number},"payload":"AA","signature":"AA"}}}}"#
        ),
        binding(&format!(
            r#"{{"alg":"{secret}","kid":"cluster","url":"{url}"}}"#
        )),
        binding(&format!(
            r#"{{"alg":"HS256","kid":{number},"url":"{url}"}}"#
        )),
        binding(&format!(
            r#"{{"alg":"HS256","kid":"cluster","url":["{secret}"]}}"#
        )),
        binding(&format!(
            r#"{{"alg":"HS256","kid":"cluster","url":"{url}"}} "{secret}""#
        )),
    ]
}

/// The payloads of a new order refused for a member of another type, an
/// instant, a profile, a certificate replaced or an identifier's type none
/// of the registry's, each with `secret` or `number` in the refused place.
fn refused_orders(secret: &str, number: &str) -> Vec<String> {
    let order = |member: &str| {
        format!(r#"{{"identifiers":[{{"type":"dns","value":"example.org"}}],{member}}}"#)
    };
    vec![
        format!(r#"{{"identifiers":"{secret}"}}"#),
        format!(r#"{{"identifiers":[{number}]}}"#),
        format!(r#"{{"identifiers":[{{"type":"{secret}","value":"example.org"}}]}}"#),
        format!(r#"{{"identifiers":[{{"type":{number},"value":"example.org"}}]}}"#),
        format!(r#"{{"identifiers":[{{"type":"dns","value":{number}}}]}}"#),
        order(&format!(r#""notBefore":"{secret}""#)),
        order(&format!(r#""notAfter":{number}"#)),
        order(&format!(r#""profile":"{secret}""#)),
        order(&format!(r#""replaces":"{secret}""#)),
        order(&format!(r#""replaces":{number}"#)),
    ]
}

/// The problem document of a refusal `response`, its text whole.
fn refusal_text(response: &Got) -> String {
    assert!(response.status >= 400, "{}", response.status);
    problem_of(response);
    String::from_utf8(response.body.clone()).expect("UTF-8")
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-ACME-21. Technique: property, partition. Oracle:
    /// specification (C-SECRET-1). A secret or a number written in a
    /// refused place of a request's protected header, its payload or its
    /// External Account Binding is in no part of the problem document the
    /// server answers with; the request's own parts outside the refused
    /// place are none of it either way. The breaker, serde's own words for
    /// a refused value, says the secret and is found by the same oracle.
    #[test]
    fn a_request_s_refused_secret_is_no_part_of_the_problem_answered(
        secret in secret(),
        number in secret_number(),
    ) {
        let digits = number.to_string();
        let server = server(Meta::default());
        let mut store = Memory::default();
        let authority = Open::default();
        let mut requester = Requester {
            server: &server,
            store: &mut store,
            authority: &authority,
            key: Software::new().expect("a key"),
            account: None,
        };
        let new_account = format!("{BASE}/new-account");
        let mut answers = Vec::new();
        for header in refused_headers(&new_account, "AA", &secret, &digits) {
            let nonce = requester.nonce();
            let header = header.replace(r#""nonce":"AA""#, &format!(r#""nonce":"{}""#, nonce.as_str()));
            let body = unsigned(&header, br#"{"termsOfServiceAgreed":true}"#);
            answers.push((header, requester.send(&request("POST", Url::new(&new_account), Some(body)))));
        }
        for payload in refused_accounts(&new_account, &secret, &digits) {
            answers.push((payload.clone(), requester.post(&new_account, Some(payload.as_bytes()))));
        }
        prop_assert_eq!(requester.register().status, 201);
        for payload in refused_orders(&secret, &digits) {
            answers.push((
                payload.clone(),
                requester.post(&format!("{BASE}/new-order"), Some(payload.as_bytes())),
            ));
        }
        for (sent, answer) in &answers {
            let said = refusal_text(answer);
            prop_assert_eq!(part_said(&secret, &said), None, "{} answered {}", sent, said);
            prop_assert_eq!(part_said(&digits, &said), None, "{} answered {}", sent, said);
        }
        // A key of another type is whole but for its type, and refused for
        // that, which it never says: the case reaches the refusal it is
        // written for.
        let kty = refusal_text(&answers[4].1);
        prop_assert!(kty.contains("the key's type is not EC"), "{}", kty);
        let theirs = <serde::de::value::Error as serde::de::Error>::invalid_type(
            serde::de::Unexpected::Str(&secret),
            &"a boolean",
        );
        prop_assert!(part_said(&secret, &theirs.to_string()).is_some());
    }
}

/// Verifies: REQ-ACME-22. Technique: partition. Oracle: specification (RFC
/// 8555 section 6.1: a server is served over HTTPS; RFC 9112 section 3.2:
/// a request line's target).
#[test]
fn a_server_is_made_only_below_an_https_base_a_request_line_holds() {
    for refused in [
        "http://ca.example/acme",
        "https://ca.example/acme/",
        "https://ca.example/acme?tenant=1",
        "https://ca.example/a b",
        "https://ca.example/acme#directory",
        "https://user@ca.example/acme",
        "ca.example/acme",
        "",
    ] {
        let unserved =
            Server::new(settings(refused, Meta::default()), nonce_key()).expect_err("no base");
        assert_eq!(unserved.base, Url::new(refused), "{refused:?}");
    }
    assert_eq!(
        super::Unserved {
            base: Url::new("http://ca.example")
        }
        .to_string(),
        "the base `http://ca.example` is no https URL without a query, a fragment or a trailing slash, which a request line holds (RFC 8555 section 6.1)"
    );
    // A base without a path: every resource is below the root, asked of
    // the authority however it is spelt.
    let root =
        Server::new(settings("https://ca.example", Meta::default()), nonce_key()).expect("a base");
    let mut store = Memory::default();
    let authority = Open::default();
    let directory = served(
        &root,
        &mut store,
        &authority,
        &request("GET", Url::new("https://CA.example.:443/directory"), None),
    );
    assert_eq!(directory.status, 200);
    let directory: Directory = json::read_bytes("a directory", &directory.body).expect("read");
    assert_eq!(
        directory.new_nonce,
        Url::new("https://ca.example/new-nonce")
    );
}

/// A request of `method` for `target`, its `Host` `host`, answered by
/// `server` now.
fn asked(server: &Server, method: &str, target: &str, host: &str) -> Got {
    let head = atomos_http::Request::new(
        atomos_http::RequestLine::new(method, target).expect("a request line"),
    )
    .with("Host", host)
    .expect("a field");
    let exchange = Exchange {
        url: Url::new(target),
        head,
        body: Vec::new(),
    };
    served(server, &mut Memory::default(), &Open::default(), &exchange)
}

/// Verifies: REQ-ACME-22. Technique: partition. Oracle:
/// specification (RFC 9112 section 3.2: a server takes the origin form and
/// the absolute form, whose authority wins over `Host`; RFC 9110 section
/// 15.5.6: a 405 says what is allowed).
#[test]
fn a_request_reaches_a_resource_by_its_one_authority_in_either_form() {
    let server = server(Meta::default());
    for (method, target, host, status) in [
        ("GET", "/acme/directory", "ca.example", 200),
        ("GET", "/acme/directory", "CA.EXAMPLE:443", 200),
        (
            "GET",
            "https://ca.example/acme/directory",
            "elsewhere.example",
            200,
        ),
        ("GET", "/acme/directory", "elsewhere.example", 404),
        ("GET", "http://ca.example/acme/directory", "ca.example", 404),
        (
            "GET",
            "http://ca.example:443/acme/directory",
            "ca.example",
            404,
        ),
        (
            "GET",
            "https://elsewhere.example/acme/directory",
            "ca.example",
            404,
        ),
        ("GET", "/acme/directory", "ca.example:8443", 404),
        ("GET", "https://ca.example/acme", "ca.example", 404),
        ("OPTIONS", "*", "ca.example", 404),
        ("CONNECT", "ca.example:443", "ca.example", 404),
    ] {
        assert_eq!(
            asked(&server, method, target, host).status,
            status,
            "{method} {target} at {host}"
        );
    }
    // A method the protocol names nowhere is not allowed at a resource.
    let put = asked(&server, "PUT", "/acme/directory", "ca.example");
    assert_eq!((put.status, put.header("Allow")), (405, Some("GET")));
    assert_eq!(problem_of(&put).detail, "PUT is not allowed here");
}

/// An authority that refuses every order with a problem whose status is
/// `status`.
struct Refusing {
    status: u16,
}

impl super::Authority for Refusing {
    fn challenges(&self, identifier: &Identifier) -> Result<Vec<ChallengeKind>, Problem> {
        Open::default().challenges(identifier)
    }

    fn admit(&self, _: &str, _: &crate::resource::NewOrder) -> Result<(), Problem> {
        Err(Problem {
            status: Some(self.status),
            ..Problem::new(Kind::RejectedIdentifier, "not here")
        })
    }

    fn signing_request(&self, _: &super::OrderRecord, _: &[u8]) -> Result<(), Problem> {
        Ok(())
    }

    fn binding_key(&self, _: &str) -> Option<&mac::Key> {
        None
    }

    fn renewal_information(&self, _: &CertificateIdentifier) -> Option<RenewalInformation> {
        None
    }
}

/// Verifies: REQ-ACME-9. Technique: boundary. Oracle: specification (RFC
/// 9110 section 15: a status is from 100 to 599).
#[test]
fn a_problem_of_the_authority_s_whose_status_http_has_not_is_no_answer() {
    let server = server(Meta::default());
    for (status, answer) in [
        (403, Ok(403)),
        (599, Ok(599)),
        (600, Err(atomos_http::Invalid::Status)),
        (99, Err(atomos_http::Invalid::Status)),
    ] {
        let mut store = Memory::default();
        let authority = Refusing { status };
        let mut a = Requester {
            server: &server,
            store: &mut store,
            authority: &authority,
            key: Software::new().expect("a key"),
            account: None,
        };
        assert_eq!(a.register().status, 201);
        let nonce = a.nonce();
        let url = Url::new(format!("{BASE}/new-order"));
        let payload = br#"{"identifiers": [{"type": "dns", "value": "example.org"}]}"#;
        let jws = sign(&a.key, a.account.as_ref(), &nonce, &url, Some(payload)).expect("signed");
        let order = request("POST", url, Some(json::write(&jws)));
        let read = inbound(&order.head).expect("a head that reads");
        let handled = server.handle(&mut store, &authority, &read, &order.body, now());
        assert_eq!(
            handled.map(|handled| handled.response.status()),
            answer,
            "{status}"
        );
    }
}

/// Verifies: REQ-ACME-15. Technique: partition. Oracle: specification
/// (RFC 8555 section 6.1: a client asks over HTTPS; RFC 9112 section 3.2).
#[test]
fn a_client_stops_where_the_ca_names_a_url_no_request_is_sent_to() {
    let mut insecure = plan(vec![dns("example.org")], ChallengeKind::Http01);
    insecure.directory = Url::new("http://ca.example/acme/directory");
    let mut client = Client::new(Software::new().expect("a key"), insecure);
    let unaddressed = client.start().expect_err("no https");
    assert_eq!(
        unaddressed.to_string(),
        "the CA named `http://ca.example/acme/directory`, which is no https URL a request can be sent to"
    );
    for new_nonce in [
        "ftp://ca.example/acme/new-nonce",
        "https://ca.example/new nonce",
    ] {
        let mut client = Client::new(
            Software::new().expect("a key"),
            plan(vec![dns("example.org")], ChallengeKind::Http01),
        );
        let Ok(Step::Send(asked)) = client.start() else {
            panic!("the directory")
        };
        assert_eq!(
            (
                asked.head.method(),
                asked.head.target(),
                asked.head.fields().text("Host")
            ),
            ("GET", "/acme/directory", Some("ca.example"))
        );
        let directory = Directory {
            new_nonce: Url::new(new_nonce),
            new_account: Url::new(format!("{BASE}/new-account")),
            new_order: Url::new(format!("{BASE}/new-order")),
            new_authz: None,
            revoke_cert: None,
            key_change: None,
            renewal_info: None,
            meta: None,
        };
        let answer = Got::new(
            200,
            &[("Content-Type", "application/json")],
            &json::write(&directory),
        );
        match answer.to(&mut client) {
            Err(Failure::Unaddressed { url }) => assert_eq!(url, Url::new(new_nonce)),
            other => panic!("{other:?}"),
        }
    }
}

/// Verifies: REQ-ACME-2, REQ-ACME-15. Technique: partition. Oracle:
/// specification (RFC 9112 section 3.2.1: a request to an origin names its
/// path and query, `/` where there is no path; RFC 8555 section 6.2: a POST
/// is sent as `application/jose+json`).
#[test]
fn a_request_names_its_url_s_path_in_origin_form_and_a_post_its_type() {
    for (url, target) in [
        ("https://ca.example", "/"),
        ("https://ca.example?tenant=1", "/?tenant=1"),
        ("https://CA.example:443/acme/order/1?x", "/acme/order/1?x"),
    ] {
        let get = request("GET", Url::new(url), None);
        assert_eq!(
            (get.head.target(), get.head.fields().text("Host")),
            (target, Some("ca.example")),
            "{url}"
        );
        assert_eq!((get.head.fields().len(), get.body.len()), (1, 0));
    }
    let post = request(
        "POST",
        Url::new(format!("{BASE}/new-order")),
        Some(b"{}".to_vec()),
    );
    assert_eq!(
        (
            post.head.method(),
            post.head.fields().text("Content-Type"),
            post.body.as_slice()
        ),
        ("POST", Some("application/jose+json"), &b"{}"[..])
    );
}

/// Verifies: REQ-ACME-15. Technique: partition. Oracle: specification (RFC
/// 9110 section 10.2.3: a `Retry-After` is seconds or an HTTP date, counted
/// from the moment the response came; one that is neither is no
/// `Retry-After`, and the plan's pause holds).
#[test]
fn a_client_waits_until_the_date_a_retry_after_names() {
    let at = now().as_second().unsigned_abs();
    let date = atomos_http::imf_fixdate_written(at + 7).expect("a date");
    // The plan's pause where the server named none; where it named one,
    // the date's seven seconds, or the plan's pause for what is no pause.
    for (said, waited) in [(date.as_str(), [1, 7]), ("soon", [1, 1])] {
        assert_eq!(waits_where_retry_after_says(said), waited, "{said}");
    }
}

/// The waits of a client driven to its certificate, each `Retry-After` the
/// server gave replaced by `said`.
fn waits_where_retry_after_says(said: &str) -> Vec<u64> {
    let server = server(Meta::default());
    let mut store = Memory::default();
    let authority = Open::default();
    let mut client = Client::new(
        Software::new().expect("a key"),
        plan(vec![dns("example.org")], ChallengeKind::Http01),
    );
    let mut waits = Vec::new();
    let mut step = client.start();
    let issued = loop {
        step = match step {
            Ok(Step::Send(request)) => {
                let (got, work) = answered(&server, &mut store, &authority, &request, now());
                match work {
                    Some(Work::Validate(validation)) => server
                        .settle_challenge(&mut store, &validation.challenge, Ok(()), now())
                        .expect("settled"),
                    Some(Work::Issue(issuance)) => server
                        .settle_order(&mut store, &issuance.order, Ok(CHAIN.to_vec()))
                        .expect("issued"),
                    None => {}
                }
                // The server's seconds said otherwise.
                let got = match got.header("Retry-After") {
                    Some(_) => {
                        let got = got.without("Retry-After");
                        Got {
                            head: got.head.clone().with("Retry-After", said).expect("a field"),
                            ..got
                        }
                    }
                    None => got,
                };
                got.to(&mut client)
            }
            Ok(Step::Wait(seconds)) => {
                waits.push(seconds);
                client.resume()
            }
            Ok(Step::Answer(_)) => client.answer(Payload::Ready),
            Ok(Step::Done(issued)) => break issued,
            Err(failure) => panic!("{failure:?}"),
        };
    };
    assert_eq!(issued.chain, CHAIN);
    waits
}

/// Verifies: REQ-ACME-22. Technique: partition. Oracle: specification (RFC
/// 9112 section 3.2: every request of HTTP/1.1 carries one `Host`, which
/// the harness reads as atomos-http's server does).
#[test]
fn the_harness_reads_a_head_as_the_http_server_does() {
    let line = atomos_http::RequestLine::new("GET", "/acme/directory").expect("a line");
    let hostless = atomos_http::Request::new(line.clone());
    assert!(inbound(&hostless).is_none());
    let read = inbound(&hostless.with("Host", "CA.example").expect("a field")).expect("read");
    assert_eq!(
        (read.head().line(), read.authority().to_string()),
        (&line, "ca.example".to_owned())
    );
}

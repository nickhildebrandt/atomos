// SPDX-License-Identifier: Apache-2.0

//! The commands of CNI 1.1.0 ("Section 2: Execution Protocol"), each
//! answered on the standard output as the runtime reads it: what `ADD`
//! prints, or a CNI error object and a status of 1 ([`answered`]).
//!
//! **The bridge, the file, then the element.** `ADD` first makes the bridge
//! learn no source of a link-local frame (`BR_BOOLOPT_NO_LL_LEARN`): the
//! bridge takes such a frame -- LLDP's group, STP's -- before any hook of
//! the firewall sees it and learns its source, so a pod sending one with
//! another pod's hardware address would draw that pod's frames to its own
//! port. It then writes the attachment's file before it adds the element,
//! and reads the set back; `DEL` takes the file away before the element. No
//! load of the ruleset comes between: `nft -f` reads the files the ruleset
//! includes, then commits it whole, and a command's element added between
//! the two would stand in the old table alone and be gone with it, every
//! frame of its pod dropped -- so every command holds the directory as
//! `nftables.service`'s start and reload hold it for the whole of their
//! `nft -f` ([`Files::lock`]). An `ADD` the kernel refuses, or whose
//! element the set then does not hold, takes its file away again. The port
//! is the one of the previous result that is a port of the bridge in the
//! kernel now ([`Binding::of`]). `DEL` takes away what is there and passes
//! over what is not: the element the file holds, read back before the file
//! goes ([`Binding::written`]), and the one the previous result binds,
//! where it binds one to a port of the bridge -- so that a `DEL` without a
//! previous result takes the element too. `CHECK` fails where the file or
//! the element is not what `ADD` gave. `GC` takes away the files of every
//! attachment the runtime no longer holds, then every element whose port is
//! no port of the bridge now. `ADD`, `DEL` and `GC` each hold the directory
//! for themselves alone, apart from each other and from every load
//! ([`Files::lock`]). `STATUS` answers ready where the set is there;
//! `VERSION` names the versions spoken.
//!
//! **The error codes** are CNI's: 1 for a version not spoken, 4 for an
//! environment variable missing or invalid, 5 for a failure to read the
//! configuration or to write or take away a file, 6 for a configuration
//! that cannot be decoded, 7 for one that is invalid -- a key the command
//! needs missing, a previous result that binds no port --, 11 for a
//! directory another command or a load held too long (try again later), 50
//! for `STATUS` where the set is not there (not available), and the
//! plugin's own: 100 for the kernel's refusal, 101 for what `CHECK` finds
//! missing.

use std::collections::BTreeSet;
use std::io::Read as _;

use atomos_netlink::nftables::sets::Element;
use serde::Serialize;

use crate::attachment::{self, Attachment};
use crate::binding::{self, Binding};
use crate::directory::{Files, Hold};
use crate::environment::{self, Command, Environment};
use crate::kernel::{self, Kernel};
use crate::request::{self, NEWEST, Request, SUPPORTED};

/// What a configuration lacks for its command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lacking {
    /// The plugin's key `bridge`.
    Bridge,
    /// The previous result (`prevResult`), which a plugin chained after
    /// the bridge's is handed.
    Previous,
    /// The attachments the runtime still holds
    /// (`cni.dev/valid-attachments`).
    Valid,
}

impl Lacking {
    /// Its key in the configuration.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Bridge => "bridge",
            Self::Previous => "prevResult",
            Self::Valid => "cni.dev/valid-attachments",
        }
    }
}

/// What `CHECK` finds that `ADD` did not leave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unheld {
    /// The attachment's file is not there, or holds another line.
    File,
    /// The set does not hold the element.
    Element,
}

impl Unheld {
    /// Its word: what is not as `ADD` left it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Element => "element",
        }
    }
}

/// Why a command failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The environment names no command, or no attachment for one.
    #[error(transparent)]
    Environment(#[from] environment::Error),
    /// The configuration could not be read from the standard input.
    #[error("the network configuration could not be read")]
    Input(#[source] std::io::Error),
    /// The configuration is none.
    #[error(transparent)]
    Request(#[from] request::Error),
    /// The configuration lacks a key its command needs.
    #[error("the network configuration lacks its {}", .0.word())]
    Lacking(Lacking),
    /// The previous result binds no port.
    #[error("the previous result binds no port to its pod")]
    Binding(#[from] binding::Refusal),
    /// The element could not be made of the binding.
    #[error("the binding is no element of the set")]
    Element(#[source] atomos_netlink::nftables::sets::Refusal),
    /// An attachment's file could not be written, read or taken away, or
    /// the directory not held.
    #[error(
        "an attachment's file in the directory could not be written, read or taken away, or the \
         directory not held"
    )]
    File(#[source] std::io::Error),
    /// Another command, or a load of the ruleset, held the directory longer
    /// than a command waits.
    #[error("another command of the plugin, or a load of the ruleset, held the directory too long")]
    Busy,
    /// `STATUS` finds the set not there: the ruleset that declares it not
    /// loaded.
    #[error("the kernel holds no set of the pods' ports")]
    Unavailable,
    /// The kernel refused, or did not answer.
    #[error("the kernel's set of the pods' ports was not changed or read")]
    Kernel(#[from] kernel::Error),
    /// The set does not hold the element just added.
    #[error("the set does not hold the element added")]
    NotHeld,
    /// `CHECK` finds the file or the element not as `ADD` left it.
    #[error("the attachment's {} is not as its ADD left it", .0.word())]
    Unheld(Unheld),
}

impl Error {
    /// Its code of CNI's (`code` of an error object): the well-known ones
    /// below 100, the plugin's own from 100.
    #[must_use]
    pub fn code(&self) -> u32 {
        match self {
            Self::Request(request::Error::Version) => 1,
            Self::Environment(_) => 4,
            Self::Input(_) | Self::File(_) => 5,
            Self::Request(request::Error::Undecodable(_)) => 6,
            Self::Request(_) | Self::Lacking(_) | Self::Binding(_) | Self::Element(_) => 7,
            Self::Busy => 11,
            Self::Unavailable => 50,
            Self::Kernel(_) | Self::NotHeld => 100,
            Self::Unheld(_) => 101,
        }
    }
}

/// What the plugin prints on its standard output, and its exit status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The text printed: a result, the versions, an error object, or
    /// nothing.
    pub output: String,
    /// The exit status: 0 for success, 1 for an error object.
    pub status: u8,
}

/// An error object of CNI's.
#[derive(Debug, Serialize)]
struct Failure<'a> {
    #[serde(rename = "cniVersion")]
    version: &'a str,
    code: u32,
    #[serde(rename = "msg")]
    message: String,
}

/// The answer to `VERSION`.
#[derive(Debug, Serialize)]
struct Versions {
    #[serde(rename = "cniVersion")]
    version: &'static str,
    #[serde(rename = "supportedVersions")]
    supported: [&'static str; 2],
}

/// `value` written as JSON. The writer fails only for a map whose keys are
/// no strings or a value whose own serialisation fails, which none of the
/// plugin's answers -- strings, numbers and JSON it read -- is: the empty
/// text it would give then is never printed.
fn written(value: &impl Serialize) -> String {
    atomos_json::to_string(value).unwrap_or_default()
}

/// The configuration on the standard input, at most one byte beyond what
/// [`request::read`] takes, so that a longer one is refused there.
///
/// # Errors
///
/// The kernel's refusal to read the standard input.
pub fn standard_input() -> Result<Vec<u8>, std::io::Error> {
    let mut input = Vec::new();
    std::io::stdin()
        .take(u64::try_from(request::LONGEST + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut input)?;
    Ok(input)
}

/// The answer to the command `environment` names, its configuration
/// `input`, the kernel opened by `kernel` where the command needs it and
/// the attachments' files in `files`.
pub fn answered<K: Kernel>(
    environment: Result<Environment, environment::Error>,
    input: Result<Vec<u8>, std::io::Error>,
    kernel: impl FnOnce() -> Result<K, kernel::Error>,
    files: &dyn Files,
) -> Answer {
    let environment = match environment {
        Ok(environment) => environment,
        Err(error) => return failed(NEWEST, &error.into()),
    };
    if environment.command == Command::Version {
        return Answer {
            output: written(&Versions {
                version: NEWEST,
                supported: SUPPORTED,
            }),
            status: 0,
        };
    }
    let request = match input
        .map_err(Error::Input)
        .and_then(|input| Ok(request::read(&input)?))
    {
        Ok(request) => request,
        Err(error) => return failed(NEWEST, &error),
    };
    let attachment = environment.attachment.as_ref();
    let done = match (environment.command, attachment) {
        (Command::Add, Some(attachment)) => add(attachment, &request, kernel, files),
        (Command::Delete, Some(attachment)) => delete(attachment, &request, kernel, files),
        (Command::Check, Some(attachment)) => check(attachment, &request, kernel, files),
        (Command::Collect, _) => collect(&request, kernel, files).map(|()| String::new()),
        // `STATUS`, the one command left: a command of one attachment
        // always has one (`Environment::of`), and `VERSION` was answered.
        _ => status(kernel),
    };
    match done {
        Ok(output) => Answer { output, status: 0 },
        Err(error) => failed(&request.version, &error),
    }
}

/// The error object of `error`, in `version`.
fn failed(version: &str, error: &Error) -> Answer {
    Answer {
        output: written(&Failure {
            version,
            code: error.code(),
            message: atomos_error::said(error),
        }),
        status: 1,
    }
}

/// The bridge `request` names.
fn bridge_of(request: &Request) -> Result<&str, Error> {
    request
        .bridge
        .as_deref()
        .ok_or(Error::Lacking(Lacking::Bridge))
}

/// The previous result `request` hands on.
fn previous_of(request: &Request) -> Result<&atomos_json::Value, Error> {
    request
        .previous
        .as_ref()
        .ok_or(Error::Lacking(Lacking::Previous))
}

/// The binding `previous` says of a port of `bridge`, one of `ports`.
fn binding_of(
    previous: &atomos_json::Value,
    bridge: &str,
    ports: &BTreeSet<Vec<u8>>,
) -> Result<Binding, binding::Refusal> {
    Binding::of(previous, bridge, |name| ports.contains(name.as_bytes()))
}

/// The directory held for this command alone ([`Files::lock`]).
fn held(files: &dyn Files) -> Result<Hold, Error> {
    files.lock().map_err(|error| {
        if error.kind() == std::io::ErrorKind::WouldBlock {
            Error::Busy
        } else {
            Error::File(error)
        }
    })
}

/// `element` added to the set and read back.
fn added<K: Kernel>(kernel: &mut K, element: &Element) -> Result<(), Error> {
    kernel.add(element)?;
    if kernel
        .elements()?
        .iter()
        .any(|held| held.key == element.key)
    {
        Ok(())
    } else {
        Err(Error::NotHeld)
    }
}

/// `ADD`: the bridge made to learn no link-local source, the file, then the
/// element, read back -- the file taken away again where the element is not
/// held; the previous result printed as it was given, in the
/// configuration's version.
fn add<K: Kernel>(
    attachment: &Attachment,
    request: &Request,
    kernel: impl FnOnce() -> Result<K, kernel::Error>,
    files: &dyn Files,
) -> Result<String, Error> {
    let bridge = bridge_of(request)?;
    let previous = previous_of(request)?;
    let _held = held(files)?;
    let mut kernel = kernel()?;
    let ports = kernel.ports(bridge)?;
    let binding = binding_of(previous, bridge, &ports)?;
    let element = binding.element().map_err(Error::Element)?;
    // A frame to a link-local group (LLDP's, STP's) is taken by the bridge
    // before any of its hooks, and its source learnt: a pod could teach
    // the bridge another pod's hardware address on its own port. The
    // bridge learns no such source before a pod is held to its own.
    kernel.unlearned(bridge)?;
    let name = attachment.file_name();
    files
        .write(&name, &binding.file(attachment))
        .map_err(Error::File)?;
    if let Err(error) = added(&mut kernel, &element) {
        // The element is not held: its file goes too, so that no load of
        // the ruleset puts back what the kernel refused. Where the file
        // cannot go either, the kernel's refusal is still what is said,
        // and the runtime's `DEL` takes it away.
        let _unremoved = files.remove(&name);
        return Err(error);
    }
    // The previous result is an object, as the binding was derived from it.
    let mut result = previous.as_object().cloned().unwrap_or_default();
    result.insert("cniVersion".to_owned(), request.version.clone().into());
    Ok(written(&result))
}

/// `DEL`: the file, then the elements of the binding it holds and of the
/// one the previous result says, where it says one.
fn delete<K: Kernel>(
    attachment: &Attachment,
    request: &Request,
    kernel: impl FnOnce() -> Result<K, kernel::Error>,
    files: &dyn Files,
) -> Result<String, Error> {
    let _held = held(files)?;
    let name = attachment.file_name();
    let file = files.contents(&name).map_err(Error::File)?;
    files.remove(&name).map_err(Error::File)?;
    let mut elements = Vec::new();
    if let Some(binding) = file.as_deref().and_then(Binding::written) {
        elements.push(binding.element().map_err(Error::Element)?);
    }
    let previous = request.bridge.as_deref().zip(request.previous.as_ref());
    if elements.is_empty() && previous.is_none() {
        return Ok(String::new());
    }
    let mut kernel = kernel()?;
    if let Some((bridge, previous)) = previous {
        let ports = kernel.ports(bridge)?;
        // A previous result that binds no port of the bridge now -- an
        // `ADD` refused, a port gone -- adds nothing.
        if let Ok(binding) = binding_of(previous, bridge, &ports) {
            let element = binding.element().map_err(Error::Element)?;
            if !elements.contains(&element) {
                elements.push(element);
            }
        }
    }
    if !elements.is_empty() {
        kernel.remove(&elements)?;
    }
    Ok(String::new())
}

/// `CHECK`: the file as `ADD` wrote it, and the element in the set.
fn check<K: Kernel>(
    attachment: &Attachment,
    request: &Request,
    kernel: impl FnOnce() -> Result<K, kernel::Error>,
    files: &dyn Files,
) -> Result<String, Error> {
    let bridge = bridge_of(request)?;
    let previous = previous_of(request)?;
    let mut kernel = kernel()?;
    let ports = kernel.ports(bridge)?;
    let binding = binding_of(previous, bridge, &ports)?;
    let element = binding.element().map_err(Error::Element)?;
    let file = files
        .contents(&attachment.file_name())
        .map_err(Error::File)?;
    if file.as_deref() != Some(binding.file(attachment).as_str()) {
        return Err(Error::Unheld(Unheld::File));
    }
    if !kernel
        .elements()?
        .iter()
        .any(|held| held.key == element.key)
    {
        return Err(Error::Unheld(Unheld::Element));
    }
    Ok(String::new())
}

/// `GC`: the files of the attachments not held taken away, then the
/// elements of no port of the bridge.
fn collect<K: Kernel>(
    request: &Request,
    kernel: impl FnOnce() -> Result<K, kernel::Error>,
    files: &dyn Files,
) -> Result<(), Error> {
    let valid = request
        .valid
        .as_ref()
        .ok_or(Error::Lacking(Lacking::Valid))?;
    let bridge = bridge_of(request)?;
    let _held = held(files)?;
    let kept = valid
        .iter()
        .map(Attachment::file_name)
        .collect::<BTreeSet<_>>();
    for name in files.names().map_err(Error::File)? {
        if attachment::is_file_name(&name) && !kept.contains(&name) {
            files.remove(&name).map_err(Error::File)?;
        }
    }
    let mut kernel = kernel()?;
    let ports = kernel.ports(bridge)?;
    let stale = kernel
        .elements()?
        .into_iter()
        .filter(|element| binding::port_of(element).is_none_or(|port| !ports.contains(&port)))
        .collect::<Vec<_>>();
    if !stale.is_empty() {
        kernel.remove(&stale)?;
    }
    Ok(())
}

/// `STATUS`: ready where the set is there, not available where it is not.
fn status<K: Kernel>(kernel: impl FnOnce() -> Result<K, kernel::Error>) -> Result<String, Error> {
    if kernel()?.declared()? {
        Ok(String::new())
    } else {
        Err(Error::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};
    use std::rc::Rc;

    use atomos_firewall::socket;
    use atomos_netlink::nftables::sets::Element;

    use super::{Answer, Error, Lacking, Unheld, answered};
    use crate::attachment::Attachment;
    use crate::binding::Binding;
    use crate::directory::{Files, Hold};
    use crate::environment::{self, Command, Environment};
    use crate::kernel::{self, Kernel};

    /// The steps the commands take, in order, of both sides.
    type Steps = Rc<RefCell<Vec<String>>>;

    /// A set of the test's own: what it holds, the bridge's ports -- the
    /// seeds' `veth59fa7aa1` unless a test says others --, and whether it
    /// refuses every change, forgets what is added or is not there.
    #[derive(Debug)]
    struct Recorded {
        set: Rc<RefCell<Vec<Element>>>,
        ports: BTreeSet<Vec<u8>>,
        fault: Fault,
        steps: Steps,
    }

    /// The one fault a [`Recorded`] set shows, where it shows one.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Fault {
        /// None: it does as it is asked.
        Sound,
        /// It refuses every change, and every reading of its elements.
        Refusing,
        /// It forgets what is added.
        Forgetting,
        /// It is not there.
        Undeclared,
        /// Its bridge learns link-local sources still.
        Learning,
    }

    impl Default for Recorded {
        fn default() -> Self {
            Self {
                set: Rc::default(),
                ports: BTreeSet::from([b"veth59fa7aa1".to_vec()]),
                fault: Fault::Sound,
                steps: Steps::default(),
            }
        }
    }

    impl Kernel for Recorded {
        fn add(&mut self, element: &Element) -> Result<(), kernel::Error> {
            self.steps.borrow_mut().push("element added".to_owned());
            if self.fault == Fault::Refusing {
                return Err(socket::Error::Unanswered.into());
            }
            if self.fault != Fault::Forgetting {
                self.set.borrow_mut().push(element.clone());
            }
            Ok(())
        }

        fn remove(&mut self, elements: &[Element]) -> Result<(), kernel::Error> {
            self.steps
                .borrow_mut()
                .push(format!("{} elements taken away", elements.len()));
            self.set
                .borrow_mut()
                .retain(|held| !elements.contains(held));
            Ok(())
        }

        fn elements(&mut self) -> Result<Vec<Element>, kernel::Error> {
            if self.fault == Fault::Refusing {
                return Err(socket::Error::Unanswered.into());
            }
            Ok(self.set.borrow().clone())
        }

        fn declared(&mut self) -> Result<bool, kernel::Error> {
            Ok(self.fault != Fault::Undeclared)
        }

        fn unlearned(&mut self, bridge: &str) -> Result<(), kernel::Error> {
            assert_eq!(bridge, "cni0");
            self.steps.borrow_mut().push("bridge unlearned".to_owned());
            if self.fault == Fault::Learning {
                return Err(kernel::Error::Learning);
            }
            Ok(())
        }

        fn ports(&mut self, bridge: &str) -> Result<BTreeSet<Vec<u8>>, kernel::Error> {
            assert_eq!(bridge, "cni0");
            Ok(self.ports.clone())
        }
    }

    /// A directory of the test's own, failing every step where asked, or
    /// held by another command too long.
    #[derive(Debug, Default)]
    struct Kept {
        files: RefCell<BTreeMap<String, String>>,
        failing: bool,
        busy: bool,
        steps: Steps,
    }

    impl Kept {
        /// Its answer to a step: the kernel's refusal where it fails.
        fn step(&self, step: String) -> Result<(), std::io::Error> {
            self.steps.borrow_mut().push(step);
            if self.failing {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
            }
            Ok(())
        }
    }

    impl Files for Kept {
        fn write(&self, name: &str, contents: &str) -> Result<(), std::io::Error> {
            self.step(format!("{name} written"))?;
            self.files
                .borrow_mut()
                .insert(name.to_owned(), contents.to_owned());
            Ok(())
        }

        fn remove(&self, name: &str) -> Result<(), std::io::Error> {
            self.step(format!("{name} taken away"))?;
            self.files.borrow_mut().remove(name);
            Ok(())
        }

        fn contents(&self, name: &str) -> Result<Option<String>, std::io::Error> {
            self.step(format!("{name} read"))?;
            Ok(self.files.borrow().get(name).cloned())
        }

        fn names(&self) -> Result<Vec<String>, std::io::Error> {
            self.step("listed".to_owned())?;
            Ok(self.files.borrow().keys().cloned().collect())
        }

        fn lock(&self) -> Result<Hold, std::io::Error> {
            if self.busy {
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
            }
            if self.failing {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
            }
            Ok(Hold::alone())
        }
    }

    /// The pod the commands name.
    fn pod() -> Attachment {
        Attachment::new("4f1c0e9a", "eth0").expect("an attachment")
    }

    /// A kernel that cannot be opened: what a command that needs none is
    /// handed, which would answer it 100 if it asked.
    fn unanswered() -> Result<Recorded, kernel::Error> {
        Err(socket::Error::Unanswered.into())
    }

    /// The environment of `command`, of the pod where it is of one.
    fn asking(command: Command) -> Environment {
        Environment {
            command,
            attachment: command.of_one_attachment().then(pod),
        }
    }

    /// The answer to `command` with the configuration `input`, against
    /// `set` and `files`.
    fn run(command: Command, input: &[u8], set: Recorded, files: &Kept) -> Answer {
        answered(Ok(asking(command)), Ok(input.to_vec()), || Ok(set), files)
    }

    /// The error object an answer prints: its version, code and message.
    fn failure(answer: &Answer) -> (String, u64, String) {
        assert_eq!(answer.status, 1, "{answer:?}");
        let said: atomos_json::Value =
            atomos_json::from_str(&answer.output).expect("an error object");
        (
            said["cniVersion"].as_str().expect("a version").to_owned(),
            said["code"].as_u64().expect("a code"),
            said["msg"].as_str().expect("a message").to_owned(),
        )
    }

    /// The binding of the seed `added.json`.
    fn bound() -> Binding {
        let request = crate::request::read(&crate::seed("added.json")).expect("the seed");
        Binding::of(
            &request.previous.expect("its previous result"),
            "cni0",
            |_| true,
        )
        .expect("a binding")
    }

    /// Verifies: REQ-FIREWALL-234. Technique: scenario. Oracle: specification.
    /// Decided by: CNI 1.1.0's `ADD` and the plugin's order. `ADD` makes the
    /// bridge learn no link-local source, then writes the attachment's file,
    /// then adds the element, then reads the set back, and prints the previous
    /// result as it was given, in the configuration's version.
    #[test]
    fn add_writes_the_file_then_the_element_and_prints_the_previous_result() {
        let steps = Steps::default();
        let set = Recorded {
            steps: Rc::clone(&steps),
            ..Recorded::default()
        };
        let held = Rc::clone(&set.set);
        let files = Kept {
            steps: Rc::clone(&steps),
            ..Kept::default()
        };
        let answer = run(Command::Add, &crate::seed("added.json"), set, &files);
        assert_eq!(answer.status, 0, "{answer:?}");
        assert_eq!(
            *steps.borrow(),
            [
                "bridge unlearned",
                "4f1c0e9a.eth0.nft written",
                "element added"
            ]
        );
        let binding = bound();
        assert_eq!(
            files.files.borrow().get("4f1c0e9a.eth0.nft"),
            Some(&binding.file(&pod()))
        );
        assert_eq!(*held.borrow(), [binding.element().expect("an element")]);
        let printed: atomos_json::Value = atomos_json::from_str(&answer.output).expect("JSON");
        let request = crate::request::read(&crate::seed("added.json")).expect("the seed");
        assert_eq!(Some(printed), request.previous);
        // A configuration of 1.0.0 is answered in 1.0.0.
        let older = String::from_utf8(crate::seed("added.json"))
            .expect("text")
            .replacen("\"cniVersion\": \"1.1.0\"", "\"cniVersion\": \"1.0.0\"", 1);
        let answer = run(
            Command::Add,
            older.as_bytes(),
            Recorded::default(),
            &Kept::default(),
        );
        let printed: atomos_json::Value = atomos_json::from_str(&answer.output).expect("JSON");
        assert_eq!(printed["cniVersion"], "1.0.0");
        assert_eq!(printed["ips"][0]["address"], "10.42.0.2/24");
    }

    /// Verifies: REQ-FIREWALL-234. Technique: state-transition. Oracle: specification.
    /// Decided by: CNI 1.1.0's `DEL`, which is idempotent. `DEL` takes the file
    /// away, then the element; again, with nothing there, it does the same and
    /// succeeds; without a previous result, or with one that binds no port, it
    /// takes the file alone.
    #[test]
    fn delete_takes_the_file_then_the_element_and_is_idempotent() {
        let steps = Steps::default();
        let files = Kept {
            steps: Rc::clone(&steps),
            ..Kept::default()
        };
        files
            .files
            .borrow_mut()
            .insert("4f1c0e9a.eth0.nft".to_owned(), "line\n".to_owned());
        let held = Rc::new(RefCell::new(vec![bound().element().expect("an element")]));
        for _ in 0..2 {
            let set = Recorded {
                set: Rc::clone(&held),
                steps: Rc::clone(&steps),
                ..Recorded::default()
            };
            let answer = run(Command::Delete, &crate::seed("added.json"), set, &files);
            assert_eq!(
                answer,
                Answer {
                    output: String::new(),
                    status: 0
                }
            );
        }
        assert_eq!(
            *steps.borrow(),
            [
                "4f1c0e9a.eth0.nft read",
                "4f1c0e9a.eth0.nft taken away",
                "1 elements taken away",
                "4f1c0e9a.eth0.nft read",
                "4f1c0e9a.eth0.nft taken away",
                "1 elements taken away"
            ]
        );
        assert!(held.borrow().is_empty() && files.files.borrow().is_empty());
        for input in [
            br#"{"cniVersion": "1.1.0", "bridge": "cni0"}"#.to_vec(),
            crate::seed("two-addresses.json"),
        ] {
            steps.borrow_mut().clear();
            let set = Recorded {
                steps: Rc::clone(&steps),
                ..Recorded::default()
            };
            assert_eq!(run(Command::Delete, &input, set, &files).status, 0);
            assert_eq!(
                *steps.borrow(),
                ["4f1c0e9a.eth0.nft read", "4f1c0e9a.eth0.nft taken away"]
            );
        }
    }

    /// Verifies: REQ-FIREWALL-234. Technique: state-transition. Oracle: specification.
    /// Decided by: CNI 1.1.0's `DEL`, whose previous result may be missing. A
    /// `DEL` without a previous result takes away the element the attachment's
    /// file holds, read back before the file goes.
    #[test]
    fn delete_without_a_previous_result_takes_the_file_s_element() {
        let steps = Steps::default();
        let files = Kept {
            steps: Rc::clone(&steps),
            ..Kept::default()
        };
        let held = Rc::new(RefCell::new(Vec::new()));
        let set = Recorded {
            set: Rc::clone(&held),
            ..Recorded::default()
        };
        assert_eq!(
            run(Command::Add, &crate::seed("added.json"), set, &files).status,
            0
        );
        assert_eq!(held.borrow().len(), 1);
        steps.borrow_mut().clear();
        let set = Recorded {
            set: Rc::clone(&held),
            steps: Rc::clone(&steps),
            ..Recorded::default()
        };
        let bare = br#"{"cniVersion": "1.1.0", "bridge": "cni0"}"#;
        assert_eq!(run(Command::Delete, bare, set, &files).status, 0);
        assert_eq!(
            *steps.borrow(),
            [
                "4f1c0e9a.eth0.nft read",
                "4f1c0e9a.eth0.nft taken away",
                "1 elements taken away"
            ]
        );
        assert!(held.borrow().is_empty() && files.files.borrow().is_empty());
    }

    /// Verifies: REQ-FIREWALL-234. Technique: fault-injection. Oracle: specification.
    /// Decided by: the plugin's order. An `ADD` whose element the kernel
    /// refuses, or does not hold once added, takes away the file it wrote:
    /// nothing is left for a load of the ruleset to put back.
    #[test]
    fn a_failed_add_takes_its_file_away_again() {
        for fault in [Fault::Refusing, Fault::Forgetting] {
            let steps = Steps::default();
            let files = Kept {
                steps: Rc::clone(&steps),
                ..Kept::default()
            };
            let set = Recorded {
                fault,
                steps: Rc::clone(&steps),
                ..Recorded::default()
            };
            let answer = run(Command::Add, &crate::seed("added.json"), set, &files);
            assert_eq!(failure(&answer).1, 100);
            assert_eq!(
                *steps.borrow(),
                [
                    "bridge unlearned",
                    "4f1c0e9a.eth0.nft written",
                    "element added",
                    "4f1c0e9a.eth0.nft taken away"
                ]
            );
            assert!(files.files.borrow().is_empty());
        }
    }

    /// Verifies: REQ-FIREWALL-234. Technique: fault-injection. Oracle: specification.
    /// Decided by: Linux's `br_handle_frame`, which learns a link-local frame's
    /// source before any hook of the bridge. A bridge that cannot be made to
    /// learn no link-local source refuses `ADD` with the plugin's code 100
    /// before the file or the element.
    #[test]
    fn add_is_refused_before_the_file_where_the_bridge_learns_still() {
        let steps = Steps::default();
        let files = Kept {
            steps: Rc::clone(&steps),
            ..Kept::default()
        };
        let set = Recorded {
            fault: Fault::Learning,
            steps: Rc::clone(&steps),
            ..Recorded::default()
        };
        let answer = run(Command::Add, &crate::seed("added.json"), set, &files);
        let (_, code, message) = failure(&answer);
        assert_eq!(code, 100);
        assert!(message.contains("link-local"), "{message}");
        assert_eq!(*steps.borrow(), ["bridge unlearned"]);
        assert!(files.files.borrow().is_empty());
    }

    /// Verifies: REQ-FIREWALL-233. Technique: scenario. Oracle: reference.
    /// Decided by: upstream's `bandwidth` plugin, which appends its IFB device
    /// to the result. A result that names the `bandwidth` plugin's device
    /// beside the pod's port is added by the port the kernel says is the
    /// bridge's.
    #[test]
    fn add_binds_the_bridge_s_port_beside_the_bandwidth_plugin_s_device() {
        let held = Rc::new(RefCell::new(Vec::new()));
        let set = Recorded {
            set: Rc::clone(&held),
            ..Recorded::default()
        };
        let answer = run(
            Command::Add,
            &crate::seed("bandwidth.json"),
            set,
            &Kept::default(),
        );
        assert_eq!(answer.status, 0, "{answer:?}");
        assert_eq!(*held.borrow(), [bound().element().expect("an element")]);
    }

    /// Verifies: REQ-FIREWALL-234. Technique: partition. Oracle: specification.
    /// Decided by: CNI 1.1.0's error code 11. A directory another holds too
    /// long answers `ADD`, `DEL` and `GC` with 11, try again later, before
    /// anything is changed.
    #[test]
    fn a_directory_held_too_long_is_answered_try_again_later() {
        for (command, seed) in [
            (Command::Add, "added.json"),
            (Command::Delete, "added.json"),
            (Command::Collect, "collected.json"),
        ] {
            let files = Kept {
                busy: true,
                ..Kept::default()
            };
            let answer = run(command, &crate::seed(seed), Recorded::default(), &files);
            assert_eq!(failure(&answer).1, 11, "{command:?}");
            assert!(files.steps.borrow().is_empty());
        }
    }

    /// Verifies: REQ-FIREWALL-234. Technique: decision-table. Oracle: specification.
    /// Decided by: CNI 1.1.0's `CHECK`. `CHECK` succeeds where the file holds
    /// what `ADD` wrote and the set the element; a file missing or of another
    /// line, or an element missing, fails it with the plugin's code 101.
    #[test]
    fn check_fails_where_the_file_or_the_element_is_not_what_add_left() {
        let binding = bound();
        let element = binding.element().expect("an element");
        let written = binding.file(&pod());
        for (file, holds, code) in [
            (Some(written.as_str()), true, None),
            (None, true, Some("file")),
            (Some("# another\n"), true, Some("file")),
            (Some(written.as_str()), false, Some("element")),
        ] {
            let files = Kept::default();
            if let Some(file) = file {
                files
                    .files
                    .borrow_mut()
                    .insert(pod().file_name(), file.to_owned());
            }
            let set = Recorded {
                set: Rc::new(RefCell::new(if holds {
                    vec![element.clone()]
                } else {
                    Vec::new()
                })),
                ..Recorded::default()
            };
            let answer = run(Command::Check, &crate::seed("added.json"), set, &files);
            match code {
                None => assert_eq!(
                    answer,
                    Answer {
                        output: String::new(),
                        status: 0
                    }
                ),
                Some(what) => {
                    let (_, said_code, message) = failure(&answer);
                    assert_eq!(said_code, 101);
                    assert!(message.contains(what), "{message}");
                }
            }
        }
    }

    /// Verifies: REQ-FIREWALL-234. Technique: scenario. Oracle: specification.
    /// Decided by: CNI 1.1.0's `GC`. `GC` keeps the files of the attachments
    /// the runtime still holds and every file of another program's, takes away
    /// the others; then takes from the set every element whose port is no port
    /// of the bridge now, and those of another key, and keeps the rest; with
    /// nothing stale it takes nothing away.
    #[test]
    fn gc_takes_away_what_no_held_attachment_or_port_names() {
        let steps = Steps::default();
        let files = Kept {
            steps: Rc::clone(&steps),
            ..Kept::default()
        };
        for name in [
            "4f1c0e9a.eth0.nft",
            "77ab01c2.eth0.nft",
            "dead0001.eth0.nft",
            "own.nft",
            "notes.txt",
        ] {
            files
                .files
                .borrow_mut()
                .insert(name.to_owned(), String::new());
        }
        let current = bound().element().expect("an element");
        let mut gone = current.clone();
        gone.key[..4].copy_from_slice(b"vetx");
        let foreign = Element {
            key: vec![1, 2, 3, 4],
            ends: false,
            timeout: None,
        };
        let held = Rc::new(RefCell::new(vec![current.clone(), gone, foreign]));
        let set = Recorded {
            set: Rc::clone(&held),
            ports: BTreeSet::from([b"veth59fa7aa1".to_vec(), b"vethother".to_vec()]),
            steps: Rc::clone(&steps),
            ..Recorded::default()
        };
        let answer = run(
            Command::Collect,
            &crate::seed("collected.json"),
            set,
            &files,
        );
        assert_eq!(
            answer,
            Answer {
                output: String::new(),
                status: 0
            }
        );
        assert_eq!(
            files.files.borrow().keys().collect::<Vec<_>>(),
            [
                "4f1c0e9a.eth0.nft",
                "77ab01c2.eth0.nft",
                "notes.txt",
                "own.nft"
            ]
        );
        assert_eq!(*held.borrow(), std::slice::from_ref(&current));
        assert_eq!(
            *steps.borrow(),
            [
                "listed",
                "dead0001.eth0.nft taken away",
                "2 elements taken away"
            ]
        );
        steps.borrow_mut().clear();
        let set = Recorded {
            set: Rc::clone(&held),
            ports: BTreeSet::from([b"veth59fa7aa1".to_vec()]),
            steps: Rc::clone(&steps),
            ..Recorded::default()
        };
        assert_eq!(
            run(
                Command::Collect,
                &crate::seed("collected.json"),
                set,
                &files
            )
            .status,
            0
        );
        assert_eq!(*steps.borrow(), ["listed"]);
    }

    /// Verifies: REQ-FIREWALL-234. Technique: partition. Oracle: specification.
    /// Decided by: CNI 1.1.0's `VERSION` and `STATUS`. `VERSION` names the
    /// versions spoken, whatever the input; `STATUS` answers ready with nothing
    /// printed where the set is there, and 50, not available, where it is not.
    #[test]
    fn version_names_the_versions_and_status_answers_ready() {
        let answer = answered(
            Ok(asking(Command::Version)),
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)),
            unanswered,
            &Kept::default(),
        );
        assert_eq!(
            answer,
            Answer {
                output: r#"{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}"#
                    .to_owned(),
                status: 0
            }
        );
        let answer = run(
            Command::Status,
            br#"{"cniVersion": "1.1.0"}"#,
            Recorded::default(),
            &Kept::default(),
        );
        assert_eq!(
            answer,
            Answer {
                output: String::new(),
                status: 0
            }
        );
        let undeclared = Recorded {
            fault: Fault::Undeclared,
            ..Recorded::default()
        };
        let answer = run(
            Command::Status,
            br#"{"cniVersion": "1.1.0"}"#,
            undeclared,
            &Kept::default(),
        );
        let (_, code, message) = failure(&answer);
        assert_eq!(code, 50);
        assert!(message.contains("no set"), "{message}");
    }

    /// Verifies: REQ-FIREWALL-234. Technique: decision-table. Oracle: specification.
    /// Decided by: CNI 1.1.0's error codes. Each failure is an error object
    /// with its code -- 1 for a version not spoken, 4 for the environment, 5
    /// for the input or a file, 6 for what cannot be decoded, 7 for what the
    /// configuration lacks or a result that binds no port, 100 for the kernel's
    /// refusal or an element not held -- in the configuration's version, or the
    /// newest before one is read; and every error says what failed.
    #[test]
    fn each_failure_is_an_error_object_with_its_code() {
        let added = crate::seed("added.json");
        let refused_environment = answered(
            Err(environment::Error::Missing(environment::COMMAND)),
            Ok(added.clone()),
            unanswered,
            &Kept::default(),
        );
        let (version, code, message) = failure(&refused_environment);
        assert_eq!((version.as_str(), code), ("1.1.0", 4));
        assert!(message.contains("CNI_COMMAND"), "{message}");
        let unread = answered(
            Ok(asking(Command::Add)),
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)),
            unanswered,
            &Kept::default(),
        );
        assert_eq!(failure(&unread).1, 5);
        let older = String::from_utf8(added.clone()).expect("text").replacen(
            "\"cniVersion\": \"1.1.0\"",
            "\"cniVersion\": \"1.0.0\"",
            1,
        );
        for (command, input, code, version) in [
            (Command::Add, &b"{"[..], 6, "1.1.0"),
            (Command::Add, br#"{"cniVersion": "0.4.0"}"#, 1, "1.1.0"),
            (
                Command::Add,
                br#"{"cniVersion": "1.0.0", "bridge": "cni0"}"#,
                7,
                "1.0.0",
            ),
            (
                Command::Add,
                br#"{"cniVersion": "1.1.0", "prevResult": {}}"#,
                7,
                "1.1.0",
            ),
            (
                Command::Check,
                &crate::seed("two-addresses.json"),
                7,
                "1.1.0",
            ),
            (
                Command::Collect,
                br#"{"cniVersion": "1.1.0", "bridge": "cni0"}"#,
                7,
                "1.1.0",
            ),
            (
                Command::Collect,
                br#"{"cniVersion": "1.1.0", "cni.dev/valid-attachments": []}"#,
                7,
                "1.1.0",
            ),
            (Command::Add, older.as_bytes(), 100, "1.0.0"),
        ] {
            let set = Recorded {
                fault: Fault::Refusing,
                ..Recorded::default()
            };
            let answer = run(command, input, set, &Kept::default());
            let (said_version, said_code, _) = failure(&answer);
            assert_eq!(
                (said_version.as_str(), said_code),
                (version, code),
                "{}",
                String::from_utf8_lossy(input)
            );
        }
        let element = Error::Element(atomos_netlink::nftables::sets::Refusal::KeySize);
        assert_eq!(element.code(), 7);
        assert_ne!(atomos_error::said(&element), "");
        assert_eq!(
            [Lacking::Bridge, Lacking::Previous, Lacking::Valid].map(Lacking::word),
            ["bridge", "prevResult", "cni.dev/valid-attachments"]
        );
        assert_eq!(
            [Unheld::File, Unheld::Element].map(Unheld::word),
            ["file", "element"]
        );
    }

    /// Verifies: REQ-FIREWALL-234. Technique: fault-injection. Oracle: specification.
    /// Decided by: CNI 1.1.0's error codes. A file that cannot be written fails
    /// before the kernel is opened, 5 at every command that writes or reads
    /// one; a kernel that cannot be opened, or forgets an element it was given,
    /// fails the command with 100.
    #[test]
    fn a_failing_file_or_kernel_fails_the_command_with_its_code() {
        let added = crate::seed("added.json");
        let answer = answered(
            Ok(asking(Command::Add)),
            Ok(added.clone()),
            unanswered,
            &Kept {
                failing: true,
                ..Kept::default()
            },
        );
        assert_eq!(failure(&answer).1, 5);
        for command in [Command::Delete, Command::Check] {
            let answer = run(
                command,
                &added,
                Recorded::default(),
                &Kept {
                    failing: true,
                    ..Kept::default()
                },
            );
            assert_eq!(failure(&answer).1, 5, "{command:?}");
        }
        let answer = run(
            Command::Collect,
            &crate::seed("collected.json"),
            Recorded::default(),
            &Kept {
                failing: true,
                ..Kept::default()
            },
        );
        assert_eq!(failure(&answer).1, 5);
        let answer = answered(
            Ok(asking(Command::Add)),
            Ok(added.clone()),
            unanswered,
            &Kept::default(),
        );
        assert_eq!(failure(&answer).1, 100);
        let forgetting = Recorded {
            fault: Fault::Forgetting,
            ..Recorded::default()
        };
        let answer = run(Command::Add, &added, forgetting, &Kept::default());
        let (_, code, message) = failure(&answer);
        assert_eq!(code, 100);
        assert!(message.contains("does not hold"), "{message}");
        // A pod's file in place, and a kernel that cannot dump its set.
        let files = Kept::default();
        assert_eq!(
            run(Command::Add, &added, Recorded::default(), &files).status,
            0
        );
        let refusing = Recorded {
            fault: Fault::Refusing,
            ..Recorded::default()
        };
        let answer = run(Command::Check, &added, refusing, &files);
        assert_eq!(failure(&answer).1, 100);
    }
}

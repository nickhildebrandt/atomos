# Specification: the namespace of atomos's names

The requirements of the one namespace every name atomos coins is built
from -- the owner's Q-417, [decision
0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md)
-- each once, with a stable identifier that is never reused (decision
0259). A test names the requirement it verifies in the first line of its
doc comment, as `Verifies: REQ-NAMESPACE-<n>`. A name outside the
namespace is a defect of interoperability and of the project's identity,
not of security: its integrity level is major. The names atomos coins
elsewhere -- D-Bus interfaces, errors and object paths, application
identifiers, GSettings schemas, the website's URIs -- are not built from it
yet: roadmap M0.49 builds them, and its requirements come with it.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-NAMESPACE-1 | The project's domain shall be `atomos.ts13.de`, and its reverse-domain form `de.ts13.atomos`, the domain's labels in the other order, each spelled once, in `atomos-namespace`, and every name of atomos's own that REQ-NAMESPACE-4 to -6 hold shall be built from that spelling. | Q-417; [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md) | in force | maintainability.modifiability | major | test: partition |
| REQ-NAMESPACE-2 | A name of atomos's own in reverse-domain notation shall be the reverse domain and its parts, built from the namespace, at most 255 bytes, every element a letter or an underscore followed by letters, digits and underscores; a name that is not shall be refused as the program is compiled, saying which rule it breaks. | Q-417; [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); the D-Bus specification, "Valid names" | in force | compatibility.interoperability | major | test: partition, boundary, syntax |
| REQ-NAMESPACE-3 | A name a standard defines shall be made only naming that standard, and shall be refused where it is not within the standard's namespace. | [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md) | in force | compatibility.interoperability | major | test: boundary, syntax |
| REQ-NAMESPACE-4 | A Varlink service shall serve only an interface named by a reverse-domain name of Varlink's grammar, without an underscore, whose description declares that name in its first line that is neither empty nor a comment. | [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); [0136](../decisions/0136-varlink-synchronous-for-the-network-manager-s-model.md); the Varlink specification, "Interface" | in force | functional.correctness | major | test: partition, syntax |
| REQ-NAMESPACE-5 | A program shall ask a D-Bus bus only for a reverse-domain name, atomos's own or a standard's. | [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); [0150](../decisions/0150-atomos-dbus.md) | in force | compatibility.interoperability | major | test: partition, fault-injection |
| REQ-NAMESPACE-6 | Every Varlink interface atomos coins shall be within `de.ts13.atomos`, and its service's socket shall be the interface's name in the program's runtime directory, `/run/<program>/<interface>`, built by one macro for the service and its clients alike; every Varlink description a crate ships shall declare first a name within atomos's namespace or a standard's and be named by it, and every socket unit a crate ships that listens at a path shall listen at such a socket of an interface a description declares. | Q-417; [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md) | in force | compatibility.interoperability | major | test: partition, boundary |
| REQ-NAMESPACE-7 | If the session's bus does not give the compositor its name (the bus refuses it, or another connection holds it), then the compositor shall serve none of its privileged interfaces, and shall say why as the bus answered: the bus's own error, or its answer to `RequestName`. | [0219](../decisions/0219-the-compositor-s-privileged-interfaces.md); [0150](../decisions/0150-atomos-dbus.md); CONTRIBUTING §5d rule 39 | in force | reliability.fault-tolerance | major | test: partition, fault-injection |
| REQ-NAMESPACE-14 | Every place atomos says where the project is reached -- the repository's security policy, `security.txt`'s `Contact`, os-release's `BUG_REPORT_URL`, every page of the website and the host package's maintainer -- shall name the project's one contact address, `atomos_namespace::ADDRESS`, in the form its format takes, and no other address. | Q-420; Q-611 | in force | functional.correctness | major | test: partition |

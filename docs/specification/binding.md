# Specification: binding a C library

The requirements of what every binding of a C library shares
(`atomos-foreign`, decision 0422 section 5), each once, with a stable
identifier that is never reused (decision 0259: the test strategy's
specification, a page per area). A test names the requirement it verifies
in the first line of its doc comment, as `Verifies: REQ-BINDING-<n>`. A
panic that unwound into a C library would be undefined behaviour, and a
panic lost would hide a defect: the requirements are major, as a failure
ends the program that called the library, visibly.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-BINDING-1 | When a callback's body runs contained and returns, the containment shall answer what the body answered and keep nothing; if the body panics, then the containment shall answer the failure value the binding gives, keep the first panic of the call with its payload, and resume exactly that payload once, when the binding resumes it after the foreign call has returned. | [0422](../decisions/0422-one-standard-for-binding-a-c-library.md) | in force | reliability.fault-tolerance | major | test: property, partition |
| REQ-BINDING-2 | A foreign call's failure shall name the C function that failed, the code the library answered or set, of any C integer type without loss, and the library's text for it, where it has one. | [0422](../decisions/0422-one-standard-for-binding-a-c-library.md) | in force | functional.correctness | major | test: partition, boundary |
| REQ-BINDING-3 | If a text handed to a C library holds a NUL, then the conversion shall refuse it, naming the byte of its first NUL; a text without one shall be handed over byte for byte, ended by one NUL. | [0422](../decisions/0422-one-standard-for-binding-a-c-library.md) | in force | functional.correctness | major | test: boundary, property |
| REQ-BINDING-4 | If a C string a library hands back is not UTF-8, then the reading shall refuse it, naming its first byte that is no part of a character; a C string that is UTF-8 shall be read as it is. | [0422](../decisions/0422-one-standard-for-binding-a-c-library.md) | in force | functional.correctness | major | test: boundary, property |
| REQ-BINDING-6 | When a library takes a block through its allocator hooks, the account of its stream shall hold the block's bytes until the library gives it back and keep the most it held at once; if the block would make it hold more than its bound, then the account shall refuse it, hold nothing more, and say that its bound refused, so that the library's failure is told apart from memory the machine has not. | [0422](../decisions/0422-one-standard-for-binding-a-c-library.md) | in force | performance.resource-utilisation | major | test: boundary, property |

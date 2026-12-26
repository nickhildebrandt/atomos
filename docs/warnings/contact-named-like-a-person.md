# contact-named-like-a-person

**An emergency contact reads like a person's name.** · Category:
configuration sense · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the configuration](README.md#acknowledging-a-finding),
the project's file, where `emergency_contacts` is written, once for each
value, its `subject` the contact's duty or mail address.

## What it says

An entry of the project's `emergency_contacts` has a `duty` that reads like
a person's name (Q-504): two or three words, each a capital followed by
small letters alone -- `Anna Weber`, `Maria Lopez Garcia`; or a `mail`
whose mailbox does: two or three words of letters alone, of two letters at
least each, joined by dots -- `anna.weber@example.org`. Said at that
value's line, for every machine of the project.

## Why it is held

A contact is written by the duty whoever is reached holds -- `IT service
desk`, `Network operations on call` -- and never by a person's name: the
project's history keeps every version of its files, and holds no person's
name (Q-489); the administrators' names and mail stay in their signed list
alone, for accountability. A duty also stays right when the person who holds
it moves on, and a name does not.

The test is a heuristic, and so a warning rather than a refusal. It catches
a duty written with a capital on each word, `Network Operations`, and a
mailbox of dotted words, `network.operations@`, which are written as a
sentence or with a hyphen instead, or acknowledged; it does not catch a
name with a particle in small letters, `Jan de Vries`, a name of one word
or of four, a duty with a word all in capitals, `IT Service Desk`, or a
mailbox with an initial, `a.weber@`.

## What to do

Write the duty the contact holds, as a sentence, with its phone and mail
those of the duty -- a service desk's number, a shared mailbox:

```yaml
emergency_contacts:
  - duty: IT service desk
    phone: +49 30 5550100
    mail: desk@example.org
```

Where the duty is named so and is no person's name, acknowledge the warning
with why:

```yaml
acknowledge:
  - warning: contact-named-like-a-person
    subject: Network Operations
    digest: <the digest its refusal says>
    because: the duty is the team's name, written as the organisation writes it
```

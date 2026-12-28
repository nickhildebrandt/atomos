# What the readers servers read forms with read

The reference the differential tests of `atomos_uri::form`
(`tests/form.rs`) are held to (roadmap M5.223, REQ-FORMAT-271 and -272):
`corpus.tsv`, the forms, a row a case (its name, its kind, its content type
and its body in hexadecimal), and `readings.tsv`, what Werkzeug, Starlette,
Go's net/http, PHP, busboy and the URL Standard's `URLSearchParams` read of
each, recorded once, on 2026-12-28, in a throwaway Debian 13 guest.

They were recorded beside the multipart bodies, by one run: the readers'
versions, the tables' form and the programs and commands that record them
again are in `crates/atomos-http/tests/fixtures/multipart/README.md`.

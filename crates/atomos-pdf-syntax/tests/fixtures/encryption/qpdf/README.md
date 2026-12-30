# Encrypted documents written and read by qpdf

Documents encrypted by qpdf 12.2.0 (Debian trixie's `qpdf` and `libqpdf30`
12.2.0-1, under Apache-2.0) from one plain input, with what qpdf says of
each: the reference that the security handlers' tests (roadmap M22.189,
decision 0254) hold the engine's key derivations and decryption to. qpdf is
never installed on a build machine and never called by a test: these files
were made once, on 2026-12-27, by the same qpdf 12.2.0 unpacked, never
installed, into a build VM's scratch directory (`apt-get download qpdf
libqpdf30`, SHA-256 `c3971a154f25854865547037b0316f445e2f5573d9721ea4386b48bc48f1ea04`
and `913cb4ff2ff58c7ffb8ec0f6883d6d04a63c06bf6e55408d15f9ca23fa038812`,
the packages `../../qpdf/README.md` names, then `dpkg-deb -x` and
`LD_LIBRARY_PATH` to the unpacked library), which was removed after the run.

The input, `plain.pdf`, was written for this comparison by the block's lab:
a PDF 1.7 file of one page whose content stream shows `Hello, encrypted
world`, an `/Info` dictionary with `/Title (Plain)`, an uncompressed XMP
`/Metadata` stream, a classic cross-reference table and an `/ID` of
`<0123456789abcdef0123456789abcdef>` twice.

Each output was written by

    qpdf --static-id --object-streams=disable <encryption> plain.pdf <f>

(`--object-streams=generate` for `r6-aes-256-object-streams.pdf`), with
`--allow-weak-crypto` for the RC4 and AES-128 files. `--static-id` keeps the
input's first `/ID` and writes qpdf's fixed second one,
`<31415926535897932384626433832795>`. qpdf 12.2.0 has no
`--static-aes-nonce`, so the AES initialisation vectors and the R6 salts are
random: running the commands again writes other bytes with the same
meaning, and these files are the reference as made.

| File | `<encryption>` | `/V` `/R`, `/Length` | Cipher (qpdf's `--show-encryption`) | File key (`--show-encryption-key`) |
| --- | --- | --- | --- | --- |
| `r2-rc4-40.pdf` | `--encrypt --user-password=user --owner-password=owner --bits=40 --` | 1, 2, 40 | RC4 | `c65fb88361` |
| `r3-rc4-128.pdf` | `... --bits=128 --use-aes=n --` | 2, 3, 128 | RC4 | `7804df64eb2d3c077e4fef62f2550c94` |
| `r4-rc4-128.pdf` | `... --bits=128 --use-aes=n --force-V4 --` | 4, 4, 128 (`/StdCF` `/V2`) | RC4 | `7804df64eb2d3c077e4fef62f2550c94` |
| `r4-aes-128.pdf` | `... --bits=128 --use-aes=y --` | 4, 4, 128 (`/StdCF` `/AESV2`) | AESv2 | `7804df64eb2d3c077e4fef62f2550c94` |
| `r4-aes-128-cleartext-metadata.pdf` | `... --bits=128 --use-aes=y --cleartext-metadata --` | 4, 4, 128, `/EncryptMetadata false` | AESv2 | `9eee2f0c36fbef87c947af22c04e3223` |
| `r6-aes-256.pdf` | `--encrypt --user-password=user --owner-password=owner --bits=256 --` | 5, 6, 256 (`/StdCF` `/AESV3`) | AESv3 | `7014dc9d17c66b71ba054fde79d9bf860fd5fce40d1e13d7c11220d665def475` |
| `r6-aes-256-empty-user.pdf` | `... --user-password= ...` | 5, 6, 256 | AESv3 | `37eecb5d484ccd5bcf0cbc97c186c20d2ab90530087df1350022d0cac7345e0a` |
| `r6-aes-256-unicode.pdf` | `... --user-password=p\u00e4ssw\u00f6rd ...` (its UTF-8) | 5, 6, 256 | AESv3 | `825f5aae68bc741c5988e4bd1c55101971f67b3e9ce4f499c5ef74966a32935c` |
| `r6-aes-256-object-streams.pdf` | as `r6-aes-256.pdf`, object streams generated (a cross-reference stream) | 5, 6, 256 | AESv3 | `522b1b8c3d0bc0dc6e2971cc49b495c8211a4606d1471b6d043d2a17c5f37548` |

The R3, R4 RC4 and R4 AES-128 files share one key: Algorithm 2 is the same
for all three over the same passwords, `/P` and `/ID`; `/EncryptMetadata
false` adds `FF FF FF FF` to its input and changes it. All `/P` are -4.

For each `<f>` the run then wrote

    qpdf --show-encryption --show-encryption-key --password=<user> <f>  > <f>.encryption.txt
    qpdf --show-encryption --show-encryption-key --password=owner <f>   > <f>.owner.txt
    qpdf --password=<user> --decrypt --qdf --object-streams=disable --static-id <f> <f>.decrypted.pdf

where `<user>` is `user`, the empty password for the empty-user file and
`p\u00e4ssw\u00f6rd` (U+00E4 and U+00F6, as UTF-8) for the Unicode one. The `.decrypted.pdf` files are qpdf's QDF
form of the decrypted objects (each holds the page's text and the title):
the oracle of what each object decrypts to. `r6-aes-256.pdf.wrong.txt` is
qpdf's answer to the password `wrong` ("Incorrect password supplied").
Every command exited 0, and no decryption wrote to standard error.
`r6-aes-256-unicode.pdf.encryption.txt` names its user's password as
qpdf printed it, in UTF-8, written here with the two letters escaped
(`\u00e4`, `\u00f6`), as the repository's text is ASCII (CONTRIBUTING §1);
its checksum is of the file as kept.

Every file key in the table was derived again at the time, independently of
qpdf, from each file's `/Encrypt` dictionary and `/ID` by ISO 32000-2's
Algorithm 2 (R2 to R4) and Algorithms 2.A and 2.B (R6), written for the
check over Python's MD5 and SHA-2 and OpenSSL 3.5's AES; all nine agreed.

qpdf writes no AES-256-GCM (ISO/TS 32003, `/V 6`, `/AESV4`): this directory
has no reference for it. `SHA256SUMS` holds the SHA-256 of every input and
output.

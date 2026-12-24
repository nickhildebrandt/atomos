# Attribution

The two word lists this crate ships, `data/words/en.txt` and
`data/words/de.txt`, are published by others. The crate's code is atomos's
own, under Apache-2.0; the lists are data the compiler reads, each byte for
byte as its source publishes it.

## The lists

| File | List | Source | SHA-256 of the file | Licence |
|---|---|---|---|---|
| `data/words/en.txt` | BIP-39's English list, 2,048 words | <https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt> | `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda` | MIT (BIP-39's header: "License: MIT") |
| `data/words/de.txt` | dys2p's `de-2048-v1`, 2,048 German words | <https://github.com/dys2p/wordlists-de> | `7965dc8c6b413ccb635d3021043365e18df0367bf5413a50a069a98addfe4e1d` | multi-licensed under the Unlicense, CC0 and BSD-3-Clause; atomos takes BSD-3-Clause |

The compiler holds each list to what the engine relies on (`src/words.rs`):
2,048 words of three to eight lower-case ASCII letters, sorted, and told
apart by their first four letters. Their authors are named here as the
origin only; none of them endorses atomos.

## The MIT License, for BIP-39's English list

BIP-39 was written by Marek Palatinus, Pavol Rusnak, Aaron Voisine and Sean
Bowe (created 2013-09-10) and is published under the MIT License.

```text
MIT License

Copyright (c) 2013 Marek Palatinus, Pavol Rusnak, Aaron Voisine, Sean Bowe

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## The BSD 3-Clause License, for dys2p's German list

```text
BSD 3-Clause License

Copyright (c) dys2p, the authors of https://github.com/dys2p/wordlists-de

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

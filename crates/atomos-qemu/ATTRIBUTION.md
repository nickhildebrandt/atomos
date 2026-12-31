# Attribution

This crate is atomos's own (Apache-2.0). Two files in it are another's,
test fixtures its variables test reads:

- `tests/fixtures/debian-ovmf/OVMF_VARS_4M.snakeoil.fd` (SHA-256
  `e875a265aabb3fa97d34583ed3ab70a898062dbde42e374c42d37686e90be8d4`) and
- `tests/fixtures/debian-ovmf/OVMF_VARS_4M.ms.fd` (SHA-256
  `0d12f9839018a68f4b13c9819cbf607b8b62d566f9c9dd7966550d93335f06b2`)

are `/usr/share/OVMF/OVMF_VARS_4M.snakeoil.fd` and
`/usr/share/OVMF/OVMF_VARS_4M.ms.fd` of Debian's binary package
`ovmf 2025.02-8+deb13u1` (`ovmf_2025.02-8+deb13u1_all.deb`, SHA-256
`78e0d54df11fc77406cb7a0bc9a39e5bca6d1cbe06556b91d9a73491c52decdf`, from
<https://deb.debian.org/debian/pool/main/e/edk2/>), byte for byte. Each is
an OVMF variable store that edk2's own `EnrollDefaultKeys`, built from
edk2's sources by Debian's packaging, enrolled and booted: the first with
Debian's snakeoil test certificate in PK, KEK and db, the second with
Microsoft's keys. The variables test holds a store atomos's writer enrols
to the first, variable by variable, and reads both whole
(`tests/variables.rs`). atomos's own OVMF makes no enrolled store; these
two are the oracle of edk2's enrolment and are used for nothing else.
Moving to a later Debian build is replacing both files with that
package's and this paragraph's version and digests.

## Licence

edk2 is licensed under the BSD-2-Clause-Patent licence. Its notice, as
`License.txt` of edk2 at `60c71ec6935d309e7fb85b0ec2342cc44046840a` says
it:

    Copyright (c) 2019, TianoCore and contributors.  All rights reserved.
    
    SPDX-License-Identifier: BSD-2-Clause-Patent
    
    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:
    
    1. Redistributions of source code must retain the above copyright notice,
       this list of conditions and the following disclaimer.
    
    2. Redistributions in binary form must reproduce the above copyright notice,
       this list of conditions and the following disclaimer in the documentation
       and/or other materials provided with the distribution.
    
    Subject to the terms and conditions of this license, each copyright holder
    and contributor hereby grants to those receiving rights under this license
    a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable
    (except for failure to satisfy the conditions of this license) patent
    license to make, have made, use, offer to sell, sell, import, and otherwise
    transfer this software, where such license applies only to those patent
    claims, already acquired or hereafter acquired, licensable by such copyright
    holder or contributor that are necessarily infringed by:
    
    (a) their Contribution(s) (the licensed copyrights of copyright holders and
        non-copyrightable additions of contributors, in source or binary form)
        alone; or
    
    (b) combination of their Contribution(s) with the work of authorship to
        which such Contribution(s) was added by such copyright holder or
        contributor, if, at the time the Contribution is added, such addition
        causes such combination to be necessarily infringed. The patent license
        shall not apply to any other combinations which include the
        Contribution.
    
    Except as expressly stated above, no rights or licenses from any copyright
    holder or contributor is granted under this license, whether expressly, by
    implication, estoppel or otherwise.
    
    DISCLAIMER
    
    THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
    AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
    IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
    ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS BE
    LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
    CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.

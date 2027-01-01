/* SPDX-License-Identifier: Apache-2.0
 *
 * The TPM Software Stack's headers raw/ffi.rs is generated from, by
 * bindgen, with the allowlist in bindings.list (the command is in
 * raw/ffi.rs's header): Debian 13's libtss2-dev, tpm2-tss 4.1, under
 * /usr/include/tss2 -- the Enhanced System API (ESAPI), the marshalling of
 * TPM 2.0's structures, the decoding of its response codes and the layout
 * of a transmission interface (TCTI), whose headers share the types of
 * tss2_tpm2_types.h and so are one binding (decision 0422 section 1.1).
 * The transmission interface is atomos's own (src/transport): the header
 * gives its context's common part and its callbacks' types, and nothing of
 * tpm2-tss's loader is linked.
 */
#include <tss2/tss2_esys.h>
#include <tss2/tss2_mu.h>
#include <tss2/tss2_rc.h>
#include <tss2/tss2_tcti.h>

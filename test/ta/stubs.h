/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Stubs for the TPM library, NV, PPI and platform code below the real
 * fTPM.c entry points in the native host tests (test/revoke, test/response).
 */
#ifndef TA_STUBS_H
#define TA_STUBS_H

#include <stdbool.h>
#include <stdint.h>

#define TPM_HDR		10	/* sizeof(TPM2_RESPONSE_HEADER) */
#define TPM_RC_FAILURE	0x101

/* Entries into TPM, NV or PPI code: any stub below. */
extern unsigned tpm_calls;

/*
 * _plat__RunCommand answers with stub_response(stub_resp_len, 0) and models
 * the two ms-tpm-20-ref behaviours the response contract depends on: a
 * response that does not fit the capacity it is given fails
 * pAssert(parameterSize <= maxResponse) (ExecCommand.c:308) and latches
 * failure mode; in failure mode TpmFail.c builds a 10-byte TPM_RC_FAILURE
 * response in its own static buffer and repoints *response to it.
 */
extern uint32_t stub_resp_len;
extern bool stub_failure_mode;

/* A 'len'-byte response with header paramSize 'len' and code 'rc'. */
void stub_response(uint8_t *p, uint32_t len, uint32_t rc);

#endif /* TA_STUBS_H */

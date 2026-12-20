// SPDX-License-Identifier: BSD-2-Clause
/*
 * Host test of TA_FTPM_REVOKE against the real fTPM.c entry points, with
 * the TPM library, NV and PPI replaced by the counting stubs of test/ta.
 *
 * After revocation: SUBMIT and EMULATE_PPI (built enabled here) return
 * TEE_ERROR_ACCESS_DENIED without reaching any stub and without writing
 * the client buffer or its size; REVOKE stays TEE_SUCCESS (idempotent);
 * new sessions are denied; closing a session still works.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <tee_internal_api.h>

#include "check.h"
#include "fTPM.h"
#include "stubs.h"

#define FILL		0xA5
#define CAP		1024

static const uint8_t kGetTestResult[] = { 0x80, 0x01, 0, 0, 0, 0x0a,
					  0, 0, 0x01, 0x7c };
static const uint8_t kPpi[] = { 0, 0, 0, 2 };	/* FunctionIndex 2 */
static uint8_t cmd[sizeof(kGetTestResult)];
static uint8_t out[CAP];

static const uint32_t kMemrefTypes =
	TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_MEMREF_INOUT,
			TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE);
static const uint32_t kNoneTypes = TA_ALL_PARAM_TYPE(TEE_PARAM_TYPE_NONE);

static TEE_Result invoke(uint32_t id, const uint8_t *in, uint32_t len,
			 TEE_Param p[4])
{
	memset(p, 0, 4 * sizeof(*p));
	memcpy(cmd, in, len);
	memset(out, FILL, sizeof(out));
	p[0].memref.buffer = cmd;
	p[0].memref.size = len;
	p[1].memref.buffer = out;
	p[1].memref.size = CAP;
	return TA_InvokeCommandEntryPoint(NULL, id, kMemrefTypes, p);
}

static TEE_Result revoke(uint32_t types)
{
	TEE_Param p[4] = { 0 };

	return TA_InvokeCommandEntryPoint(NULL, TA_FTPM_REVOKE, types, p);
}

static TEE_Result open_session(void)
{
	TEE_Param p[4] = { 0 };
	void *ctx = NULL;

	return TA_OpenSessionEntryPoint(kNoneTypes, p, &ctx);
}

static bool untouched(void)
{
	for (size_t i = 0; i < sizeof(out); i++)
		if (out[i] != FILL)
			return false;
	return true;
}

static void expect_denied(const char *what, uint32_t id, const uint8_t *in,
			  uint32_t len)
{
	TEE_Param p[4];
	unsigned before = tpm_calls;
	TEE_Result res = invoke(id, in, len, p);

	CHECK(res == TEE_ERROR_ACCESS_DENIED, "%s: res 0x%x", what, res);
	CHECK(tpm_calls == before, "%s: %u TPM/NV/PPI calls", what,
	      tpm_calls - before);
	CHECK(untouched() && p[1].memref.size == CAP,
	      "%s: client buffer written (size %u)", what, p[1].memref.size);
}

int main(void)
{
	TEE_Param p[4];
	TEE_Result res;
	unsigned before;

	CHECK(TA_CreateEntryPoint() == TEE_SUCCESS, "create");
	CHECK(open_session() == TEE_SUCCESS, "open");

	/* Before revocation both paths execute (the stubs are reached). */
	before = tpm_calls;
	res = invoke(TA_FTPM_SUBMIT_COMMAND, kGetTestResult,
		     sizeof(kGetTestResult), p);
	CHECK(res == TEE_SUCCESS && tpm_calls > before &&
	      p[1].memref.size == TPM_HDR, "submit before: 0x%x", res);
	before = tpm_calls;
	res = invoke(TA_FTPM_EMULATE_PPI, kPpi, sizeof(kPpi), p);
	CHECK(res == TEE_SUCCESS && tpm_calls > before &&
	      p[1].memref.size == 4, "PPI before: 0x%x", res);

	/* REVOKE with parameters is rejected and revokes nothing. */
	CHECK(revoke(kMemrefTypes) == TEE_ERROR_BAD_PARAMETERS, "bad types");
	CHECK(revoke(TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT, 0, 0, 0)) ==
	      TEE_ERROR_BAD_PARAMETERS, "value param");
	res = invoke(TA_FTPM_SUBMIT_COMMAND, kGetTestResult,
		     sizeof(kGetTestResult), p);
	CHECK(res == TEE_SUCCESS, "submit after rejected revoke: 0x%x", res);

	/* Revoke, twice. */
	before = tpm_calls;
	CHECK(revoke(kNoneTypes) == TEE_SUCCESS, "revoke");
	CHECK(revoke(kNoneTypes) == TEE_SUCCESS, "revoke again");
	CHECK(revoke(kMemrefTypes) == TEE_ERROR_BAD_PARAMETERS,
	      "revoke with params after revocation");
	CHECK(tpm_calls == before, "revoke reached TPM/NV");

	expect_denied("submit", TA_FTPM_SUBMIT_COMMAND, kGetTestResult,
		      sizeof(kGetTestResult));
	expect_denied("PPI", TA_FTPM_EMULATE_PPI, kPpi, sizeof(kPpi));
	expect_denied("unknown command", 7, kGetTestResult,
		      sizeof(kGetTestResult));

	/* Close still works; no new session can be opened. */
	before = tpm_calls;
	TA_CloseSessionEntryPoint(NULL);
	CHECK(open_session() == TEE_ERROR_ACCESS_DENIED, "open after revoke");
	CHECK(open_session() == TEE_ERROR_ACCESS_DENIED, "open again");
	CHECK(revoke(kNoneTypes) == TEE_SUCCESS, "revoke stays idempotent");
	expect_denied("submit after reopen", TA_FTPM_SUBMIT_COMMAND,
		      kGetTestResult, sizeof(kGetTestResult));
	CHECK(tpm_calls == before, "close/open reached TPM/NV");

	printf("revoke test: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}

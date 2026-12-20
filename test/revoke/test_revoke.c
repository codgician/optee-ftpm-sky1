// SPDX-License-Identifier: BSD-2-Clause
/*
 * Host test of TA_FTPM_REVOKE against the real fTPM.c entry points, with
 * the TPM library, NV and PPI replaced by stubs that count every call.
 *
 * After revocation: SUBMIT and EMULATE_PPI (built enabled here) return
 * TEE_ERROR_ACCESS_DENIED without reaching any stub and without writing
 * the client buffer or its size; REVOKE stays TEE_SUCCESS (idempotent);
 * new sessions are denied; closing a session still works.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <tee_internal_api.h>

#include "fTPM.h"

static int failures;
static int checks;

#define CHECK(cond, ...)						\
	do {								\
		checks++;						\
		if (!(cond)) {						\
			failures++;					\
			fprintf(stderr, "FAIL %s:%d: ", __func__,	\
				__LINE__);				\
			fprintf(stderr, __VA_ARGS__);			\
			fputc('\n', stderr);				\
		}							\
	} while (0)

#define FILL		0xA5
#define CAP		1024

/* ---- stubs: TPM library, NV, PPI, platform ---- */

static unsigned tpm_calls;	/* any entry into TPM, NV or PPI code */
TPM_CHIP_STATE g_chipFlags;

static const uint8_t kResponse[] = { 0x80, 0x01, 0, 0, 0, 0x0a, 0, 0, 0, 0 };

void _plat__RunCommand(uint32_t requestSize, unsigned char *request,
		       uint32_t *responseSize, unsigned char **response)
{
	(void)requestSize;
	(void)request;
	tpm_calls++;
	memcpy(*response, kResponse, sizeof(kResponse));
	*responseSize = sizeof(kResponse);
}

int _plat__RunGuarded(void (*fn)(void))
{
	tpm_calls++;
	fn();
	return 1;
}

int _plat__NVEnable(void *platParameter)
{
	(void)platParameter;
	tpm_calls++;
	return 0;
}

bool _plat__NvNeedsManufacture(void) { tpm_calls++; return false; }
void _plat__NVDisable(void) { tpm_calls++; }
int TPM_Manufacture(bool firstTime) { (void)firstTime; tpm_calls++; return 0; }
void _TPM_Init(void) { tpm_calls++; }
LIB_EXPORT int _plat__Signal_PowerOn(void) { tpm_calls++; return 0; }
void _admin__NvInitState(void) { tpm_calls++; }
void _admin__SaveChipFlags(void) { tpm_calls++; }

int _admin__PPICommand(UINT32 CommandSize, UINT8 *CommandBuffer,
		       UINT32 *ResponseSize, UINT8 **ResponseBuffer)
{
	(void)CommandSize;
	(void)CommandBuffer;
	(void)ResponseSize;
	(void)ResponseBuffer;
	tpm_calls++;
	return 0;	/* not a PPI command: pass through to the TPM */
}

int _admin__PPIRequest(UINT32 CommandSize, UINT8 *CommandBuffer,
		       UINT32 *ResponseSize, UINT8 **ResponseBuffer)
{
	(void)CommandSize;
	(void)CommandBuffer;
	tpm_calls++;
	memset(*ResponseBuffer, 0, 4);
	*ResponseSize = 4;
	return 1;
}

uint32_t SwapBytes32(uint32_t Value) { return __builtin_bswap32(Value); }
uint16_t SwapBytes16(uint16_t Value) { return __builtin_bswap16(Value); }

void trace_printf(const char *func, int line, int level, bool level_ok,
		  const char *fmt, ...)
{
	(void)func;
	(void)line;
	(void)level;
	(void)level_ok;
	(void)fmt;
}

/* ---- client side ---- */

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
	      p[1].memref.size == sizeof(kResponse), "submit before: 0x%x", res);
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

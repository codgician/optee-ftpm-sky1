// SPDX-License-Identifier: BSD-2-Clause
/*
 * Host test of the TA's response delivery (platform/CmdResponse.c) against
 * the acceptance rule of the UEFI client (edk2-platforms FTPMDxe.c,
 * FtpmSubmitCommand), modelled here byte for byte:
 *  - TEEC_SUCCESS: 10 <= memref.size <= capacity, tag 0x8001/0x8002 and
 *    header paramSize == memref.size, else EFI_DEVICE_ERROR;
 *  - TEEC_ERROR_SHORT_BUFFER: capacity < memref.size <= 4096 and
 *    memref.size >= 10 -> EFI_BUFFER_TOO_SMALL, else EFI_DEVICE_ERROR.
 *
 * The TPM side is a fake ExecuteCommand with the two ms-tpm-20-ref
 * behaviours the contract depends on: a response that does not fit the
 * given capacity fails pAssert(parameterSize <= maxResponse)
 * (ExecCommand.c:308) and puts the TPM into failure mode, and in failure
 * mode TpmFail.c builds the response in its own static buffer and repoints
 * *response to it.
 *
 * The pre-fix TA flow (execute into the client buffer, never set
 * memref.size, never copy a repointed response) is run through the same
 * rule to show it is rejected.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <tee_api_defines.h>

#include "CmdResponse.h"

#define MAX_RESPONSE_SIZE	4096	/* include/fTPM.h */
#define HDR			10	/* sizeof(TPM2_RESPONSE_HEADER) */
#define FTPMDXE_BUF		0x1000	/* FTPMDxe FTPM_TA_MAX_RESPONSE */
#define TPM_RC_FAILURE		0x101
#define CLIENT_FILL		0xA5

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

static uint32_t be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = v >> 24;
	p[1] = v >> 16;
	p[2] = v >> 8;
	p[3] = v;
}

/* ---- fake TPM (ExecuteCommand / TpmFailureMode) ---- */

static bool tpm_failed;
static uint8_t tpmfail_response[16];	/* TpmFail.c's static response */

static void response_bytes(uint8_t *p, uint32_t len)
{
	p[0] = 0x80;
	p[1] = 0x01;
	put_be32(p + 2, len);
	put_be32(p + 6, 0);
	for (uint32_t i = HDR; i < len; i++)
		p[i] = (uint8_t)(i * 7 + 3);
}

/*
 * Execute a command whose response is 'len' bytes. Unlike the real
 * ExecuteCommand this checks the capacity before marshalling, so ASan
 * stays meaningful; the TPM outcome (failure mode) is the same.
 */
static void fake_execute(uint32_t len, uint32_t *respSize, uint8_t **resp)
{
	if (!tpm_failed && len > *respSize)
		tpm_failed = true;	/* ExecCommand.c:308 pAssert -> FAIL */

	if (tpm_failed) {
		tpmfail_response[0] = 0x80;
		tpmfail_response[1] = 0x01;
		put_be32(tpmfail_response + 2, HDR);
		put_be32(tpmfail_response + 6, TPM_RC_FAILURE);
		*respSize = HDR;
		*resp = tpmfail_response;
		return;
	}
	response_bytes(*resp, len);
	*respSize = len;
}

/* ---- TA command flows ---- */

static uint8_t ta_response[MAX_RESPONSE_SIZE];	/* fTPM.c fTPMResponse */
static uint8_t client[FTPMDXE_BUF];		/* FTPMDxe mResponseBuffer */

static TEE_Result submit_fixed(uint32_t len, TEE_Param *p)
{
	uint8_t *respBuf = ta_response;
	uint32_t respLen = sizeof(ta_response);

	fake_execute(len, &respLen, &respBuf);
	return fTPM_DeliverResponse(respBuf, respLen, p);
}

/* fTPM_Submit_Command before the fix (upstream optee_ftpm). */
static TEE_Result submit_prefix(uint32_t len, TEE_Param *p)
{
	uint8_t *respBuf = p->memref.buffer;
	uint32_t respLen = p->memref.size;

	fake_execute(len, &respLen, &respBuf);
	if (respLen > p->memref.size)
		return TEE_ERROR_SHORT_BUFFER;
	return TEE_SUCCESS;
}

/* ---- FTPMDxe FtpmSubmitCommand acceptance ---- */

enum verdict { EFI_OK, EFI_TOO_SMALL, EFI_DEV_ERR };

static const char *vname(enum verdict v)
{
	return v == EFI_OK ? "EFI_SUCCESS" :
	       v == EFI_TOO_SMALL ? "EFI_BUFFER_TOO_SMALL" : "EFI_DEVICE_ERROR";
}

static enum verdict ftpmdxe(TEE_Result res, const TEE_Param *p,
			    uint32_t capacity)
{
	uint32_t size = p->memref.size;
	uint16_t tag;

	if (res == TEE_ERROR_SHORT_BUFFER)
		return (size > capacity && size >= HDR && size <= FTPMDXE_BUF) ?
		       EFI_TOO_SMALL : EFI_DEV_ERR;
	if (res != TEE_SUCCESS || size < HDR || size > capacity)
		return EFI_DEV_ERR;
	tag = (uint16_t)((client[0] << 8) | client[1]);
	if ((tag != 0x8001 && tag != 0x8002) || be32(client + 2) != size)
		return EFI_DEV_ERR;
	return EFI_OK;
}

typedef TEE_Result (*submit_fn)(uint32_t, TEE_Param *);

static enum verdict run(submit_fn submit, uint32_t len, uint32_t capacity,
			TEE_Param *p, TEE_Result *res)
{
	memset(client, CLIENT_FILL, sizeof(client));
	p->memref.buffer = client;
	p->memref.size = capacity;
	*res = submit(len, p);
	return ftpmdxe(*res, p, capacity);
}

static void reset_tpm(void)
{
	tpm_failed = false;
	memset(tpmfail_response, 0, sizeof(tpmfail_response));
}

static bool client_untouched(uint32_t from)
{
	for (uint32_t i = from; i < sizeof(client); i++)
		if (client[i] != CLIENT_FILL)
			return false;
	return true;
}

static bool client_holds_response(uint32_t len)
{
	uint8_t want[MAX_RESPONSE_SIZE];

	response_bytes(want, len);
	return !memcmp(client, want, len) && client_untouched(len);
}

/* ---- helper unit cases ---- */

static void test_helper_in_place(void)
{
	TEE_Param p = { .memref = { client, 64 } };

	memset(client, CLIENT_FILL, sizeof(client));
	response_bytes(ta_response, 27);
	CHECK(fTPM_DeliverResponse(ta_response, 27, &p) == TEE_SUCCESS,
	      "in-place response not delivered");
	CHECK(p.memref.size == 27, "size %u, want 27", p.memref.size);
	CHECK(client_holds_response(27), "client bytes differ");
}

static void test_helper_other_buffer(void)
{
	static uint8_t elsewhere[HDR];
	TEE_Param p = { .memref = { client, 64 } };

	memset(client, CLIENT_FILL, sizeof(client));
	memset(ta_response, 0, sizeof(ta_response));
	response_bytes(elsewhere, HDR);
	CHECK(fTPM_DeliverResponse(elsewhere, HDR, &p) == TEE_SUCCESS,
	      "repointed response not delivered");
	CHECK(p.memref.size == HDR, "size %u, want 10", p.memref.size);
	CHECK(client_holds_response(HDR), "repointed bytes not copied");
}

static void test_helper_exact_fit(void)
{
	TEE_Param p = { .memref = { client, 64 } };

	memset(client, CLIENT_FILL, sizeof(client));
	response_bytes(ta_response, 64);
	CHECK(fTPM_DeliverResponse(ta_response, 64, &p) == TEE_SUCCESS,
	      "exact fit rejected");
	CHECK(p.memref.size == 64, "size %u, want 64", p.memref.size);
	CHECK(client_holds_response(64), "client bytes differ");
}

static void test_helper_short(void)
{
	TEE_Param p = { .memref = { client, 63 } };

	memset(client, CLIENT_FILL, sizeof(client));
	response_bytes(ta_response, 64);
	CHECK(fTPM_DeliverResponse(ta_response, 64, &p) ==
	      TEE_ERROR_SHORT_BUFFER, "short buffer not reported");
	CHECK(p.memref.size == 64, "size %u, want 64 (needed)",
	      p.memref.size);
	CHECK(client_untouched(0), "short buffer written");
}

/* ---- end to end against FTPMDxe ---- */

static void test_e2e_normal(void)
{
	TEE_Param p;
	TEE_Result res;
	enum verdict v;

	/* Tcg2Dxe's first GetCapability: small response, 4 KiB buffer. */
	reset_tpm();
	v = run(submit_fixed, 27, FTPMDXE_BUF, &p, &res);
	CHECK(v == EFI_OK, "fixed: %s", vname(v));
	CHECK(client_holds_response(27), "fixed: client bytes differ");

	reset_tpm();
	v = run(submit_prefix, 27, FTPMDXE_BUF, &p, &res);
	CHECK(v == EFI_DEV_ERR && p.memref.size == FTPMDXE_BUF,
	      "prefix: %s size %u, expected the brick (size left at capacity)",
	      vname(v), p.memref.size);
	printf("pre-fix  normal response, capacity 4096: %s (memref.size %u)\n",
	       vname(v), p.memref.size);
}

static void test_e2e_exact_fit(void)
{
	TEE_Param p;
	TEE_Result res;
	enum verdict v;

	reset_tpm();
	v = run(submit_fixed, 64, 64, &p, &res);
	CHECK(v == EFI_OK, "fixed: %s", vname(v));
	CHECK(client_holds_response(64), "fixed: client bytes differ");

	/* Why vendor-style exact-size harnesses passed the pre-fix TA. */
	reset_tpm();
	v = run(submit_prefix, 64, 64, &p, &res);
	CHECK(v == EFI_OK, "prefix exact fit: %s", vname(v));
}

static void test_e2e_failure_mode(void)
{
	TEE_Param p;
	TEE_Result res;
	enum verdict v;

	reset_tpm();
	tpm_failed = true;	/* e.g. an NV commit that could not complete */
	v = run(submit_fixed, 27, FTPMDXE_BUF, &p, &res);
	CHECK(v == EFI_OK, "fixed: %s", vname(v));
	CHECK(p.memref.size == HDR && be32(client + 6) == TPM_RC_FAILURE &&
	      client_untouched(HDR), "fixed: TPM_RC_FAILURE not delivered");

	reset_tpm();
	tpm_failed = true;
	v = run(submit_prefix, 27, FTPMDXE_BUF, &p, &res);
	CHECK(v == EFI_DEV_ERR && client_untouched(0),
	      "prefix: %s, expected the failure response to be lost",
	      vname(v));
	printf("pre-fix  failure-mode response: %s (client buffer %s)\n",
	       vname(v), client_untouched(0) ? "never written" : "written");
}

static void test_e2e_short(void)
{
	TEE_Param p;
	TEE_Result res;
	enum verdict v;

	reset_tpm();
	v = run(submit_fixed, 64, 63, &p, &res);
	CHECK(res == TEE_ERROR_SHORT_BUFFER && p.memref.size == 64,
	      "fixed: res 0x%x size %u", res, p.memref.size);
	CHECK(v == EFI_TOO_SMALL, "fixed: %s", vname(v));
	CHECK(client_untouched(0), "fixed: short buffer written");
	CHECK(!tpm_failed, "fixed: small buffer put the TPM in failure mode");
	v = run(submit_fixed, 64, FTPMDXE_BUF, &p, &res);
	CHECK(v == EFI_OK && client_holds_response(64),
	      "fixed: retry with a large buffer: %s", vname(v));

	reset_tpm();
	v = run(submit_prefix, 64, 63, &p, &res);
	CHECK(tpm_failed, "prefix: expected failure mode from pAssert");
	printf("pre-fix  short buffer: %s, TPM %s\n", vname(v),
	       tpm_failed ? "now in failure mode" : "healthy");
	v = run(submit_prefix, 64, FTPMDXE_BUF, &p, &res);
	CHECK(v == EFI_DEV_ERR, "prefix retry: %s", vname(v));
}

int main(void)
{
	test_helper_in_place();
	test_helper_other_buffer();
	test_helper_exact_fit();
	test_helper_short();
	test_e2e_normal();
	test_e2e_exact_fit();
	test_e2e_failure_mode();
	test_e2e_short();

	printf("response test: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}

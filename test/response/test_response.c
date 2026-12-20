// SPDX-License-Identifier: BSD-2-Clause
/*
 * Host test of TPM response delivery through the real fTPM.c
 * TA_InvokeCommandEntryPoint (TA_FTPM_SUBMIT_COMMAND), with the TPM below
 * it replaced by the stubs of test/ta (normal response, or failure mode's
 * alternate static response; see stubs.h).
 *
 * Each reply is judged by an independent model of the UEFI client's
 * acceptance rule (edk2-platforms FTPMDxe.c, FtpmSubmitCommand):
 *  - TEEC_SUCCESS: 10 <= memref.size <= capacity, tag 0x8001/0x8002 and
 *    header paramSize == memref.size, else EFI_DEVICE_ERROR;
 *  - TEEC_ERROR_SHORT_BUFFER: capacity < memref.size <= 4096 and
 *    memref.size >= 10 -> EFI_BUFFER_TOO_SMALL, else EFI_DEVICE_ERROR.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <tee_internal_api.h>

#include "check.h"
#include "fTPM.h"
#include "stubs.h"

#define FTPMDXE_BUF	0x1000	/* FTPMDxe FTPM_TA_MAX_RESPONSE */
#define FILL		0xA5
#define HEALTHY_LEN	27	/* Tcg2Dxe's first GetCapability */

static uint8_t client[FTPMDXE_BUF];	/* FTPMDxe mResponseBuffer */

/* ---- FTPMDxe FtpmSubmitCommand acceptance ---- */

enum verdict { EFI_OK, EFI_TOO_SMALL, EFI_DEV_ERR };

static uint32_t be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

static enum verdict ftpmdxe(TEE_Result res, uint32_t size, uint32_t capacity)
{
	uint16_t tag = (uint16_t)((client[0] << 8) | client[1]);

	if (res == TEE_ERROR_SHORT_BUFFER)
		return (size > capacity && size >= TPM_HDR &&
			size <= FTPMDXE_BUF) ? EFI_TOO_SMALL : EFI_DEV_ERR;
	if (res != TEE_SUCCESS || size < TPM_HDR || size > capacity)
		return EFI_DEV_ERR;
	if ((tag != 0x8001 && tag != 0x8002) || be32(client + 2) != size)
		return EFI_DEV_ERR;
	return EFI_OK;
}

/* ---- client side ---- */

static bool untouched(uint32_t from)
{
	for (uint32_t i = from; i < sizeof(client); i++)
		if (client[i] != FILL)
			return false;
	return true;
}

/* Submit TPM2_GetTestResult with a 'capacity'-byte response buffer. */
static TEE_Result submit(uint32_t capacity, uint32_t *size)
{
	static uint8_t cmd[] = { 0x80, 0x01, 0, 0, 0, 0x0a, 0, 0, 0x01, 0x7c };
	TEE_Param p[4] = { 0 };
	TEE_Result res;

	memset(client, FILL, sizeof(client));
	p[0].memref.buffer = cmd;
	p[0].memref.size = sizeof(cmd);
	p[1].memref.buffer = client;
	p[1].memref.size = capacity;
	res = TA_InvokeCommandEntryPoint(NULL, TA_FTPM_SUBMIT_COMMAND,
		TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
				TEE_PARAM_TYPE_MEMREF_INOUT,
				TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE), p);
	*size = p[1].memref.size;
	return res;
}

/*
 * Negative fixtures: the oracle rejects what the pre-fix TA (upstream
 * optee_ftpm) returned, i.e. the TPM run into the client buffer with
 * memref.size left at the capacity.
 */
static void test_oracle(void)
{
	memset(client, FILL, sizeof(client));
	stub_response(client, HEALTHY_LEN, 0);
	CHECK(ftpmdxe(TEE_SUCCESS, FTPMDXE_BUF, FTPMDXE_BUF) == EFI_DEV_ERR,
	      "capacity-as-length accepted");

	/* Failure-mode response left in TpmFail.c's buffer, never copied. */
	memset(client, FILL, sizeof(client));
	CHECK(ftpmdxe(TEE_SUCCESS, FTPMDXE_BUF, FTPMDXE_BUF) == EFI_DEV_ERR,
	      "unwritten buffer accepted");

	/* Positive control: at exact fit capacity is the length. */
	stub_response(client, 64, 0);
	CHECK(ftpmdxe(TEE_SUCCESS, 64, 64) == EFI_OK, "exact fit rejected");
}

static const struct row {
	const char *name;
	bool failure_mode;	/* answer from TpmFail.c's static buffer */
	uint32_t len;		/* response length the TPM produces */
	uint32_t cap;		/* client capacity */
	TEE_Result res;
	enum verdict v;
} rows[] = {
	{ "slack", false, HEALTHY_LEN, FTPMDXE_BUF, TEE_SUCCESS, EFI_OK },
	{ "exact fit", false, 64, 64, TEE_SUCCESS, EFI_OK },
	{ "exact fit, largest response", false, MAX_RESPONSE_SIZE,
	  FTPMDXE_BUF, TEE_SUCCESS, EFI_OK },
	{ "short by one", false, 64, 63, TEE_ERROR_SHORT_BUFFER,
	  EFI_TOO_SMALL },
	{ "short, header-sized buffer", false, MAX_RESPONSE_SIZE, TPM_HDR,
	  TEE_ERROR_SHORT_BUFFER, EFI_TOO_SMALL },
	{ "alternate buffer, slack", true, HEALTHY_LEN, FTPMDXE_BUF,
	  TEE_SUCCESS, EFI_OK },
	{ "alternate buffer, exact fit", true, HEALTHY_LEN, TPM_HDR,
	  TEE_SUCCESS, EFI_OK },
	{ "alternate buffer, short", true, HEALTHY_LEN, TPM_HDR - 1,
	  TEE_ERROR_SHORT_BUFFER, EFI_TOO_SMALL },
};

static void run_row(const struct row *r)
{
	static uint8_t want[MAX_RESPONSE_SIZE];
	uint32_t want_len = r->failure_mode ? TPM_HDR : r->len;
	uint32_t size;
	TEE_Result res;

	stub_failure_mode = r->failure_mode;
	stub_resp_len = r->len;
	stub_response(want, want_len, r->failure_mode ? TPM_RC_FAILURE : 0);
	res = submit(r->cap, &size);
	CHECK(res == r->res, "%s: res 0x%x", r->name, res);
	CHECK(size == want_len, "%s: memref.size %u, want %u", r->name, size,
	      want_len);
	if (r->res == TEE_SUCCESS)
		CHECK(!memcmp(client, want, want_len) && untouched(want_len),
		      "%s: client bytes or tail differ", r->name);
	else
		CHECK(untouched(0), "%s: short buffer written", r->name);
	CHECK(ftpmdxe(res, size, r->cap) == r->v, "%s: FTPMDxe verdict %d",
	      r->name, ftpmdxe(res, size, r->cap));
	CHECK(stub_failure_mode == r->failure_mode,
	      "%s: capacity reached the TPM (failure mode)", r->name);

	/* The next command on a healthy TPM (failure mode cleared) works. */
	stub_failure_mode = false;
	stub_resp_len = HEALTHY_LEN;
	stub_response(want, HEALTHY_LEN, 0);
	res = submit(FTPMDXE_BUF, &size);
	CHECK(res == TEE_SUCCESS && size == HEALTHY_LEN &&
	      !memcmp(client, want, HEALTHY_LEN) && untouched(HEALTHY_LEN) &&
	      ftpmdxe(res, size, FTPMDXE_BUF) == EFI_OK && !stub_failure_mode,
	      "%s: next command res 0x%x size %u", r->name, res, size);
}

int main(void)
{
	TEE_Param p[4] = { 0 };
	void *ctx = NULL;

	test_oracle();
	CHECK(TA_CreateEntryPoint() == TEE_SUCCESS, "create");
	CHECK(TA_OpenSessionEntryPoint(TA_ALL_PARAM_TYPE(TEE_PARAM_TYPE_NONE),
				       p, &ctx) == TEE_SUCCESS, "open");
	for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++)
		run_row(&rows[i]);

	printf("response test: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}

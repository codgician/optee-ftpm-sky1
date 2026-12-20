// SPDX-License-Identifier: BSD-2-Clause
/* See stubs.h. */

#include <string.h>
#include <tee_internal_api.h>

#include "fTPM.h"
#include "stubs.h"

unsigned tpm_calls;
uint32_t stub_resp_len = TPM_HDR;
bool stub_failure_mode;
TPM_CHIP_STATE g_chipFlags;

static uint8_t tpmfail_response[16];	/* TpmFail.c's static response */

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = v >> 24;
	p[1] = v >> 16;
	p[2] = v >> 8;
	p[3] = v;
}

void stub_response(uint8_t *p, uint32_t len, uint32_t rc)
{
	p[0] = 0x80;
	p[1] = 0x01;
	put_be32(p + 2, len);
	put_be32(p + 6, rc);
	for (uint32_t i = TPM_HDR; i < len; i++)
		p[i] = (uint8_t)(i * 7 + 3);
}

/*
 * Unlike the real ExecuteCommand this checks the capacity before
 * marshalling, so ASan stays meaningful; the outcome is the same.
 */
void _plat__RunCommand(uint32_t requestSize, unsigned char *request,
		       uint32_t *responseSize, unsigned char **response)
{
	(void)requestSize;
	(void)request;
	tpm_calls++;
	if (stub_resp_len > *responseSize)
		stub_failure_mode = true;
	if (stub_failure_mode) {
		stub_response(tpmfail_response, TPM_HDR, TPM_RC_FAILURE);
		*response = tpmfail_response;
		*responseSize = TPM_HDR;
		return;
	}
	stub_response(*response, stub_resp_len, 0);
	*responseSize = stub_resp_len;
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

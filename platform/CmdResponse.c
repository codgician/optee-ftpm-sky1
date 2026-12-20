// SPDX-License-Identifier: BSD-2-Clause
/*
 * Delivery of a TPM response to the client; see CmdResponse.h.
 */

#include <string.h>
#include <tee_api_defines.h>

#include "CmdResponse.h"

TEE_Result fTPM_DeliverResponse(const uint8_t *resp, uint32_t respLen,
				TEE_Param *out)
{
	if (respLen > out->memref.size) {
		out->memref.size = respLen;
		return TEE_ERROR_SHORT_BUFFER;
	}

	memcpy(out->memref.buffer, resp, respLen);
	out->memref.size = respLen;
	return TEE_SUCCESS;
}

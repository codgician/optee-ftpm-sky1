/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Delivery of a TPM response to the client's INOUT memref.
 *
 * The TA executes every command into TA-private memory, never into the
 * client buffer: ExecuteCommand marshals into its output before checking
 * the size against the capacity and turns an overflow into TPM failure
 * mode, and in failure mode TpmFail.c repoints the response to its own
 * static buffer. The response is therefore always copied out here, and the
 * client gets the contract the UEFI driver relies on (as the vendor TA):
 *  - TEE_SUCCESS: exactly respLen bytes written, memref.size == respLen,
 *    which equals the paramSize in the response header;
 *  - TEE_ERROR_SHORT_BUFFER: nothing written, memref.size == respLen (the
 *    size needed), as GlobalPlatform specifies.
 */
#ifndef CMD_RESPONSE_H
#define CMD_RESPONSE_H

#include <stdint.h>
#include <tee_api_types.h>

TEE_Result fTPM_DeliverResponse(const uint8_t *resp, uint32_t respLen,
				TEE_Param *out);

#endif /* CMD_RESPONSE_H */

/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Forced include for the host build of fTPM.c. The TA build compiles it
 * with implicit declarations allowed (sub.mk); the host compiler needs the
 * prototypes (as in platform/include/Admin.h and platform/AdminPPI.c, which
 * cannot be included next to fTPM.h).
 */
#ifndef REVOKE_TEST_HOST_H
#define REVOKE_TEST_HOST_H

#include <stdint.h>

void _admin__NvInitState(void);
int _admin__PPICommand(uint32_t CommandSize, uint8_t *CommandBuffer,
		       uint32_t *ResponseSize, uint8_t **ResponseBuffer);
int _admin__PPIRequest(uint32_t CommandSize, uint8_t *CommandBuffer,
		       uint32_t *ResponseSize, uint8_t **ResponseBuffer);

#endif /* REVOKE_TEST_HOST_H */

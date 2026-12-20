/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2024, Linaro Limited
 */

/* Microsoft Reference Implementation for TPM 2.0
 *
 * The copyright in this software is being made available under the BSD
 * License, included below. This software may be subject to other third
 * party and contributor rights, including patent rights, and no such
 * rights are granted under this license.
 *
 * Copyright (c) 2018 Microsoft Corporation
 *
 * All rights reserved.
 *
 * BSD License
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * Redistributions of source code must retain the above copyright notice,
 * this list of conditions and the following disclaimer.
 *
 * Redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
 * IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
 * TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * The name of this file must not be modified
 */

#ifndef USER_TA_HEADER_DEFINES_H
#define USER_TA_HEADER_DEFINES_H

#include <ftpm_ta.h>

#define TA_UUID		TA_FTPM_UUID

/*
 * Same flags as the vendor TA (0x14). The deployed core would accept bit 13
 * (KEEP_CRASHED; mask 0x3fff), but then a TA that crashes while opening is
 * kept as a tombstone, and the UEFI client's OpenSession retry (before any
 * command or measurement) could never reload it from the firmware volume.
 * Without it the core destroys the crashed instance; Linux cannot reload the
 * TA (no supplicant), so no unmeasured instance can appear later. No device
 * enumeration flag: Linux binds the fTPM via firmware tables.
 *
 * CFG_FTPM_TA_KEEP_ALIVE=n (live-test build only, 0x4) lets a test load the
 * TA from Linux through a temporary tee-supplicant and drop the instance
 * again when its session closes.
 */
#ifdef CFG_FTPM_TA_KEEP_ALIVE
#define TA_FLAGS                (TA_FLAG_SINGLE_INSTANCE | \
				 TA_FLAG_INSTANCE_KEEP_ALIVE)
#else
#define TA_FLAGS                TA_FLAG_SINGLE_INSTANCE
#endif
#define TA_STACK_SIZE           (64 * 1024)
#define TA_DATA_SIZE            (32 * 1024)

#define TA_VERSION		"0.1"
#define TA_DESCRIPTION		"fTPM TA"

#endif /*USER_TA_HEADER_DEFINES_H*/

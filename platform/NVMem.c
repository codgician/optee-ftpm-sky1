/* Microsoft Reference Implementation for TPM 2.0
 *
 *  The copyright in this software is being made available under the BSD License,
 *  included below. This software may be subject to other third party and
 *  contributor rights, including patent rights, and no such rights are granted
 *  under this license.
 *
 *  Copyright (c) Microsoft Corporation
 *
 *  All rights reserved.
 *
 *  BSD License
 *
 *  Redistribution and use in source and binary forms, with or without modification,
 *  are permitted provided that the following conditions are met:
 *
 *  Redistributions of source code must retain the above copyright notice, this list
 *  of conditions and the following disclaimer.
 *
 *  Redistributions in binary form must reproduce the above copyright notice, this
 *  list of conditions and the following disclaimer in the documentation and/or
 *  other materials provided with the distribution.
 *
 *  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS ""AS IS""
 *  AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 *  IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 *  DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
 *  ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 *  (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 *  LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
 *  ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 *  (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 *  SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
//** Description
//
//    This file contains the NV read and write access methods. The TPM works on
//    a RAM image of NV (s_NV); _plat__NvCommit() persists the chunks changed
//    since the last commit through NvStore, which keeps the previous committed
//    generation intact until the new one is durable (see NvStore.h).
//
//    Storage errors never panic the TA. A load that cannot decide puts the TPM
//    into failure mode through _plat__NVEnable() returning a recoverable
//    error (NvPowerOn() then leaves g_nvOk FALSE). A failed commit makes
//    _plat__NvCommit() fail, which ExecuteCommand() turns into failure mode,
//    and latches NV unavailable for the rest of this instance.
//

#include "TpmError.h"
#include "Admin.h"
#include "VendorString.h"
#include "stdint.h"
#include "string.h"

#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>

#include "NvStore.h"

//
// Overall size of NV, not just the TPM's NV storage
//
#define NV_CHIP_MEMORY_SIZE	(NV_MEMORY_SIZE + NV_TPM_STATE_SIZE)

//
// Tag of the meaning of the bytes in s_NV. Bump NV_LAYOUT_REVISION whenever
// the reference implementation revision, its profile or the admin area change
// the NV layout: generations with another tag are not loaded (the TPM is
// re-manufactured instead of misreading them).
//
#define NV_LAYOUT_REVISION	1U
#define NV_LAYOUT_TAG		((NV_LAYOUT_REVISION << 24) | NV_CHIP_MEMORY_SIZE)

_Static_assert(NV_CHIP_MEMORY_SIZE < (1U << 24), "NV layout tag");
_Static_assert((NV_CHIP_MEMORY_SIZE + NVS_CHUNK_PAYLOAD - 1) / NVS_CHUNK_PAYLOAD
	       <= NVS_MAX_CHUNKS, "NV image needs too many chunks");

//
// NV state
//
static UCHAR s_NV[NV_CHIP_MEMORY_SIZE];
static UINT32 s_dirty;			// chunks changed since the last commit
static BOOL s_NVLoaded = FALSE;		// s_NV holds the result of a load
static BOOL s_NVChipFileNeedsManufacture = FALSE;

static void
_plat__MarkDirty(
    unsigned int     startOffset,
    unsigned int     size
    )
{
    UINT32 first;
    UINT32 last;

    if (!size)
        return;
    first = NvStoreChunkOf(startOffset);
    last = NvStoreChunkOf(startOffset + size - 1);
    for (; first <= last; first++)
        s_dirty |= 1U << first;
}

BOOL
_plat__NvNeedsManufacture()
{
    return s_NVChipFileNeedsManufacture;
}

//***_plat__NVEnable()
// Enable NV memory: load the newest valid generation from storage.
// return type: int
//      0           NV loaded, or there is no usable NV and the TPM must be
//                  manufactured (_plat__NvNeedsManufacture())
//      > 0         storage unavailable: the TPM must go to failure mode
LIB_EXPORT int
_plat__NVEnable(
    void            *platParameter  // IN: platform specific parameters
    )
{
    UNREFERENCED_PARAMETER(platParameter);

    // Load once per instance; later calls report the latched result.
    if (s_NVLoaded)
        return NvStoreFailed() ? 1 : 0;
    s_NVLoaded = TRUE;
    s_dirty = 0;
    s_NVChipFileNeedsManufacture = FALSE;
    memset(s_NV, 0, sizeof(s_NV));

    switch (NvStoreLoad(s_NV, sizeof(s_NV), NV_LAYOUT_TAG)) {
    case NVS_LOAD_OK:
        _admin__RestoreChipFlags();
        return 0;
    case NVS_LOAD_EMPTY:
    case NVS_LOAD_INVALID:
        // NvStore logged the reason; start from erased NV.
        memset(s_NV, 0, sizeof(s_NV));
        s_NVChipFileNeedsManufacture = TRUE;
        g_chipFlags.flags = 0;
        _admin__SaveChipFlags();
        return 0;
    default:
        memset(s_NV, 0, sizeof(s_NV));
        g_chipFlags.flags = 0;
        return 1;
    }
}

//***_plat__NVDisable()
// Disable NV memory: persist pending changes; a later enable reloads.
LIB_EXPORT void
_plat__NVDisable(
    void
    )
{
    if (!s_NVLoaded)
        return;
    if (s_dirty && !NvStoreFailed() && !NvStoreCommit(s_NV, s_dirty))
        s_dirty = 0;
    s_NVLoaded = FALSE;
}

//***_plat__IsNvAvailable()
// Check if NV is available
// return type: int
//      0               NV is available
//      1               NV is not available due to write failure
//      2               NV is not available due to rate limit
LIB_EXPORT int
_plat__IsNvAvailable(
    void
    )
{
    return (!s_NVLoaded || NvStoreFailed()) ? 1 : 0;
}

//***_plat__NvMemoryRead()
// Function: Read a chunk of NV memory
LIB_EXPORT void
_plat__NvMemoryRead(
    unsigned int     startOffset,   // IN: read start
    unsigned int     size,          // IN: size of bytes to read
    void            *data           // OUT: data buffer
    )
{
    pAssert(startOffset <= NV_CHIP_MEMORY_SIZE &&
            size <= NV_CHIP_MEMORY_SIZE - startOffset);

    memcpy(data, &s_NV[startOffset], size);
}

//*** _plat__NvIsDifferent()
// This function checks to see if the NV is different from the test value. This is
// so that NV will not be written if it has not changed.
// return value: int
//  TRUE(1)    the NV location is different from the test value
//  FALSE(0)   the NV location is the same as the test value
LIB_EXPORT int
_plat__NvIsDifferent(
    unsigned int     startOffset,   // IN: read start
    unsigned int     size,          // IN: size of bytes to read
    void            *data           // IN: data buffer
    )
{
    pAssert(startOffset <= NV_CHIP_MEMORY_SIZE &&
            size <= NV_CHIP_MEMORY_SIZE - startOffset);

    return (memcmp(&s_NV[startOffset], data, size) != 0);
}

//***_plat__NvMemoryWrite()
// This function is used to update NV memory. The "write" is to a memory copy of
// NV. At the end of the current command, the chunks that changed are written to
// the actual NV memory. Unchanged data does not dirty anything.
LIB_EXPORT int
_plat__NvMemoryWrite(
    unsigned int     startOffset,   // IN: write start
    unsigned int     size,          // IN: size of bytes to write
    void            *data           // OUT: data buffer
    )
{
    pAssert(startOffset <= NV_CHIP_MEMORY_SIZE &&
            size <= NV_CHIP_MEMORY_SIZE - startOffset);

    if (memcmp(&s_NV[startOffset], data, size) != 0) {
        _plat__MarkDirty(startOffset, size);
        memcpy(&s_NV[startOffset], data, size);
    }
    return TRUE;
}

//***_plat__NvMemoryClear()
// Function is used to set a range of NV memory bytes to an implementation-dependent
// value. The value represents the erase state of the memory.
LIB_EXPORT void
_plat__NvMemoryClear(
    unsigned int     start,         // IN: clear start
    unsigned int     size           // IN: number of bytes to clear
    )
{
    unsigned int i;

    pAssert(start <= NV_MEMORY_SIZE && size <= NV_MEMORY_SIZE - start);

    for (i = 0; i < size; i++) {
        if (s_NV[start + i]) {
            _plat__MarkDirty(start, size);
            memset(&s_NV[start], 0, size);
            break;
        }
    }
}

//***_plat__NvMemoryMove()
// Function: Move a chunk of NV memory from source to destination
//      This function should ensure that if there overlap, the original data is
//      copied before it is written
LIB_EXPORT void
_plat__NvMemoryMove(
    unsigned int     sourceOffset,  // IN: source offset
    unsigned int     destOffset,    // IN: destination offset
    unsigned int     size           // IN: size of data being moved
    )
{
    pAssert(sourceOffset <= NV_CHIP_MEMORY_SIZE &&
            size <= NV_CHIP_MEMORY_SIZE - sourceOffset);
    pAssert(destOffset <= NV_CHIP_MEMORY_SIZE &&
            size <= NV_CHIP_MEMORY_SIZE - destOffset);

    if (memcmp(&s_NV[destOffset], &s_NV[sourceOffset], size) != 0) {
        _plat__MarkDirty(destOffset, size);
        memmove(&s_NV[destOffset], &s_NV[sourceOffset], size);
    }
}

//***_plat__NvCommit()
// This function writes the changed chunks of the local copy of NV to storage.
// return type: int
//  0       NV write success
//  non-0   NV write fail
LIB_EXPORT int
_plat__NvCommit(
    void
    )
{
    if (!s_NVLoaded || NvStoreCommit(s_NV, s_dirty))
        return 1;
    s_dirty = 0;
    return 0;
}

//***_plat__SetNvAvail()
// Set the current NV state to available.  This function is for testing purpose
// only.  It is not part of the platform NV logic
LIB_EXPORT void
_plat__SetNvAvail(
    void
    )
{
    // NV availability follows the storage state on this platform
    return;
}

//***_plat__ClearNvAvail()
// Set the current NV state to unavailable.  This function is for testing purpose
// only.  It is not part of the platform NV logic
LIB_EXPORT void
_plat__ClearNvAvail(
    void
    )
{
    // NV availability follows the storage state on this platform
    return;
}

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
//    a RAM image of NV (s_NV). A commit writes the whole image, with a sequence
//    number and a CRC in its last bytes, to the one of two slot objects that does
//    not hold the newest generation, so storage always keeps the last
//    acknowledged state. Storage errors never panic the TA; they put the TPM into
//    failure mode. A third, empty object marks that a commit has been
//    acknowledged: without a valid slot it means lost state, and the TPM stays
//    in failure mode instead of being re-manufactured.
//

#include "TpmError.h"
#include "Admin.h"
#include "VendorString.h"
#include "stdint.h"
#include "string.h"

#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <utee_syscalls.h>
#include <utee_types.h>

//
// Overall size of NV, not just the TPM's NV storage
//
#define NV_CHIP_MEMORY_SIZE	(NV_MEMORY_SIZE + NV_TPM_STATE_SIZE)

//
// Bump NV_FORMAT whenever the meaning of the bytes in s_NV changes (reference
// revision, profile, admin area): it renames the objects, so the next boot
// manufactures a new TPM instead of misreading the old one.
//
#define NV_FORMAT	'1'

//
// Slot trailer in the unused end of the admin area: seq, CRC-32 of all bytes
// before the CRC. A change of the NV size fails the length or the CRC check.
//
#define NV_SEQ_OFFSET		(NV_CHIP_MEMORY_SIZE - 12)
#define NV_CRC_OFFSET		(NV_CHIP_MEMORY_SIZE - 4)
_Static_assert(sizeof(TPM_CHIP_STATE) + sizeof(FTPM_PPI_STATE) <= TPM_STATE_SIZE &&
               NV_MEMORY_SIZE + TPM_STATE_SIZE <= NV_SEQ_OFFSET,
               "slot trailer overlaps the admin state");

#define NV_SLOTS	2
#define NV_MARKER	2
#define NV_ATTEMPTS	3
// The SPI-NOR driver gives up on an erase after 80 ms; the chip may take 400.
#define NV_SETTLE_MS	400

#define NV_FLAGS_RW	(TEE_DATA_FLAG_ACCESS_READ | TEE_DATA_FLAG_ACCESS_WRITE | \
                         TEE_DATA_FLAG_ACCESS_WRITE_META)

// The NOR FS allocates every storage call's whole sector span from the core
// heap, for writes without a NULL check: keep each call inside one sector.
// Objects start on a sector; their data follows the 24-byte GP header.
#define NV_SECTOR	4096U
#define NV_GP_HEADER	24U

enum { NV_ABSENT, NV_INVALID, NV_VALID, NV_ERROR };
enum { NV_IO_READ, NV_IO_WRITE, NV_IO_CHECK };

static const char s_objId[3][6] = {
    { 'f', 'T', 'P', 'M', NV_FORMAT, 'A' },
    { 'f', 'T', 'P', 'M', NV_FORMAT, 'B' },
    { 'f', 'T', 'P', 'M', NV_FORMAT, 'M' },
};

//
// NV state
//
static UCHAR  s_NV[NV_CHIP_MEMORY_SIZE];
static UCHAR  s_cmp[4096];        // read-back buffer
static UINT64 s_seq;              // generation of the newest valid slot
static int    s_next;             // slot the next commit writes
static BOOL   s_exists[NV_SLOTS];
static BOOL   s_marker;
static BOOL   s_settle;           // an operation failed: let the chip finish first
static BOOL   s_dirty;
static BOOL   s_loaded;
static BOOL   s_failed;
static BOOL   s_NVChipFileNeedsManufacture = FALSE;

static UINT32
_plat__Crc(
    void
    )
{
    UINT32 crc = 0xFFFFFFFF;
    unsigned int i, k;

    for (i = 0; i < NV_CRC_OFFSET; i++) {
        crc ^= s_NV[i];
        for (k = 0; k < 8; k++)
            crc = (crc >> 1) ^ (0xEDB88320U & (0U - (crc & 1U)));
    }
    return ~crc;
}

// Busy-wait on the system counter: TEE_Wait() needs an RPC the UEFI client does
// not serve. Called before every storage operation.
static void
_plat__Settle(
    void
    )
{
    TEE_Time t0, t;

    if (!s_settle || _utee_get_time(UTEE_TIME_CAT_SYSTEM, &t0))
        return;
    s_settle = FALSE;
    while (!_utee_get_time(UTEE_TIME_CAT_SYSTEM, &t) &&
           (t.seconds - t0.seconds) * 1000ULL + t.millis - t0.millis < NV_SETTLE_MS)
        ;
}

static TEE_Result
_plat__Open(
    int              obj,
    uint32_t         flags,
    uint32_t        *h
    )
{
    TEE_Result r;

    _plat__Settle();
    r = _utee_storage_obj_open(CFG_FTPM_TA_TEE_STORAGE_ID, s_objId[obj],
                               sizeof(s_objId[obj]), flags, h);
    if (r != TEE_SUCCESS && r != TEE_ERROR_ITEM_NOT_FOUND)
        s_settle = TRUE;
    return r;
}

// Read s_NV from, write it to, or compare it with the open slot 'h', one
// sector at a time. A wrong header size costs a read-modify-write, not data.
static TEE_Result
_plat__Io(
    uint32_t         h,
    int              mode
    )
{
    unsigned int off, len;
    uint64_t n = 0;
    TEE_Result r = TEE_SUCCESS;

    for (off = 0; r == TEE_SUCCESS && off < sizeof(s_NV); off += len) {
        len = NV_SECTOR - (off + NV_GP_HEADER) % NV_SECTOR;
        if (len > sizeof(s_NV) - off)
            len = sizeof(s_NV) - off;
        if (mode == NV_IO_WRITE) {
            r = _utee_storage_obj_write(h, &s_NV[off], len);
            continue;
        }
        r = _utee_storage_obj_read(h, mode == NV_IO_READ ? &s_NV[off] : s_cmp,
                                   len, &n);
        if (r == TEE_SUCCESS &&
            (n != len || (mode == NV_IO_CHECK && memcmp(s_cmp, &s_NV[off], len))))
            r = TEE_ERROR_CORRUPT_OBJECT;
    }
    return r;
}

// Read slot 'i' into s_NV. A slot with an unparsable GP header is reported
// CORRUPT and removed by the core.
static int
_plat__ReadSlot(
    int              i
    )
{
    uint32_t h;
    UINT32 crc;
    TEE_Result r = _plat__Open(i, TEE_DATA_FLAG_ACCESS_READ, &h);

    if (r == TEE_ERROR_ITEM_NOT_FOUND)
        return NV_ABSENT;
    if (r == TEE_SUCCESS) {
        r = _plat__Io(h, NV_IO_READ);
        _utee_cryp_obj_close(h);
    }
    if (r == TEE_ERROR_CORRUPT_OBJECT)
        return NV_INVALID;
    if (r != TEE_SUCCESS) {
        s_settle = TRUE;
        return NV_ERROR;
    }
    memcpy(&crc, &s_NV[NV_CRC_OFFSET], sizeof(crc));
    return crc == _plat__Crc() ? NV_VALID : NV_INVALID;
}

static int
_plat__ReadMarker(
    void
    )
{
    uint32_t h;
    TEE_Result r = _plat__Open(NV_MARKER, TEE_DATA_FLAG_ACCESS_READ, &h);

    if (r == TEE_SUCCESS)
        _utee_cryp_obj_close(h);
    if (r == TEE_ERROR_ITEM_NOT_FOUND)
        return NV_ABSENT;
    return (r == TEE_SUCCESS || r == TEE_ERROR_CORRUPT_OBJECT) ? NV_VALID : NV_ERROR;
}

// Returns 0 if s_NV holds the newest generation, 1 if the TPM must be
// manufactured, -1 if NV is unavailable.
static int
_plat__Load(
    void
    )
{
    int st[NV_SLOTS], marker, i, n, pass, newest;
    UINT64 seq[NV_SLOTS];

    for (pass = 0; ; pass++) {
        for (i = 0; i < NV_SLOTS; i++) {
            for (n = 0; n < NV_ATTEMPTS && (st[i] = _plat__ReadSlot(i)) == NV_ERROR; n++)
                ;
            memcpy(&seq[i], &s_NV[NV_SEQ_OFFSET], sizeof(seq[i]));
        }
        for (n = 0; n < NV_ATTEMPTS && (marker = _plat__ReadMarker()) == NV_ERROR; n++)
            ;
        if (st[0] == NV_ERROR || st[1] == NV_ERROR || marker == NV_ERROR)
            return -1;
        // A busy chip can make an object read as missing or garbage: before
        // trusting such a result, give the chip time to finish and read again.
        if (pass || (st[0] == NV_VALID && st[1] == NV_VALID && marker == NV_VALID))
            break;
        s_settle = TRUE;
    }

    s_marker = marker == NV_VALID;
    newest = -1;
    for (i = 0; i < NV_SLOTS; i++) {
        s_exists[i] = st[i] != NV_ABSENT;
        if (st[i] == NV_VALID && (newest < 0 || seq[i] > seq[newest]))
            newest = i;
    }
    if (newest < 0) {
        s_seq = 0;
        s_next = 0;
        if (!s_marker)
            return 1;
        EMSG("fTPM: NV state lost (no valid slot), TPM in failure mode");
        return -1;
    }
    s_seq = seq[newest];
    s_next = !newest;
    if (newest == NV_SLOTS - 1)
        return 0;
    for (n = 0; n < NV_ATTEMPTS && (st[0] = _plat__ReadSlot(0)) == NV_ERROR; n++)
        ;
    return st[0] == NV_VALID ? 0 : -1;
}

// Write s_NV as generation s_seq + 1 to slot s_next and read it back.
static BOOL
_plat__WriteSlot(
    void
    )
{
    UINT64 seq = s_seq + 1;
    UINT32 crc;
    uint32_t h;
    TEE_Result r = TEE_ERROR_ITEM_NOT_FOUND;

    memcpy(&s_NV[NV_SEQ_OFFSET], &seq, sizeof(seq));
    crc = _plat__Crc();
    memcpy(&s_NV[NV_CRC_OFFSET], &crc, sizeof(crc));

    if (s_exists[s_next]) {
        r = _plat__Open(s_next, NV_FLAGS_RW, &h);
        // A busy chip can make the FAT look empty: believe NOT_FOUND only when
        // it is seen again after the chip had NV_SETTLE_MS to finish.
        if (r == TEE_ERROR_ITEM_NOT_FOUND || r == TEE_ERROR_CORRUPT_OBJECT) {
            s_settle = TRUE;
            r = _plat__Open(s_next, NV_FLAGS_RW, &h);
            s_exists[s_next] = r != TEE_ERROR_ITEM_NOT_FOUND;
        }
        // Same size from offset 0: in-place updates that leave the FAT alone
        // and erase each of the slot's sectors once.
        if (r == TEE_SUCCESS) {
            r = _plat__Io(h, NV_IO_WRITE);
            _utee_cryp_obj_close(h);
        }
    }
    if (!s_exists[s_next]) {
        // The NOR FS copies a new object's data in sector-sized steps.
        _plat__Settle();
        r = _utee_storage_obj_create(CFG_FTPM_TA_TEE_STORAGE_ID, s_objId[s_next],
                                     sizeof(s_objId[s_next]),
                                     NV_FLAGS_RW | TEE_DATA_FLAG_OVERWRITE, 0,
                                     s_NV, sizeof(s_NV), &h);
        if (r == TEE_SUCCESS) {
            _utee_cryp_obj_close(h);
            s_exists[s_next] = TRUE;
        }
    }
    if (r != TEE_SUCCESS) {
        s_settle = TRUE;
        return FALSE;
    }

    if (_plat__Open(s_next, TEE_DATA_FLAG_ACCESS_READ, &h) != TEE_SUCCESS)
        return FALSE;
    r = _plat__Io(h, NV_IO_CHECK);
    _utee_cryp_obj_close(h);
    if (r != TEE_SUCCESS)
        s_settle = TRUE;
    return r == TEE_SUCCESS;
}

static BOOL
_plat__CreateMarker(
    void
    )
{
    uint32_t h;
    TEE_Result r;

    _plat__Settle();
    r = _utee_storage_obj_create(CFG_FTPM_TA_TEE_STORAGE_ID, s_objId[NV_MARKER],
                                 sizeof(s_objId[NV_MARKER]),
                                 NV_FLAGS_RW | TEE_DATA_FLAG_OVERWRITE, 0,
                                 NULL, 0, &h);
    if (r != TEE_SUCCESS) {
        s_settle = TRUE;
        return FALSE;
    }
    _utee_cryp_obj_close(h);
    return TRUE;
}

BOOL
_plat__NvNeedsManufacture()
{
    return s_NVChipFileNeedsManufacture;
}

//***_plat__NVEnable()
// Enable NV memory: load the newest valid generation from storage.
// return type: int
//      0           NV loaded, or there is no NV state yet and the TPM must be
//                  manufactured (_plat__NvNeedsManufacture())
//      > 0         NV unavailable: the TPM goes to failure mode
LIB_EXPORT int
_plat__NVEnable(
    void            *platParameter  // IN: platform specific parameters
    )
{
    UNREFERENCED_PARAMETER(platParameter);

    // Load once per instance; later calls report the latched result.
    if (s_loaded)
        return s_failed;
    s_loaded = TRUE;
    s_failed = FALSE;
    s_dirty = FALSE;
    s_NVChipFileNeedsManufacture = FALSE;

    switch (_plat__Load()) {
    case 0:
        _admin__RestoreChipFlags();
        return 0;
    case 1:
        memset(s_NV, 0, sizeof(s_NV));
        s_NVChipFileNeedsManufacture = TRUE;
        s_dirty = TRUE;
        g_chipFlags.flags = 0;
        _admin__SaveChipFlags();
        return 0;
    default:
        memset(s_NV, 0, sizeof(s_NV));
        g_chipFlags.flags = 0;
        s_failed = TRUE;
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
    if (!s_loaded)
        return;
    _plat__NvCommit();
    s_loaded = FALSE;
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
    return (!s_loaded || s_failed) ? 1 : 0;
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
    pAssert((startOffset + size) <= NV_CHIP_MEMORY_SIZE);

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
    return (memcmp(&s_NV[startOffset], data, size) != 0);
}

//***_plat__NvMemoryWrite()
// This function is used to update NV memory. The "write" is to a memory copy of
// NV. At the end of the current command, any changes are written to
// the actual NV memory. Unchanged data does not cause a commit.
LIB_EXPORT int
_plat__NvMemoryWrite(
    unsigned int     startOffset,   // IN: write start
    unsigned int     size,          // IN: size of bytes to write
    void            *data           // OUT: data buffer
    )
{
    pAssert(startOffset + size <= NV_CHIP_MEMORY_SIZE);

    if (memcmp(&s_NV[startOffset], data, size)) {
        s_dirty = TRUE;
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
    pAssert(start + size <= NV_MEMORY_SIZE);

    s_dirty = TRUE;
    memset(&s_NV[start], 0, size);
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
    pAssert(sourceOffset + size <= NV_CHIP_MEMORY_SIZE);
    pAssert(destOffset + size <= NV_CHIP_MEMORY_SIZE);

    s_dirty = TRUE;
    memmove(&s_NV[destOffset], &s_NV[sourceOffset], size);
}

//***_plat__NvCommit()
// This function writes the local copy of NV to NV for permanent store. On
// failure the previous generation stays on storage and NV stays unavailable
// for the rest of this instance.
// return type: int
//  0       NV write success
//  non-0   NV write fail
LIB_EXPORT int
_plat__NvCommit(
    void
    )
{
    int n;

    if (!s_loaded || s_failed)
        return 1;
    if (!s_dirty)
        return 0;
    for (n = 0; n < NV_ATTEMPTS; n++) {
        if (n)
            s_settle = TRUE;
        if (_plat__WriteSlot() && (s_marker || _plat__CreateMarker())) {
            s_marker = TRUE;
            s_seq++;
            s_next = !s_next;
            s_dirty = FALSE;
            return 0;
        }
    }
    EMSG("fTPM: NV commit failed, TPM in failure mode");
    s_failed = TRUE;
    return 1;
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

/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Crash-consistent fTPM NV store on GP persistent objects.
 *
 * The TPM NV image (s_NV in NVMem.c) is split into fixed chunks. Every chunk
 * has two copies (A/B) and the store keeps two manifests (M0/M1). A commit
 * writes each dirty chunk to the copy the active manifest does not reference,
 * verifies it, then writes a manifest with sequence+1 to the inactive manifest
 * slot. Writing that manifest is the single commit point: until it is durable
 * the active manifest and every chunk it references are untouched.
 *
 * Every object is exactly NVS_OBJ_LEN bytes of GP data, so together with the
 * 24-byte GP object header it fills one 4 KiB NOR sector: each object write is
 * an in-place update of one sector and never moves the object or rewrites the
 * NOR FS FAT.
 *
 * All storage I/O uses the raw libutee syscalls, never the TEE_*Object*
 * wrappers, because those panic on unexpected storage error codes.
 */
#ifndef NV_STORE_H
#define NV_STORE_H

#include <stdbool.h>
#include <stdint.h>

/* GP data bytes per object: one 4 KiB sector minus the 24-byte GP header. */
#define NVS_OBJ_LEN		4072U
#define NVS_CHUNK_HDR_LEN	32U
#define NVS_CHUNK_PAYLOAD	(NVS_OBJ_LEN - NVS_CHUNK_HDR_LEN)
#define NVS_MAX_CHUNKS		8U

/* Storage operation attempts and backoff (ms) before attempt n (n >= 1). */
#define NVS_WRITE_ATTEMPTS	5U
#define NVS_READ_ATTEMPTS	3U

typedef enum {
	/* A valid generation was loaded into the caller's buffer. */
	NVS_LOAD_OK = 0,
	/* None of our objects exist: first run of this TA. */
	NVS_LOAD_EMPTY,
	/* Objects exist but no generation is valid (torn, erased, foreign). */
	NVS_LOAD_INVALID,
	/* Storage errors kept us from deciding; nothing may be written. */
	NVS_LOAD_UNAVAILABLE,
} NvStoreLoadResult;

/*
 * Load the newest valid generation of a 'size'-byte NV image with layout tag
 * 'layout' into 'state'. Only reads storage. Resets all store state, so it is
 * also how a (simulated) reboot re-initialises the store.
 * On anything but NVS_LOAD_OK the content of 'state' is undefined.
 */
NvStoreLoadResult NvStoreLoad(uint8_t *state, uint32_t size, uint32_t layout);

/*
 * Commit 'state'. 'dirty' has bit i set for every chunk changed since the
 * last successful commit (see NvStoreChunkOf()); after a load that was not
 * NVS_LOAD_OK every chunk is written regardless.
 * Returns 0 on success. On failure the previously committed generation is
 * intact, the store latches failed and refuses all further commits.
 */
int NvStoreCommit(const uint8_t *state, uint32_t dirty);

/* Index of the chunk holding byte 'offset' of the NV image. */
static inline uint32_t NvStoreChunkOf(uint32_t offset)
{
	return offset / NVS_CHUNK_PAYLOAD;
}

/* True once a commit failed or the last load was NVS_LOAD_UNAVAILABLE. */
bool NvStoreFailed(void);

/* Sequence number of the active (last committed or loaded) generation. */
uint64_t NvStoreSequence(void);

#endif /* NV_STORE_H */

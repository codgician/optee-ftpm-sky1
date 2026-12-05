// SPDX-License-Identifier: BSD-2-Clause
/*
 * Crash-consistent fTPM NV store; see NvStore.h for the design.
 *
 * Invariants:
 *  - The active manifest slot and every chunk copy it references are never
 *    written. A commit only writes copies the active manifest does not
 *    reference and then the inactive manifest slot.
 *  - Every write is read back and compared before the commit moves on.
 *  - A load only reads; it accepts a generation only if its manifest and all
 *    referenced chunks carry matching magic, version, layout, index, sequence
 *    and CRC-32.
 *  - No storage error reaches TEE_Panic: only raw syscalls are used and every
 *    handle is closed exactly once on every path.
 */

#include <stddef.h>
#include <string.h>
#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <utee_syscalls.h>
#include <utee_types.h>
#include <trace.h>

#include "NvStore.h"

#ifndef CFG_FTPM_TA_TEE_STORAGE_ID
#define CFG_FTPM_TA_TEE_STORAGE_ID TEE_STORAGE_PRIVATE_NOR
#endif

#define NVS_MANIFEST_MAGIC	0x4D564E46U	/* "FNVM" */
#define NVS_CHUNK_MAGIC		0x43564E46U	/* "FNVC" */
#define NVS_FORMAT_VERSION	1U

#define NVS_FLAGS_READ		TEE_DATA_FLAG_ACCESS_READ
#define NVS_FLAGS_RW		(TEE_DATA_FLAG_ACCESS_READ | \
				 TEE_DATA_FLAG_ACCESS_WRITE | \
				 TEE_DATA_FLAG_ACCESS_WRITE_META)

struct nvs_chunk_hdr {
	uint32_t magic;
	uint16_t version;
	uint16_t index;
	uint64_t seq;		/* generation that wrote this copy */
	uint32_t len;		/* payload bytes */
	uint32_t layout;
	uint32_t reserved;
	uint32_t crc;		/* CRC-32 of header (crc = 0) and payload */
};

struct nvs_entry {
	uint64_t seq;		/* chunk header seq the copy must carry */
	uint32_t crc;		/* chunk header crc the copy must carry */
	uint8_t copy;		/* 0 = A, 1 = B */
	uint8_t pad[3];
};

struct nvs_manifest {
	uint32_t magic;
	uint16_t version;
	uint16_t length;	/* sizeof(struct nvs_manifest) */
	uint64_t seq;
	uint32_t state_size;
	uint32_t layout;
	uint32_t chunk_payload;
	uint32_t chunks;
	struct nvs_entry entry[NVS_MAX_CHUNKS];
	uint32_t reserved;
	uint32_t crc;		/* CRC-32 of all bytes before this field */
};

_Static_assert(sizeof(struct nvs_chunk_hdr) == NVS_CHUNK_HDR_LEN,
	       "chunk header size");
_Static_assert(sizeof(struct nvs_manifest) <= NVS_OBJ_LEN, "manifest size");

static const uint32_t s_writeBackoffMs[NVS_WRITE_ATTEMPTS] = {
	0, 100, 200, 400, 800
};
static const uint32_t s_readBackoffMs[NVS_READ_ATTEMPTS] = { 0, 50, 100 };

/* Store state; reset by NvStoreLoad(). */
static uint32_t s_size;
static uint32_t s_layout;
static uint32_t s_chunks;
static bool s_haveActive;	/* s_active describes a committed generation */
static uint8_t s_activeSlot;	/* slot of s_active; commits go to the other */
static struct nvs_manifest s_active;
static uint64_t s_seqBase;	/* newest sequence seen; next commit is +1 */
static bool s_failed;

/* One object of I/O at a time; never on the stack. */
static uint8_t s_obj[NVS_OBJ_LEN];
static uint8_t s_verify[NVS_OBJ_LEN + 1];

struct nvs_id {
	char b[9];		/* NUL-terminated for logging */
	uint32_t len;
};

static struct nvs_id manifest_id(uint32_t slot)
{
	struct nvs_id id = { .b = "FTNV.M0", .len = 7 };

	id.b[6] = (char)('0' + slot);
	return id;
}

static struct nvs_id chunk_id(uint32_t index, uint32_t copy)
{
	struct nvs_id id = { .b = "FTNV.C0A", .len = 8 };

	id.b[6] = (char)('0' + index);
	id.b[7] = (char)('A' + copy);
	return id;
}

static uint32_t crc32_update(uint32_t crc, const void *data, size_t len)
{
	const uint8_t *p = data;
	size_t n = 0;
	int k = 0;

	crc = ~crc;
	for (n = 0; n < len; n++) {
		crc ^= p[n];
		for (k = 0; k < 8; k++)
			crc = (crc >> 1) ^ (0xEDB88320U & (0U - (crc & 1U)));
	}
	return ~crc;
}

/* True if 'a' is a newer sequence than 'b', modulo 2^64. */
static bool seq_newer(uint64_t a, uint64_t b)
{
	return (int64_t)(a - b) > 0;
}

static uint32_t chunk_len(uint32_t index)
{
	uint32_t start = index * NVS_CHUNK_PAYLOAD;
	uint32_t left = s_size - start;

	return left < NVS_CHUNK_PAYLOAD ? left : NVS_CHUNK_PAYLOAD;
}

static uint32_t manifest_crc(const struct nvs_manifest *m)
{
	return crc32_update(0, m, offsetof(struct nvs_manifest, crc));
}

static uint32_t chunk_crc(const struct nvs_chunk_hdr *h, const uint8_t *payload)
{
	struct nvs_chunk_hdr tmp = *h;

	tmp.crc = 0;
	return crc32_update(crc32_update(0, &tmp, sizeof(tmp)), payload, h->len);
}

/*
 * Busy-wait on the system counter. TEE_Wait() is not usable: it issues an
 * OPTEE_RPC_CMD_SUSPEND that our UEFI client rejects, and libutee panics on
 * that error. The system time syscall is serviced from CNTPCT without RPC.
 */
static void nvs_delay_ms(uint32_t ms)
{
	TEE_Time start = { };
	TEE_Time now = { };
	uint64_t t0 = 0;

	if (!ms || _utee_get_time(UTEE_TIME_CAT_SYSTEM, &start))
		return;
	t0 = (uint64_t)start.seconds * 1000 + start.millis;
	do {
		if (_utee_get_time(UTEE_TIME_CAT_SYSTEM, &now))
			return;
	} while ((uint64_t)now.seconds * 1000 + now.millis - t0 < ms);
}

enum nvs_read {
	NVS_RD_OK,
	NVS_RD_ABSENT,		/* ITEM_NOT_FOUND */
	NVS_RD_CORRUPT,		/* core found the GP header corrupt (and dropped it) */
	NVS_RD_EIO,
};

/* One open/read/close of up to 'cap' bytes. */
static enum nvs_read read_once(const struct nvs_id *id, uint8_t *buf,
			       uint32_t cap, uint32_t *got)
{
	TEE_Result res = TEE_SUCCESS;
	uint32_t h = 0;
	uint64_t count = 0;

	res = _utee_storage_obj_open(CFG_FTPM_TA_TEE_STORAGE_ID, id->b, id->len,
				     NVS_FLAGS_READ, &h);
	if (res == TEE_ERROR_ITEM_NOT_FOUND)
		return NVS_RD_ABSENT;
	if (res == TEE_ERROR_CORRUPT_OBJECT)
		return NVS_RD_CORRUPT;
	if (res != TEE_SUCCESS)
		return NVS_RD_EIO;

	res = _utee_storage_obj_read(h, buf, cap, &count);
	_utee_cryp_obj_close(h);
	if (res == TEE_ERROR_CORRUPT_OBJECT)
		return NVS_RD_CORRUPT;
	if (res != TEE_SUCCESS || count > cap)
		return NVS_RD_EIO;
	*got = (uint32_t)count;
	return NVS_RD_OK;
}

static TEE_Result create_obj(const struct nvs_id *id, const uint8_t *buf)
{
	TEE_Result res = TEE_SUCCESS;
	uint32_t h = 0;

	res = _utee_storage_obj_create(CFG_FTPM_TA_TEE_STORAGE_ID, id->b,
				       id->len,
				       NVS_FLAGS_RW | TEE_DATA_FLAG_OVERWRITE,
				       0 /* TEE_HANDLE_NULL: no attributes */,
				       buf, NVS_OBJ_LEN, &h);
	if (res == TEE_SUCCESS)
		_utee_cryp_obj_close(h);
	return res;
}

/* Make object 'id' hold exactly NVS_OBJ_LEN bytes of 'buf' (unverified). */
static TEE_Result write_once(const struct nvs_id *id, const uint8_t *buf)
{
	TEE_Result res = TEE_SUCCESS;
	TEE_ObjectInfo info = { };
	uint32_t h = 0;

	res = _utee_storage_obj_open(CFG_FTPM_TA_TEE_STORAGE_ID, id->b, id->len,
				     NVS_FLAGS_RW, &h);
	if (res == TEE_ERROR_ITEM_NOT_FOUND || res == TEE_ERROR_CORRUPT_OBJECT)
		return create_obj(id, buf);
	if (res != TEE_SUCCESS)
		return res;

	res = _utee_cryp_obj_get_info(h, &info);
	if (res == TEE_SUCCESS && info.dataSize != NVS_OBJ_LEN) {
		/*
		 * Wrong size (e.g. an interrupted create): an in-place update
		 * is impossible, replace the object. Delete also closes h.
		 */
		res = _utee_storage_obj_del(h);
		if (res == TEE_SUCCESS)
			return create_obj(id, buf);
	} else if (res == TEE_SUCCESS) {
		/* Same size from offset 0: one in-place sector update. */
		res = _utee_storage_obj_seek(h, 0, TEE_DATA_SEEK_SET);
		if (res == TEE_SUCCESS)
			res = _utee_storage_obj_write(h, buf, NVS_OBJ_LEN);
	}
	_utee_cryp_obj_close(h);
	return res;
}

static bool verify_obj(const struct nvs_id *id, const uint8_t *buf)
{
	uint32_t got = 0;

	if (read_once(id, s_verify, sizeof(s_verify), &got) != NVS_RD_OK)
		return false;
	return got == NVS_OBJ_LEN && !memcmp(s_verify, buf, NVS_OBJ_LEN);
}

/* Write and read back with bounded retries and backoff. */
static bool write_obj(const struct nvs_id *id, const uint8_t *buf)
{
	TEE_Result res = TEE_SUCCESS;
	uint32_t n = 0;

	for (n = 0; n < NVS_WRITE_ATTEMPTS; n++) {
		nvs_delay_ms(s_writeBackoffMs[n]);
		res = write_once(id, buf);
		if (res == TEE_SUCCESS && verify_obj(id, buf))
			return true;
		EMSG("fTPM NV: write %s attempt %u failed (0x%x)", id->b,
		     n + 1, res);
	}
	return false;
}

enum nvs_obj_state {
	NVS_OBJ_VALID,
	NVS_OBJ_ABSENT,
	NVS_OBJ_INVALID,	/* present but not acceptable */
	NVS_OBJ_EIO,		/* could not be read */
};

typedef bool (*nvs_validate_fn)(const uint8_t *buf, uint32_t got,
				const void *arg);

/*
 * Read an object into s_obj until it validates. Absent and corrupt results
 * are retried too: a failed FAT read must not look like a missing object.
 * Storage errors dominate invalid content so that a transiently unreadable
 * store is never mistaken for a dead one.
 */
static enum nvs_obj_state read_valid(const struct nvs_id *id,
				     nvs_validate_fn valid, const void *arg)
{
	bool eio = false;
	bool present = false;
	uint32_t got = 0;
	uint32_t n = 0;

	for (n = 0; n < NVS_READ_ATTEMPTS; n++) {
		nvs_delay_ms(s_readBackoffMs[n]);
		switch (read_once(id, s_obj, sizeof(s_obj), &got)) {
		case NVS_RD_OK:
			present = true;
			if (valid(s_obj, got, arg))
				return NVS_OBJ_VALID;
			break;
		case NVS_RD_CORRUPT:
			present = true;
			break;
		case NVS_RD_ABSENT:
			break;
		default:
			eio = true;
			break;
		}
	}
	if (eio)
		return NVS_OBJ_EIO;
	return present ? NVS_OBJ_INVALID : NVS_OBJ_ABSENT;
}

static bool manifest_valid(const uint8_t *buf, uint32_t got,
			   const void *arg __unused)
{
	struct nvs_manifest m = { };
	uint32_t i = 0;

	if (got < sizeof(m))
		return false;
	memcpy(&m, buf, sizeof(m));
	if (m.magic != NVS_MANIFEST_MAGIC || m.version != NVS_FORMAT_VERSION ||
	    m.length != sizeof(m) || m.state_size != s_size ||
	    m.layout != s_layout || m.chunk_payload != NVS_CHUNK_PAYLOAD ||
	    m.chunks != s_chunks || m.crc != manifest_crc(&m))
		return false;
	for (i = 0; i < s_chunks; i++)
		if (m.entry[i].copy > 1)
			return false;
	return true;
}

struct chunk_expect {
	uint32_t index;
	const struct nvs_entry *entry;
};

static bool chunk_valid(const uint8_t *buf, uint32_t got, const void *arg)
{
	const struct chunk_expect *e = arg;
	struct nvs_chunk_hdr h = { };

	if (got < sizeof(h))
		return false;
	memcpy(&h, buf, sizeof(h));
	if (h.magic != NVS_CHUNK_MAGIC || h.version != NVS_FORMAT_VERSION ||
	    h.index != e->index || h.layout != s_layout ||
	    h.len != chunk_len(e->index) || got < sizeof(h) + h.len ||
	    h.seq != e->entry->seq || h.crc != e->entry->crc)
		return false;
	return h.crc == chunk_crc(&h, buf + sizeof(h));
}

static bool chunk_hdr_any(const uint8_t *buf __unused, uint32_t got __unused,
			  const void *arg __unused)
{
	return true;
}

/* Load every chunk of manifest 'm' into 'state'. */
static enum nvs_obj_state load_generation(const struct nvs_manifest *m,
					  uint8_t *state)
{
	struct chunk_expect e = { };
	struct nvs_id id = { };
	enum nvs_obj_state st = NVS_OBJ_VALID;
	uint32_t i = 0;

	for (i = 0; i < s_chunks; i++) {
		e.index = i;
		e.entry = &m->entry[i];
		id = chunk_id(i, m->entry[i].copy);
		st = read_valid(&id, chunk_valid, &e);
		if (st != NVS_OBJ_VALID)
			return st == NVS_OBJ_EIO ? NVS_OBJ_EIO : NVS_OBJ_INVALID;
		memcpy(state + i * NVS_CHUNK_PAYLOAD,
		       s_obj + sizeof(struct nvs_chunk_hdr), chunk_len(i));
	}
	return NVS_OBJ_VALID;
}

NvStoreLoadResult NvStoreLoad(uint8_t *state, uint32_t size, uint32_t layout)
{
	struct nvs_manifest m[2] = { };
	enum nvs_obj_state st[2] = { };
	enum nvs_obj_state gen = NVS_OBJ_INVALID;
	struct nvs_id id = { };
	bool eio = false;
	bool present = false;
	uint32_t order[2] = { 0, 1 };
	uint32_t slot = 0;
	uint32_t i = 0;
	uint32_t c = 0;

	s_size = size;
	s_layout = layout;
	s_chunks = (size + NVS_CHUNK_PAYLOAD - 1) / NVS_CHUNK_PAYLOAD;
	s_haveActive = false;
	s_activeSlot = 1;	/* first commit then goes to slot 0 */
	memset(&s_active, 0, sizeof(s_active));
	s_seqBase = 0;
	s_failed = false;
	if (!size || s_chunks > NVS_MAX_CHUNKS) {
		EMSG("fTPM NV: unsupported NV size %u", size);
		s_failed = true;
		return NVS_LOAD_UNAVAILABLE;
	}

	for (slot = 0; slot < 2; slot++) {
		id = manifest_id(slot);
		st[slot] = read_valid(&id, manifest_valid, NULL);
		if (st[slot] == NVS_OBJ_VALID)
			memcpy(&m[slot], s_obj, sizeof(m[slot]));
		present |= st[slot] != NVS_OBJ_ABSENT;
		eio |= st[slot] == NVS_OBJ_EIO;
	}

	/*
	 * An unreadable manifest might be the newest generation: loading the
	 * other one would roll back, writing would destroy it.
	 */
	if (eio) {
		EMSG("fTPM NV: manifest unreadable, NV unavailable");
		s_failed = true;
		return NVS_LOAD_UNAVAILABLE;
	}

	if (st[0] == NVS_OBJ_VALID && st[1] == NVS_OBJ_VALID &&
	    seq_newer(m[1].seq, m[0].seq)) {
		order[0] = 1;
		order[1] = 0;
	}
	/*
	 * Number the next generation above every manifest seen, so that no stale
	 * manifest can ever match chunks written later. Without a loadable
	 * generation the next commit goes to the slot other than the newest one.
	 */
	for (i = 0; i < 2; i++) {
		slot = order[i];
		if (st[slot] == NVS_OBJ_VALID) {
			s_seqBase = m[slot].seq;
			s_activeSlot = (uint8_t)slot;
			break;
		}
	}

	for (i = 0; i < 2; i++) {
		slot = order[i];
		if (st[slot] != NVS_OBJ_VALID)
			continue;
		gen = load_generation(&m[slot], state);
		if (gen == NVS_OBJ_VALID) {
			s_active = m[slot];
			s_activeSlot = (uint8_t)slot;
			s_haveActive = true;
			if (i)
				EMSG("fTPM NV: newest generation invalid, using seq %llu",
				     (unsigned long long)m[slot].seq);
			return NVS_LOAD_OK;
		}
		if (gen == NVS_OBJ_EIO) {
			EMSG("fTPM NV: chunk unreadable, NV unavailable");
			s_failed = true;
			return NVS_LOAD_UNAVAILABLE;
		}
	}

	if (!present) {
		/* No manifest at all: only a first run if no chunk exists either. */
		for (i = 0; i < s_chunks && !present; i++) {
			for (c = 0; c < 2 && !present; c++) {
				id = chunk_id(i, c);
				switch (read_valid(&id, chunk_hdr_any, NULL)) {
				case NVS_OBJ_ABSENT:
					break;
				case NVS_OBJ_EIO:
					EMSG("fTPM NV: chunk unreadable, NV unavailable");
					s_failed = true;
					return NVS_LOAD_UNAVAILABLE;
				default:
					present = true;
					break;
				}
			}
		}
		if (!present)
			return NVS_LOAD_EMPTY;
	}

	EMSG("fTPM NV: objects present but no valid generation; TPM will be re-manufactured");
	return NVS_LOAD_INVALID;
}

static bool commit_chunk(const uint8_t *state, uint32_t i, uint64_t seq,
			 struct nvs_entry *entry)
{
	struct nvs_chunk_hdr h = {
		.magic = NVS_CHUNK_MAGIC,
		.version = NVS_FORMAT_VERSION,
		.index = (uint16_t)i,
		.seq = seq,
		.len = chunk_len(i),
		.layout = s_layout,
	};
	uint8_t copy = s_haveActive ? (uint8_t)(s_active.entry[i].copy ^ 1) : 0;
	struct nvs_id id = chunk_id(i, copy);

	h.crc = chunk_crc(&h, state + i * NVS_CHUNK_PAYLOAD);
	memset(s_obj, 0, sizeof(s_obj));
	memcpy(s_obj, &h, sizeof(h));
	memcpy(s_obj + sizeof(h), state + i * NVS_CHUNK_PAYLOAD, h.len);
	if (!write_obj(&id, s_obj))
		return false;
	entry->seq = seq;
	entry->crc = h.crc;
	entry->copy = copy;
	return true;
}

int NvStoreCommit(const uint8_t *state, uint32_t dirty)
{
	struct nvs_manifest m = s_active;
	struct nvs_id id = { };
	uint8_t slot = (uint8_t)(s_activeSlot ^ 1);
	uint32_t i = 0;

	if (s_failed)
		return -1;
	if (!s_haveActive)
		dirty = (1U << s_chunks) - 1;
	dirty &= (1U << s_chunks) - 1;
	if (!dirty)
		return 0;

	m.magic = NVS_MANIFEST_MAGIC;
	m.version = NVS_FORMAT_VERSION;
	m.length = sizeof(m);
	m.seq = s_seqBase + 1;
	m.state_size = s_size;
	m.layout = s_layout;
	m.chunk_payload = NVS_CHUNK_PAYLOAD;
	m.chunks = s_chunks;
	m.reserved = 0;

	for (i = 0; i < s_chunks; i++)
		if ((dirty & (1U << i)) &&
		    !commit_chunk(state, i, m.seq, &m.entry[i]))
			goto fail;

	/* Commit point. */
	m.crc = manifest_crc(&m);
	memset(s_obj, 0, sizeof(s_obj));
	memcpy(s_obj, &m, sizeof(m));
	id = manifest_id(slot);
	if (!write_obj(&id, s_obj))
		goto fail;

	s_active = m;
	s_activeSlot = slot;
	s_haveActive = true;
	s_seqBase = m.seq;
	return 0;

fail:
	EMSG("fTPM NV: commit of seq %llu failed, keeping seq %llu on storage",
	     (unsigned long long)m.seq, (unsigned long long)s_active.seq);
	s_failed = true;
	return -1;
}

bool NvStoreFailed(void)
{
	return s_failed;
}

uint64_t NvStoreSequence(void)
{
	return s_active.seq;
}

#ifdef NVS_HOST_TEST
/* Host test only: pretend the newest generation seen has sequence 'seq'. */
void NvStoreTestSetSequence(uint64_t seq)
{
	s_seqBase = seq;
}
#endif

// SPDX-License-Identifier: BSD-2-Clause
/* Host fake of the GP storage syscalls; see fake_storage.h. */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <utee_syscalls.h>
#include <utee_types.h>

#include "fake_storage.h"

#define MAX_OBJS	64
#define MAX_HANDLES	16
#define MAX_DATA	8192
#define HANDLE_BASE	0x4000

struct fobj {
	bool exists;
	bool corrupt_hdr;	/* GP header unreadable: core reports CORRUPT */
	char id[64];
	uint32_t idlen;
	uint8_t data[MAX_DATA];
	uint32_t size;
	uint32_t writes;
};

struct fhandle {
	bool used;
	int obj;
	uint32_t flags;
	uint32_t pos;
};

static struct fobj objs[MAX_OBJS];
static struct fhandle handles[MAX_HANDLES];
static fake_hook_fn hook;
static uint64_t ops;
static uint64_t ops_of[OP_COUNT];
static uint64_t mutations;
static uint64_t now_ms;
static uint64_t waited_ms;
static uint32_t violations;
static char last_violation[160];
static uint32_t rng = 0x2545F491;

jmp_buf fake_reset_point;

static void violation(const char *fmt, ...)
{
	va_list ap;

	violations++;
	va_start(ap, fmt);
	vsnprintf(last_violation, sizeof(last_violation), fmt, ap);
	va_end(ap);
}

static uint8_t rnd8(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 17;
	rng ^= rng << 5;
	return (uint8_t)rng;
}

/* Power cycle: open handles vanish; the fault plan stays installed. */
void fake_reboot(void)
{
	memset(handles, 0, sizeof(handles));
}

void fake_reset_all(void)
{
	memset(objs, 0, sizeof(objs));
	fake_reboot();
	hook = NULL;
	ops = 0;
	memset(ops_of, 0, sizeof(ops_of));
	mutations = 0;
	waited_ms = 0;
	violations = 0;
	last_violation[0] = 0;
}

void fake_set_hook(fake_hook_fn h) { hook = h; }
uint64_t fake_ops(void) { return ops; }
uint64_t fake_ops_of(enum fake_op op) { return ops_of[op]; }
uint64_t fake_mutations(void) { return mutations; }
uint64_t fake_delay_ms(void) { return waited_ms; }
uint32_t fake_violations(void) { return violations; }
const char *fake_last_violation(void) { return last_violation; }

uint32_t fake_open_handles(void)
{
	uint32_t n = 0;
	int i = 0;

	for (i = 0; i < MAX_HANDLES; i++)
		n += handles[i].used;
	return n;
}

static int find(const void *id, uint32_t idlen)
{
	int i = 0;

	for (i = 0; i < MAX_OBJS; i++)
		if (objs[i].exists && objs[i].idlen == idlen &&
		    !memcmp(objs[i].id, id, idlen))
			return i;
	return -1;
}

static int alloc_obj(const void *id, uint32_t idlen)
{
	int i = 0;

	for (i = 0; i < MAX_OBJS; i++) {
		if (!objs[i].exists) {
			memset(&objs[i], 0, sizeof(objs[i]));
			objs[i].exists = true;
			memcpy(objs[i].id, id, idlen);
			objs[i].idlen = idlen;
			return i;
		}
	}
	abort();
}

bool fake_exists(const char *id, uint32_t idlen)
{
	return find(id, idlen) >= 0;
}

void fake_put(const char *id, uint32_t idlen, const void *data, uint32_t len)
{
	int o = find(id, idlen);

	if (o < 0)
		o = alloc_obj(id, idlen);
	memcpy(objs[o].data, data, len);
	objs[o].size = len;
	objs[o].corrupt_hdr = false;
}

void fake_corrupt_header(const char *id, uint32_t idlen)
{
	int o = find(id, idlen);

	if (o >= 0)
		objs[o].corrupt_hdr = true;
}

void fake_flip(const char *id, uint32_t idlen, uint32_t offset)
{
	int o = find(id, idlen);

	if (o >= 0)
		objs[o].data[offset] ^= 0x01;
}

void fake_fill(const char *id, uint32_t idlen, uint8_t value)
{
	int o = find(id, idlen);

	if (o >= 0)
		memset(objs[o].data, value, objs[o].size);
}

uint32_t fake_object_writes(const char *id, uint32_t idlen)
{
	int o = find(id, idlen);

	return o >= 0 ? objs[o].writes : 0;
}

uint64_t fake_digest(const char *id, uint32_t idlen)
{
	uint64_t h = 1469598103934665603ULL;
	int o = find(id, idlen);
	uint32_t i = 0;

	if (o < 0)
		return 0;
	h ^= objs[o].size | (uint64_t)objs[o].corrupt_hdr << 32;
	for (i = 0; i < objs[o].size; i++)
		h = (h ^ objs[o].data[i]) * 1099511628211ULL;
	return h;
}

unsigned fake_object_count(void)
{
	unsigned n = 0;
	int i = 0;

	for (i = 0; i < MAX_OBJS; i++)
		n += objs[i].exists;
	return n;
}

static struct fhandle *get_handle(unsigned long h, const char *who)
{
	unsigned long i = h - HANDLE_BASE;

	if (h < HANDLE_BASE || i >= MAX_HANDLES || !handles[i].used) {
		violation("%s on invalid handle %#lx", who, h);
		return NULL;
	}
	if (!objs[handles[i].obj].exists) {
		violation("%s on handle of a deleted object", who);
		return NULL;
	}
	return &handles[i];
}

static uint32_t new_handle(int obj, uint32_t flags)
{
	int i = 0;

	for (i = 0; i < MAX_HANDLES; i++) {
		if (!handles[i].used) {
			handles[i] = (struct fhandle){ true, obj, flags, 0 };
			return HANDLE_BASE + i;
		}
	}
	violation("handle table exhausted (leak)");
	return 0;
}

static const char *idstr(const void *id, uint32_t idlen)
{
	static char s[65];

	memcpy(s, id, idlen < 64 ? idlen : 64);
	s[idlen < 64 ? idlen : 64] = 0;
	return s;
}

/* Count the op and consult the hook. */
static struct fake_fault begin(enum fake_op op, const char *id)
{
	struct fake_fault f = { ACT_PASS, EFF_COMPLETE, 0 };

	ops_of[op]++;
	if (hook)
		f = hook(op, ops++, id);
	else
		ops++;
	return f;
}

static void maybe_reset(const struct fake_fault *f)
{
	if (f->action == ACT_RESET)
		longjmp(fake_reset_point, 1);
}

/* Apply 'eff' of writing 'len' bytes of 'buf' at 'pos' to object 'o'. */
static void apply_write(int o, uint32_t pos, const uint8_t *buf, uint32_t len,
			enum fake_effect eff)
{
	struct fobj *ob = &objs[o];
	uint32_t end = pos + len;
	uint32_t i = 0;

	if (eff == EFF_NONE)
		return;
	mutations++;
	ob->writes++;
	if (end > ob->size) {
		memset(ob->data + ob->size, 0xFF, end - ob->size);
		ob->size = end;
	}
	switch (eff) {
	case EFF_ERASED:
		memset(ob->data, 0xFF, ob->size);
		ob->corrupt_hdr = true;
		break;
	case EFF_PARTIAL:
		memcpy(ob->data + pos, buf, len / 2);
		memset(ob->data + pos + len / 2, 0xFF, len - len / 2);
		break;
	case EFF_GARBAGE:
		for (i = pos; i < end; i++)
			ob->data[i] = rnd8();
		break;
	default:
		memcpy(ob->data + pos, buf, len);
		break;
	}
}

TEE_Result _utee_storage_obj_open(unsigned long storage_id,
				  const void *object_id, size_t object_id_len,
				  unsigned long flags, uint32_t *obj)
{
	const char *id = idstr(object_id, object_id_len);
	struct fake_fault f = begin(OP_OPEN, id);
	int o = 0;

	if (storage_id != TEE_STORAGE_PRIVATE_NOR)
		violation("open with storage id %#lx", storage_id);
	if (object_id_len == 4) {
		uint32_t v = 0;

		memcpy(&v, object_id, 4);
		if (v >= 0x54504D00 && v <= 0x54504D04)
			violation("vendor object %#x touched", v);
	}
	maybe_reset(&f);
	if (f.action == ACT_ERROR)
		return f.error;
	o = find(object_id, object_id_len);
	if (o < 0)
		return TEE_ERROR_ITEM_NOT_FOUND;
	if (objs[o].corrupt_hdr) {
		/* tee_svc_storage: "Object corrupt", removed by the core. */
		objs[o].exists = false;
		mutations++;
		return TEE_ERROR_CORRUPT_OBJECT;
	}
	*obj = new_handle(o, flags);
	return *obj ? TEE_SUCCESS : TEE_ERROR_OUT_OF_MEMORY;
}

TEE_Result _utee_storage_obj_create(unsigned long storage_id,
				    const void *object_id,
				    size_t object_id_len, unsigned long flags,
				    unsigned long attr, const void *data,
				    size_t len, uint32_t *obj)
{
	const char *id = idstr(object_id, object_id_len);
	struct fake_fault f = begin(OP_CREATE, id);
	int o = find(object_id, object_id_len);

	if (storage_id != TEE_STORAGE_PRIVATE_NOR)
		violation("create with storage id %#lx", storage_id);
	if (attr)
		violation("create with attribute handle");
	if ((f.action == ACT_ERROR || f.action == ACT_RESET) &&
	    f.effect != EFF_COMPLETE) {
		/* An interrupted create may leave a header-only object. */
		if (f.effect != EFF_NONE) {
			if (o < 0)
				o = alloc_obj(object_id, object_id_len);
			objs[o].size = 0;
			objs[o].corrupt_hdr = f.effect == EFF_ERASED;
			mutations++;
		}
		maybe_reset(&f);
		return f.error;
	}
	if (o >= 0 && !(flags & TEE_DATA_FLAG_OVERWRITE))
		return TEE_ERROR_ACCESS_CONFLICT;
	if (o < 0)
		o = alloc_obj(object_id, object_id_len);
	objs[o].size = 0;
	objs[o].corrupt_hdr = false;
	if (f.action == ACT_SHORT)
		len /= 2;
	apply_write(o, 0, data, len,
		    f.action == ACT_SILENT ? f.effect : EFF_COMPLETE);
	*obj = new_handle(o, flags);
	/* The create completed, then power was lost or an error came back. */
	maybe_reset(&f);
	if (f.action == ACT_ERROR) {
		handles[*obj - HANDLE_BASE].used = false;
		return f.error;
	}
	return *obj ? TEE_SUCCESS : TEE_ERROR_OUT_OF_MEMORY;
}

TEE_Result _utee_storage_obj_read(unsigned long obj, void *data, size_t len,
				  uint64_t *count)
{
	struct fhandle *h = get_handle(obj, "read");
	struct fake_fault f = begin(OP_READ, h ? objs[h->obj].id : "?");
	struct fobj *ob = NULL;
	uint32_t n = 0;
	uint32_t i = 0;

	maybe_reset(&f);
	if (!h)
		return TEE_ERROR_BAD_PARAMETERS;
	if (f.action == ACT_ERROR)
		return f.error;
	ob = &objs[h->obj];
	n = h->pos < ob->size ? ob->size - h->pos : 0;
	if (n > len)
		n = (uint32_t)len;
	if (f.action == ACT_SHORT)
		n /= 2;
	memcpy(data, ob->data + h->pos, n);
	if (f.action == ACT_SILENT)
		for (i = 0; i < n; i++)
			((uint8_t *)data)[i] ^= rnd8() | 1;
	h->pos += n;
	*count = n;
	return TEE_SUCCESS;
}

TEE_Result _utee_storage_obj_write(unsigned long obj, const void *data,
				   size_t len)
{
	struct fhandle *h = get_handle(obj, "write");
	struct fake_fault f = begin(OP_WRITE, h ? objs[h->obj].id : "?");

	if (!h)
		return TEE_ERROR_BAD_PARAMETERS;
	if (!(h->flags & TEE_DATA_FLAG_ACCESS_WRITE))
		violation("write without write access");
	switch (f.action) {
	case ACT_RESET:
		apply_write(h->obj, h->pos, data, len, f.effect);
		longjmp(fake_reset_point, 1);
	case ACT_ERROR:
		apply_write(h->obj, h->pos, data, len, f.effect);
		return f.error;
	case ACT_SILENT:
		apply_write(h->obj, h->pos, data, len, f.effect);
		break;
	case ACT_SHORT:
		apply_write(h->obj, h->pos, data, len / 2, EFF_COMPLETE);
		break;
	default:
		apply_write(h->obj, h->pos, data, len, EFF_COMPLETE);
		break;
	}
	h->pos += len;
	return TEE_SUCCESS;
}

TEE_Result _utee_storage_obj_seek(unsigned long obj, int32_t offset,
				  unsigned long whence)
{
	struct fhandle *h = get_handle(obj, "seek");
	struct fake_fault f = begin(OP_SEEK, h ? objs[h->obj].id : "?");

	maybe_reset(&f);
	if (!h)
		return TEE_ERROR_BAD_PARAMETERS;
	if (f.action == ACT_ERROR)
		return f.error;
	if (whence != TEE_DATA_SEEK_SET || offset < 0)
		violation("unexpected seek");
	h->pos = (uint32_t)offset;
	return TEE_SUCCESS;
}

TEE_Result _utee_storage_obj_del(unsigned long obj)
{
	struct fhandle *h = get_handle(obj, "delete");
	struct fake_fault f = begin(OP_DEL, h ? objs[h->obj].id : "?");

	maybe_reset(&f);
	if (!h)
		return TEE_ERROR_BAD_PARAMETERS;
	if (f.action == ACT_ERROR)
		return f.error;
	if (!(h->flags & TEE_DATA_FLAG_ACCESS_WRITE_META))
		return TEE_ERROR_ACCESS_CONFLICT;
	objs[h->obj].exists = false;
	mutations++;
	h->used = false;	/* syscall_storage_obj_unlink closes it */
	return TEE_SUCCESS;
}

TEE_Result _utee_cryp_obj_close(unsigned long obj)
{
	unsigned long i = obj - HANDLE_BASE;

	ops_of[OP_CLOSE]++;
	if (obj < HANDLE_BASE || i >= MAX_HANDLES || !handles[i].used) {
		violation("close of invalid handle %#lx", obj);
		return TEE_ERROR_BAD_PARAMETERS;
	}
	handles[i].used = false;
	return TEE_SUCCESS;
}

TEE_Result _utee_cryp_obj_get_info(unsigned long obj, TEE_ObjectInfo *info)
{
	struct fhandle *h = get_handle(obj, "get_info");
	struct fake_fault f = begin(OP_INFO, h ? objs[h->obj].id : "?");

	maybe_reset(&f);
	if (!h)
		return TEE_ERROR_BAD_PARAMETERS;
	if (f.action == ACT_ERROR)
		return f.error;
	memset(info, 0, sizeof(*info));
	info->objectType = TEE_TYPE_DATA;
	info->dataSize = objs[h->obj].size;
	info->dataPosition = h->pos;
	info->handleFlags = TEE_HANDLE_FLAG_PERSISTENT | h->flags;
	return TEE_SUCCESS;
}

TEE_Result _utee_get_time(unsigned long cat, TEE_Time *time)
{
	if (cat != UTEE_TIME_CAT_SYSTEM)
		violation("time category %lu needs an RPC", cat);
	/* Each call costs 1 ms of virtual time: busy-waits terminate. */
	now_ms++;
	waited_ms++;
	time->seconds = (uint32_t)(now_ms / 1000);
	time->millis = (uint32_t)(now_ms % 1000);
	return TEE_SUCCESS;
}

void TEE_Panic(TEE_Result code)
{
	violation("TEE_Panic(%#x)", code);
	fprintf(stderr, "TEE_Panic(%#x)\n", code);
	abort();
}

int fake_verbose;

void trace_printf(const char *func, int line, int level, bool level_ok,
		  const char *fmt, ...)
{
	va_list ap;

	(void)level;
	(void)level_ok;
	if (!fake_verbose)
		return;
	va_start(ap, fmt);
	fprintf(stderr, "  [%s:%d] ", func, line);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

static struct fobj saved[MAX_OBJS];

void fake_save(void)
{
	memcpy(saved, objs, sizeof(objs));
}

void fake_restore(void)
{
	memcpy(objs, saved, sizeof(objs));
}

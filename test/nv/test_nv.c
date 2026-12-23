// SPDX-License-Identifier: BSD-2-Clause
/*
 * Fault test of the NV store in platform/NVMem.c over a fake of the GP
 * storage syscalls it uses. Every write of a commit is hit in turn with each
 * fault the deployed NOR FS can produce, then the TA restarts. It must find
 * the old or the new image, never a mix, and never re-manufacture a TPM that
 * acknowledged a commit. After a failed operation the chip stays busy for
 * NV_SETTLE_MS and its FAT reads as empty: touching it earlier is a failure.
 * Every read or write must stay inside one sector of the object (data after
 * the GP header), and a commit must erase each sector of its slot once.
 */
#include <setjmp.h>
#include <stdbool.h>
#include <stdlib.h>

void TpmFail(int code);	/* pAssert() in NVMem.c, FAIL_TRACE=NO */
#include "NVMem.c"
#include "check.h"

TPM_CHIP_STATE g_chipFlags;
void _admin__RestoreChipFlags(void) {}
void _admin__SaveChipFlags(void) {}
void trace_printf(const char *f, int l, int lv, bool ok, const char *fmt, ...)
{
	(void)f; (void)l; (void)lv; (void)ok; (void)fmt;
}
void TpmFail(int code)
{
	fprintf(stderr, "TpmFail %d\n", code);
	abort();
}

enum { F_NONE, F_ERROR, F_TORN, F_GONE, F_SILENT, F_RESET, F_COUNT };
static const char *const kFault[] = { "none", "error", "torn", "gone",
				      "silent", "reset" };

#define TIMEOUT 0xFFFFFFFFU	/* the SPI-NOR driver's -1 */

static struct { bool on; uint32_t len; uint8_t d[sizeof(s_NV)]; } o[3];
static uint32_t pos[3];
static unsigned erases[3][8];
static int fault, faultAt, mutations, readErrors[3];
static uint64_t now, busyUntil;
static bool early;
static jmp_buf power;
static uint8_t img[4][NV_MEMORY_SIZE];

static int obj_of(const void *id)
{
	char c = ((const char *)id)[5];

	return c == 'M' ? NV_MARKER : c - 'A';
}

static TEE_Result failed(void)
{
	busyUntil = now + NV_SETTLE_MS;
	return TIMEOUT;
}

static bool busy(void)
{
	now++;
	if (now >= busyUntil)
		return false;
	early = true;
	return true;
}

static void one_sector(uint32_t p, uint32_t len)
{
	CHECK(len && (NV_GP_HEADER + p) / NV_SECTOR ==
	      (NV_GP_HEADER + p + len - 1) / NV_SECTOR,
	      "access [%u, +%u) spans sectors", p, len);
}

/* Write 'len' bytes at 'p' (a create replaces the object). */
static TEE_Result mutate(int i, uint32_t p, const uint8_t *src, uint32_t len,
			 bool create)
{
	int f = mutations++ == faultAt ? fault : F_NONE;

	if (busy())
		return TEE_SUCCESS;	/* the chip ignores the command */
	if (!create)
		erases[i][(NV_GP_HEADER + p) / NV_SECTOR]++;
	switch (f) {
	case F_NONE:
		if (len)
			memcpy(o[i].d + p, src, len);
		if (create || p + len > o[i].len)
			o[i].len = p + len;
		o[i].on = true;
		/* fall through */
	case F_SILENT:
		return TEE_SUCCESS;
	case F_TORN:
	case F_RESET:
		/* A create is a temporary object until its rename: no effect. */
		if (!create) {
			memcpy(o[i].d + p, src, len / 2);
			memset(o[i].d + p + len / 2, 0xFF, len - len / 2);
		}
		if (f == F_RESET)
			longjmp(power, 1);
		break;
	case F_GONE:	/* GP header erased: the core removes the object */
		o[i].on = false;
		break;
	}
	return failed();
}

TEE_Result _utee_storage_obj_open(unsigned long sid, const void *id,
				  size_t len, unsigned long flags, uint32_t *h)
{
	int i = obj_of(id);

	(void)sid; (void)len; (void)flags;
	if (busy())
		return TEE_ERROR_ITEM_NOT_FOUND;
	if (readErrors[i]) {
		readErrors[i]--;
		return failed();
	}
	if (!o[i].on)
		return TEE_ERROR_ITEM_NOT_FOUND;
	pos[i] = 0;
	*h = i + 1;
	return TEE_SUCCESS;
}

TEE_Result _utee_storage_obj_create(unsigned long sid, const void *id,
				    size_t len, unsigned long flags,
				    unsigned long attr, const void *data,
				    size_t dlen, uint32_t *h)
{
	int i = obj_of(id);
	TEE_Result r = mutate(i, 0, data, dlen, true);

	(void)sid; (void)len; (void)flags; (void)attr;
	*h = i + 1;
	return r;
}

TEE_Result _utee_storage_obj_read(unsigned long h, void *data, size_t len,
				  uint64_t *count)
{
	uint32_t n = o[h - 1].len - pos[h - 1];

	one_sector(pos[h - 1], len);
	n = len < n ? len : n;
	memcpy(data, o[h - 1].d + pos[h - 1], n);
	pos[h - 1] += n;
	*count = n;
	return TEE_SUCCESS;
}

TEE_Result _utee_storage_obj_write(unsigned long h, const void *data, size_t len)
{
	uint32_t p = pos[h - 1];

	one_sector(p, len);
	pos[h - 1] += len;
	return mutate(h - 1, p, data, len, false);
}

TEE_Result _utee_cryp_obj_close(unsigned long h) { (void)h; return TEE_SUCCESS; }

TEE_Result _utee_get_time(unsigned long cat, TEE_Time *t)
{
	(void)cat;
	now++;
	t->seconds = now / 1000;
	t->millis = now % 1000;
	return TEE_SUCCESS;
}

static int restart(void)
{
	s_loaded = FALSE;
	s_settle = FALSE;
	return _plat__NVEnable(NULL);
}

static int commit(int n)
{
	_plat__NvMemoryWrite(0, NV_MEMORY_SIZE, img[n]);
	return _plat__NvCommit();
}

static bool holds(int n)
{
	return !memcmp(s_NV, img[n], NV_MEMORY_SIZE);
}

/* Fault write k of commit c (0 = first after manufacture) with fault f. */
static bool run(int c, int f, int k)
{
	int n, r, e, m;

	memset(o, 0, sizeof(o));
	fault = F_NONE;
	CHECK(restart() == 0 && _plat__NvNeedsManufacture(), "fresh store");
	for (n = 0; n < c; n++)
		CHECK(commit(n) == 0, "commit %d", n);
	early = false;
	mutations = 0;
	faultAt = k;
	fault = f;
	r = setjmp(power) ? -1 : commit(c);
	m = mutations;
	if (r > 0)
		CHECK(commit(c) == 1 && mutations == m, "commit after a failed one");
	fault = F_NONE;
	busyUntil = 0;
	e = restart();
	CHECK(!early, "c%d %s@%d: storage touched while busy", c, kFault[f], k);
	if (c == 0 && r != 0 && _plat__NvNeedsManufacture())
		return mutations > k;
	CHECK(e == 0 && !_plat__NvNeedsManufacture() &&
	      (holds(c) || (r != 0 && c > 0 && holds(c - 1))),
	      "c%d %s@%d r=%d: lost, mixed or re-manufactured state", c,
	      kFault[f], k, r);
	return mutations > k;
}

/* Marker present, no valid slot: failure mode, no manufacture, no writes. */
static void lost_state(void)
{
	memset(o, 0, sizeof(o));
	CHECK(restart() == 0 && commit(0) == 0 && commit(1) == 0, "setup");
	o[0].d[100] ^= 1;
	o[1].on = false;
	mutations = 0;
	CHECK(restart() == 1 && !_plat__NvNeedsManufacture(), "lost state re-manufactured");
	CHECK(_plat__NvCommit() == 1 && mutations == 0, "lost state written");
}

/* A clean in-place commit erases each of the slot's 5 sectors once. */
static void erase_once(void)
{
	unsigned s;

	memset(o, 0, sizeof(o));
	CHECK(restart() == 0 && commit(0) == 0 && commit(1) == 0, "setup");
	memset(erases, 0, sizeof(erases));
	CHECK(commit(2) == 0, "in-place commit");
	for (s = 0; s < 8; s++)
		CHECK(erases[0][s] == (s < 5) && !erases[1][s],
		      "sector %u erased %u times", s, erases[0][s]);
}

/* Read errors at load: transient ones are retried, persistent ones block. */
static void read_errors(void)
{
	memset(o, 0, sizeof(o));
	CHECK(restart() == 0 && commit(0) == 0 && commit(1) == 0, "setup");
	early = false;
	readErrors[0] = NV_ATTEMPTS - 1;
	CHECK(restart() == 0 && holds(1) && !early, "transient read error");
	readErrors[1] = 100;
	mutations = 0;
	CHECK(restart() == 1 && _plat__NvCommit() == 1 && mutations == 0,
	      "unreadable slot");
	readErrors[1] = 0;
}

int main(void)
{
	int c, f, k;

	srand(1);
	for (c = 0; c < 4; c++)
		for (k = 0; k < NV_MEMORY_SIZE; k++)
			img[c][k] = (uint8_t)rand();
	/* Commits 0 and 1 create the slots, 2 and 3 update them in place. */
	for (c = 0; c < 4; c++)
		for (f = F_ERROR; f < F_COUNT; f++)
			for (k = 0; run(c, f, k); k++)
				;
	lost_state();
	erase_once();
	read_errors();
	printf("%d checks, %d failures\n", checks, failures);
	return failures != 0;
}

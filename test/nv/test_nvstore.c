// SPDX-License-Identifier: BSD-2-Clause
/*
 * Host test of NvStore against the fake GP storage with fault injection.
 *
 * Load invariant checked after every injected fault: the next load yields
 * exactly the previously committed NV image or the new one, never a mix,
 * never garbage; a commit that reports failure leaves the previous image
 * loadable; no path panics, uses an invalid handle or leaks one.
 */

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "NvStore.h"
#include "fake_storage.h"

void NvStoreTestSetSequence(uint64_t seq);

/* Same NV image geometry and layout tag as platform/NVMem.c. */
#define NV_SIZE		(16384 + 0x200)
#define LAYOUT		((1U << 24) | NV_SIZE)
#define CHUNKS		((NV_SIZE + NVS_CHUNK_PAYLOAD - 1) / NVS_CHUNK_PAYLOAD)
#define ALL_CHUNKS	((1U << CHUNKS) - 1)
#define RESET		2

static int failures;
static int checks;
static int scenarios;

#define CHECK(cond, ...)						\
	do {								\
		checks++;						\
		if (!(cond)) {						\
			failures++;					\
			fprintf(stderr, "FAIL %s:%d: ", __func__,	\
				__LINE__);				\
			fprintf(stderr, __VA_ARGS__);			\
			fputc('\n', stderr);				\
		}							\
	} while (0)

static uint8_t img_old[NV_SIZE];
static uint8_t img_new[NV_SIZE];
static uint8_t img_load[NV_SIZE];
static uint32_t rng_state = 12345;

static uint32_t rnd(void)
{
	rng_state ^= rng_state << 13;
	rng_state ^= rng_state >> 17;
	rng_state ^= rng_state << 5;
	return rng_state;
}

static const char *mid(int slot)
{
	return slot ? "FTNV.M1" : "FTNV.M0";
}

static const char *cid(int chunk, int copy)
{
	static char s[2][9];
	static int n;
	char *p = s[n++ & 1];

	snprintf(p, 9, "FTNV.C%d%c", chunk, 'A' + copy);
	return p;
}

/* ---- vendor objects: must never be opened or modified ---- */
static const uint32_t vendor_base = 0x54504D00;
static uint64_t vendor_digest[5];

static void put_vendor_objects(void)
{
	uint8_t blob[4096];
	uint32_t id = 0;
	int i = 0;

	for (i = 0; i < 5; i++) {
		id = vendor_base + i;
		memset(blob, 0xA0 + i, sizeof(blob));
		fake_put((const char *)&id, 4, blob, sizeof(blob));
		vendor_digest[i] = fake_digest((const char *)&id, 4);
	}
}

static void check_vendor_objects(void)
{
	uint32_t id = 0;
	int i = 0;

	for (i = 0; i < 5; i++) {
		id = vendor_base + i;
		CHECK(fake_digest((const char *)&id, 4) == vendor_digest[i],
		      "vendor object %d changed", i);
	}
}

static void check_clean(const char *what)
{
	CHECK(fake_violations() == 0, "%s: %s", what, fake_last_violation());
	CHECK(fake_open_handles() == 0, "%s: %u handles left open", what,
	      fake_open_handles());
}

/* ---- fault plans ---- */
static struct {
	uint64_t at;		/* first ordinal affected */
	uint64_t count;		/* number of matching ops affected */
	int op;			/* -1: any op */
	const char *id;		/* NULL: any object */
	struct fake_fault fault;
	uint64_t hit;
} plan;

static struct fake_fault plan_hook(enum fake_op op, uint64_t ordinal,
				   const char *id)
{
	struct fake_fault pass = { ACT_PASS, EFF_COMPLETE, 0 };

	if (ordinal < plan.at || plan.hit >= plan.count)
		return pass;
	if (plan.op >= 0 && (int)op != plan.op)
		return pass;
	if (plan.id && strcmp(plan.id, id))
		return pass;
	plan.hit++;
	return plan.fault;
}

static void set_plan(uint64_t at, uint64_t count, int op, const char *id,
		     enum fake_action a, enum fake_effect e, uint32_t err)
{
	plan.at = at;
	plan.count = count;
	plan.op = op;
	plan.id = id;
	plan.fault = (struct fake_fault){ a, e, err };
	plan.hit = 0;
	fake_set_hook(plan_hook);
}

static int reboot_load(uint8_t *buf)
{
	fake_reboot();
	return NvStoreLoad(buf, NV_SIZE, LAYOUT);
}

static int run_commit(const uint8_t *img, uint32_t dirty)
{
	if (setjmp(fake_reset_point))
		return RESET;
	return NvStoreCommit(img, dirty);
}

/* Change a few bytes in every chunk of 'mask'. */
static uint32_t mutate(uint8_t *img, uint32_t mask)
{
	uint32_t c = 0;
	uint32_t len = 0;
	int i = 0;

	for (c = 0; c < CHUNKS; c++) {
		if (!(mask & (1U << c)))
			continue;
		len = NV_SIZE - c * NVS_CHUNK_PAYLOAD;
		if (len > NVS_CHUNK_PAYLOAD)
			len = NVS_CHUNK_PAYLOAD;
		for (i = 0; i < 8; i++)
			img[c * NVS_CHUNK_PAYLOAD + rnd() % len] ^= (uint8_t)(1 + rnd() % 255);
	}
	return mask;
}

static void random_image(uint8_t *img)
{
	uint32_t i = 0;

	for (i = 0; i < NV_SIZE; i++)
		img[i] = (uint8_t)rnd();
}

/* Fresh flash with vendor objects and one committed generation img_old. */
static void setup_committed(void)
{
	fake_reset_all();
	put_vendor_objects();
	random_image(img_old);
	CHECK(reboot_load(img_load) == NVS_LOAD_EMPTY, "fresh store not empty");
	CHECK(run_commit(img_old, ALL_CHUNKS) == 0, "first commit");
	CHECK(reboot_load(img_load) == NVS_LOAD_OK, "reload after first commit");
	CHECK(!memcmp(img_load, img_old, NV_SIZE), "first generation differs");
}

static const char *eff_name[] = {
	"none", "erased", "partial", "garbage", "complete"
};

/* ---- scenarios ---- */

static void test_first_run_and_roundtrip(void)
{
	uint64_t m0 = 0;
	uint64_t ops0 = 0;

	scenarios++;
	setup_committed();
	CHECK(fake_ops_of(OP_DEL) == 0, "first run deleted something");
	CHECK(NvStoreSequence() == 1, "first generation seq %" PRIu64,
	      NvStoreSequence());

	/* Nothing dirty: no storage access at all. */
	ops0 = fake_ops();
	CHECK(run_commit(img_old, 0) == 0, "empty commit");
	CHECK(fake_ops() == ops0, "empty commit touched storage");

	/* One dirty chunk: one chunk object plus the manifest, in place. */
	memcpy(img_new, img_old, NV_SIZE);
	mutate(img_new, 1U << 0);
	m0 = fake_mutations();
	CHECK(run_commit(img_new, 1U << 0) == 0, "one-chunk commit");
	CHECK(fake_mutations() - m0 == 2, "one-chunk commit wrote %" PRIu64
	      " objects, want 2", fake_mutations() - m0);
	CHECK(fake_ops_of(OP_DEL) == 0, "in-place commit deleted an object");
	CHECK(reboot_load(img_load) == NVS_LOAD_OK, "reload");
	CHECK(!memcmp(img_load, img_new, NV_SIZE), "roundtrip differs");
	check_vendor_objects();
	check_clean("roundtrip");
}

/*
 * Reset injected at every storage op of a commit, with every effect a torn
 * sector can have, after 'bases' full commits: 0 commits into an empty store
 * (creates), 1 writes the B copies (creates), 2 updates existing objects in
 * place.
 */
static void reset_matrix(int bases, uint32_t dirty, uint64_t seq_base,
			 const char *name)
{
	bool first = bases == 0;
	uint64_t base = 0;
	uint64_t n = 0;
	uint64_t k = 0;
	int e = 0;
	int r = 0;
	int lr = 0;
	int i = 0;
	unsigned old_hits = 0;
	unsigned new_hits = 0;
	unsigned runs = 0;

	scenarios++;
	fake_reset_all();
	put_vendor_objects();
	reboot_load(img_load);
	if (seq_base)
		NvStoreTestSetSequence(seq_base);
	random_image(img_old);
	for (i = 0; i < bases; i++) {
		random_image(img_old);
		CHECK(run_commit(img_old, ALL_CHUNKS) == 0, "%s: base commit", name);
	}
	memcpy(img_new, img_old, NV_SIZE);
	mutate(img_new, dirty);
	fake_save();

	/* Dry run to count the commit's storage ops. */
	reboot_load(img_load);
	base = fake_ops();
	CHECK(run_commit(img_new, dirty) == 0, "%s: dry run", name);
	n = fake_ops() - base;

	for (k = 0; k < n; k++) {
		for (e = 0; e < EFF_COUNT; e++) {
			runs++;
			fake_restore();
			lr = reboot_load(img_load);
			CHECK(lr == (first ? NVS_LOAD_EMPTY : NVS_LOAD_OK),
			      "%s: pre-load %d", name, lr);
			set_plan(fake_ops() + k, 1, -1, NULL, ACT_RESET, e, 0);
			r = run_commit(img_new, dirty);
			CHECK(r == RESET, "%s: op %" PRIu64 " not reached", name, k);

			lr = reboot_load(img_load);
			if (lr == NVS_LOAD_OK && !memcmp(img_load, img_new, NV_SIZE)) {
				new_hits++;
			} else if (!first && lr == NVS_LOAD_OK &&
				   !memcmp(img_load, img_old, NV_SIZE)) {
				old_hits++;
			} else if (first && (lr == NVS_LOAD_EMPTY ||
					     lr == NVS_LOAD_INVALID)) {
				old_hits++;
			} else {
				CHECK(0, "%s: reset at op %" PRIu64 " (%s): load %d "
				      "gave neither old nor new image", name, k,
				      eff_name[e], lr);
				continue;
			}
			/* The store keeps working after the reset. */
			memcpy(img_load, img_new, NV_SIZE);
			mutate(img_load, 1U << (k % CHUNKS));
			CHECK(run_commit(img_load, ALL_CHUNKS) == 0,
			      "%s: commit after reset at %" PRIu64, name, k);
			{
				static uint8_t again[NV_SIZE];

				CHECK(reboot_load(again) == NVS_LOAD_OK &&
				      !memcmp(again, img_load, NV_SIZE),
				      "%s: reload after recovery commit (op %"
				      PRIu64 ", %s)", name, k, eff_name[e]);
			}
			check_vendor_objects();
			check_clean(name);
		}
	}
	printf("  %-34s %3" PRIu64 " ops x %d effects = %4u resets: "
	       "%u old, %u new\n", name, n, EFF_COUNT, runs, old_hits, new_hits);
	CHECK(old_hits && new_hits, "%s: both outcomes expected", name);
}

/* Commit-point check: the image switches exactly when the manifest lands. */
static void test_commit_point(void)
{
	uint64_t base = 0;
	uint64_t k = 0;
	uint64_t n = 0;
	uint64_t mwrite = UINT64_MAX;
	int lr = 0;

	scenarios++;
	setup_committed();
	memcpy(img_new, img_old, NV_SIZE);
	mutate(img_new, 0x5);
	fake_save();
	reboot_load(img_load);

	/* Count the ops of a clean run. */
	base = fake_ops();
	CHECK(run_commit(img_new, 0x5) == 0, "clean run");
	n = fake_ops() - base;
	for (k = 0; k < n; k++) {
		fake_restore();
		reboot_load(img_load);
		/* Reset after op k completed: the effect is the full op. */
		set_plan(fake_ops() + k, 1, -1, NULL, ACT_RESET, EFF_COMPLETE, 0);
		run_commit(img_new, 0x5);
		lr = reboot_load(img_load);
		CHECK(lr == NVS_LOAD_OK, "load %d", lr);
		if (!memcmp(img_load, img_new, NV_SIZE) && mwrite == UINT64_MAX)
			mwrite = k;
		if (mwrite != UINT64_MAX)
			CHECK(!memcmp(img_load, img_new, NV_SIZE),
			      "op %" PRIu64 ": went back to the old image", k);
		else
			CHECK(!memcmp(img_load, img_old, NV_SIZE),
			      "op %" PRIu64 ": neither old image", k);
	}
	CHECK(mwrite != UINT64_MAX, "new image never became visible");
	printf("  %-34s new image visible from op %" PRIu64 " of %" PRIu64
	       " (manifest write)\n", "single commit point", mwrite, n);
	check_clean("commit point");
}

/* Two resets: one in a commit, one in the commit after recovery. */
static void test_double_reset(void)
{
	static uint8_t img_mid[NV_SIZE];
	uint64_t base = 0;
	uint64_t n1 = 0;
	uint64_t k1 = 0;
	uint64_t k2 = 0;
	int e = 0;
	int lr = 0;
	unsigned runs = 0;
	uint8_t *state = NULL;

	scenarios++;
	setup_committed();
	memcpy(img_new, img_old, NV_SIZE);
	mutate(img_new, 0x3);
	fake_save();
	reboot_load(img_load);
	base = fake_ops();
	run_commit(img_new, 0x3);
	n1 = fake_ops() - base;

	for (k1 = 0; k1 < n1; k1++) {
		for (e = EFF_ERASED; e <= EFF_GARBAGE; e++) {
			for (k2 = 0; k2 < 2 * n1; k2 += 3) {
				runs++;
				fake_restore();
				reboot_load(img_load);
				set_plan(fake_ops() + k1, 1, -1, NULL, ACT_RESET, e, 0);
				run_commit(img_new, 0x3);
				lr = reboot_load(img_load);
				state = !memcmp(img_load, img_new, NV_SIZE) ?
					img_new : img_old;
				CHECK(lr == NVS_LOAD_OK &&
				      !memcmp(img_load, state, NV_SIZE),
				      "first reset k1=%" PRIu64, k1);
				memcpy(img_mid, state, NV_SIZE);
				mutate(img_mid, 0x1C);
				set_plan(fake_ops() + k2, 1, -1, NULL, ACT_RESET, e, 0);
				run_commit(img_mid, 0x1C | 0x3);
				lr = reboot_load(img_load);
				CHECK(lr == NVS_LOAD_OK &&
				      (!memcmp(img_load, state, NV_SIZE) ||
				       !memcmp(img_load, img_mid, NV_SIZE)),
				      "second reset k1=%" PRIu64 " k2=%" PRIu64
				      " %s: load %d mixed", k1, k2, eff_name[e], lr);
				check_clean("double reset");
			}
		}
	}
	printf("  %-34s %u reset pairs\n", "reset in commit after recovery",
	       runs);
}

struct err_kind {
	const char *name;
	int op;
	enum fake_action action;
	enum fake_effect effect;
	uint32_t error;
};

static const struct err_kind err_kinds[] = {
	{ "write -1, sector erased", OP_WRITE, ACT_ERROR, EFF_ERASED, 0xFFFFFFFF },
	{ "write -1, nothing written", OP_WRITE, ACT_ERROR, EFF_NONE, 0xFFFFFFFF },
	{ "write -1, half programmed", OP_WRITE, ACT_ERROR, EFF_PARTIAL, 0xFFFFFFFF },
	{ "write ok, silently dropped", OP_WRITE, ACT_SILENT, EFF_NONE, 0 },
	{ "write ok, silently erased", OP_WRITE, ACT_SILENT, EFF_ERASED, 0 },
	{ "write ok, short", OP_WRITE, ACT_SHORT, EFF_COMPLETE, 0 },
	{ "write STORAGE_NOT_AVAILABLE", OP_WRITE, ACT_ERROR, EFF_NONE, 0xF0100003 },
	{ "write CORRUPT_OBJECT", OP_WRITE, ACT_ERROR, EFF_NONE, 0xF0100001 },
	{ "open -1", OP_OPEN, ACT_ERROR, EFF_NONE, 0xFFFFFFFF },
	{ "open STORAGE_NOT_AVAILABLE", OP_OPEN, ACT_ERROR, EFF_NONE, 0xF0100003 },
	{ "open OUT_OF_MEMORY", OP_OPEN, ACT_ERROR, EFF_NONE, 0xFFFF000C },
	{ "read -1", OP_READ, ACT_ERROR, EFF_NONE, 0xFFFFFFFF },
	{ "read ok, short", OP_READ, ACT_SHORT, EFF_COMPLETE, 0 },
	{ "read ok, garbage", OP_READ, ACT_SILENT, EFF_COMPLETE, 0 },
	{ "seek -1", OP_SEEK, ACT_ERROR, EFF_NONE, 0xFFFFFFFF },
	{ "get_info -1", OP_INFO, ACT_ERROR, EFF_NONE, 0xFFFFFFFF },
	{ "create -1, header only", OP_CREATE, ACT_ERROR, EFF_PARTIAL, 0xFFFFFFFF },
	{ "create ok, short", OP_CREATE, ACT_SHORT, EFF_COMPLETE, 0 },
	{ "create ok, silently dropped", OP_CREATE, ACT_SILENT, EFF_NONE, 0 },
};

/* Transient faults: every kind at every op of a commit, then persistent. */
static void test_storage_errors(void)
{
	const struct err_kind *ek = NULL;
	uint64_t base = 0;
	uint64_t n = 0;
	uint64_t k = 0;
	uint64_t d0 = 0;
	uint64_t ops0 = 0;
	unsigned i = 0;
	int lr = 0;
	int r = 0;
	unsigned transient = 0;
	unsigned persistent = 0;
	unsigned hits = 0;
	uint64_t active[CHUNKS + 1] = { 0 };
	int c = 0;

	scenarios++;
	for (i = 0; i < sizeof(err_kinds) / sizeof(err_kinds[0]); i++) {
		ek = &err_kinds[i];
		/* Creates only happen when objects are new: first commit. */
		bool first = ek->op == OP_CREATE;

		fake_reset_all();
		put_vendor_objects();
		random_image(img_old);
		reboot_load(img_load);
		/* Two full commits: every object exists, updates are in place. */
		if (!first) {
			CHECK(run_commit(img_old, ALL_CHUNKS) == 0, "base 1");
			random_image(img_old);
			CHECK(run_commit(img_old, ALL_CHUNKS) == 0, "base 2");
		}
		memcpy(img_new, img_old, NV_SIZE);
		mutate(img_new, first ? ALL_CHUNKS : 0x13);
		fake_save();
		reboot_load(img_load);
		base = fake_ops();
		run_commit(img_new, first ? ALL_CHUNKS : 0x13);
		n = fake_ops() - base;

		/* Once, at each op: the commit must succeed. */
		for (k = 0; k < n; k++) {
			fake_restore();
			reboot_load(img_load);
			set_plan(fake_ops() + k, 1, ek->op, NULL, ek->action,
				 ek->effect, ek->error);
			d0 = fake_delay_ms();
			r = run_commit(img_new, first ? ALL_CHUNKS : 0x13);
			if (!plan.hit)
				continue;	/* op k is not of this kind */
			transient++;
			hits++;
			CHECK(r == 0 && !NvStoreFailed(),
			      "%s once at op %" PRIu64 ": commit %d", ek->name, k, r);
			CHECK(fake_delay_ms() - d0 <= 2000,
			      "%s: waited %" PRIu64 " ms", ek->name,
			      fake_delay_ms() - d0);
			lr = reboot_load(img_load);
			CHECK(lr == NVS_LOAD_OK && !memcmp(img_load, img_new, NV_SIZE),
			      "%s once at op %" PRIu64 ": reload %d", ek->name, k, lr);
			check_clean(ek->name);
		}
		CHECK(hits > 0, "%s: fault never injected", ek->name);
		hits = 0;

		/* Objects of the committed generation (base 2: M1 + B copies). */
		fake_restore();
		for (c = 0; c < (int)CHUNKS; c++)
			active[c] = fake_digest(cid(c, 1), 8);
		active[CHUNKS] = fake_digest(mid(1), 7);

		/* From each op on, forever: commit fails, old image survives. */
		for (k = 0; k < n; k++) {
			persistent++;
			fake_restore();
			reboot_load(img_load);
			set_plan(fake_ops() + k, UINT64_MAX, ek->op, NULL,
				 ek->action, ek->effect, ek->error);
			r = run_commit(img_new, first ? ALL_CHUNKS : 0x13);
			if (r == 0) {
				/*
				 * The fault was absorbed (e.g. a silently erased
				 * object was re-created, or a short write still
				 * covered all non-zero bytes): it must be durable.
				 */
				fake_set_hook(NULL);
				CHECK(reboot_load(img_load) == NVS_LOAD_OK &&
				      !memcmp(img_load, img_new, NV_SIZE),
				      "%s: commit ok but image lost", ek->name);
				check_clean(ek->name);
				continue;
			}
			CHECK(r == -1 && NvStoreFailed(), "%s: commit %d", ek->name, r);
			/* Latched: no further storage access. */
			ops0 = fake_ops();
			CHECK(run_commit(img_new, 0x1) == -1, "latched");
			CHECK(fake_ops() == ops0, "latched store touched storage");
			check_clean(ek->name);
			/* The committed generation's objects were not touched. */
			for (c = 0; !first && c <= (int)CHUNKS; c++)
				CHECK(fake_digest(c < (int)CHUNKS ? cid(c, 1) : mid(1),
						  c < (int)CHUNKS ? 8 : 7) == active[c],
				      "%s persistent from %" PRIu64
				      ": committed object %d modified", ek->name,
				      k, c);

			fake_set_hook(NULL);
			lr = reboot_load(img_load);
			if (first)
				CHECK(lr == NVS_LOAD_EMPTY || lr == NVS_LOAD_INVALID ||
				      (lr == NVS_LOAD_OK &&
				       !memcmp(img_load, img_new, NV_SIZE)),
				      "%s persistent from %" PRIu64 ": load %d",
				      ek->name, k, lr);
			else
				CHECK(lr == NVS_LOAD_OK &&
				      (!memcmp(img_load, img_old, NV_SIZE) ||
				       !memcmp(img_load, img_new, NV_SIZE)),
				      "%s persistent from %" PRIu64 ": load %d",
				      ek->name, k, lr);
			/* Unless only the final verify failed, it must be old. */
			check_vendor_objects();
		}
	}
	printf("  %-34s %u transient, %u persistent runs over %zu kinds\n",
	       "storage errors", transient, persistent,
	       sizeof(err_kinds) / sizeof(err_kinds[0]));
}

/* A commit that fails before its manifest is durable leaves the old image. */
static void test_failed_commit_keeps_old(void)
{
	int lr = 0;

	scenarios++;
	setup_committed();
	memcpy(img_new, img_old, NV_SIZE);
	mutate(img_new, ALL_CHUNKS);
	reboot_load(img_load);
	/*
	 * Chunks land, but every write of the new manifest (slot 1) erases
	 * the sector and fails, as with the core's 80 ms erase timeout, and
	 * every later operation on that object fails too.
	 */
	set_plan(0, UINT64_MAX, -1, mid(1), ACT_ERROR, EFF_ERASED, 0xFFFFFFFF);
	CHECK(run_commit(img_new, ALL_CHUNKS) == -1, "commit should fail");
	fake_set_hook(NULL);
	lr = reboot_load(img_load);
	CHECK(lr == NVS_LOAD_OK && !memcmp(img_load, img_old, NV_SIZE),
	      "old image not intact after failed commit (load %d)", lr);
	check_clean("failed commit");
}

static void test_load_errors(void)
{
	uint64_t m0 = 0;
	int lr = 0;

	scenarios++;
	setup_committed();
	memcpy(img_new, img_old, NV_SIZE);
	mutate(img_new, 0x2);
	CHECK(run_commit(img_new, 0x2) == 0, "second generation");
	fake_save();

	/* Transient: first open / read of each object fails once. */
	set_plan(0, 1, OP_READ, NULL, ACT_ERROR, EFF_NONE, 0xFFFFFFFF);
	CHECK(reboot_load(img_load) == NVS_LOAD_OK &&
	      !memcmp(img_load, img_new, NV_SIZE), "transient read error");
	fake_restore();
	set_plan(0, 2, OP_READ, NULL, ACT_SILENT, EFF_COMPLETE, 0);
	CHECK(reboot_load(img_load) == NVS_LOAD_OK &&
	      !memcmp(img_load, img_new, NV_SIZE), "transient garbage read");
	fake_restore();
	set_plan(0, 2, OP_OPEN, NULL, ACT_ERROR, EFF_NONE, 0xF0100003);
	CHECK(reboot_load(img_load) == NVS_LOAD_OK &&
	      !memcmp(img_load, img_new, NV_SIZE), "transient open error");

	/* Persistent read errors on a manifest: undecidable, write nothing. */
	fake_restore();
	m0 = fake_mutations();
	set_plan(0, UINT64_MAX, OP_READ, mid(1), ACT_ERROR, EFF_NONE, 0xFFFFFFFF);
	lr = reboot_load(img_load);
	CHECK(lr == NVS_LOAD_UNAVAILABLE, "manifest unreadable: load %d", lr);
	CHECK(fake_mutations() == m0, "load wrote to storage");
	CHECK(NvStoreFailed() && run_commit(img_new, ALL_CHUNKS) == -1,
	      "commit allowed after unavailable load");
	CHECK(fake_mutations() == m0, "unavailable store wrote");

	/* Persistent read errors on a referenced chunk. */
	fake_restore();
	set_plan(0, UINT64_MAX, OP_READ, cid(1, 1), ACT_ERROR, EFF_NONE,
		 0xFFFFFFFF);
	lr = reboot_load(img_load);
	CHECK(lr == NVS_LOAD_UNAVAILABLE, "chunk unreadable: load %d", lr);
	CHECK(fake_mutations() == m0, "load wrote to storage");

	/* Storage gone entirely. */
	fake_restore();
	set_plan(0, UINT64_MAX, OP_OPEN, NULL, ACT_ERROR, EFF_NONE, 0xF0100003);
	CHECK(reboot_load(img_load) == NVS_LOAD_UNAVAILABLE, "storage gone");
	fake_set_hook(NULL);
	check_vendor_objects();
	check_clean("load errors");
	printf("  %-34s ok\n", "load faults (transient/persistent)");
}

static void test_corruption(void)
{
	static uint8_t gen3[NV_SIZE];
	uint64_t seq = 0;
	int lr = 0;
	int c = 0;

	scenarios++;
	/* gen1 = img_old (all chunks, copy A), gen2 = chunk 1 changed (1B). */
	setup_committed();
	memcpy(img_new, img_old, NV_SIZE);
	mutate(img_new, 0x2);
	CHECK(run_commit(img_new, 0x2) == 0, "gen2");
	fake_save();

	/* Erased (0xFF, header gone) newest chunk: back to gen1. */
	fake_fill(cid(1, 1), 8, 0xFF);
	fake_corrupt_header(cid(1, 1), 8);
	CHECK(reboot_load(img_load) == NVS_LOAD_OK &&
	      !memcmp(img_load, img_old, NV_SIZE), "erased chunk");

	/* Erased data but readable header. */
	fake_restore();
	fake_fill(cid(1, 1), 8, 0xFF);
	CHECK(reboot_load(img_load) == NVS_LOAD_OK &&
	      !memcmp(img_load, img_old, NV_SIZE), "0xFF chunk");

	/* One flipped payload bit: checksum, not size, rejects it. */
	fake_restore();
	fake_flip(cid(1, 1), 8, NVS_CHUNK_HDR_LEN + 100);
	CHECK(reboot_load(img_load) == NVS_LOAD_OK &&
	      !memcmp(img_load, img_old, NV_SIZE), "flipped chunk bit");

	/* Flipped bit in the newest manifest. */
	fake_restore();
	fake_flip(mid(1), 7, 9);
	CHECK(reboot_load(img_load) == NVS_LOAD_OK &&
	      !memcmp(img_load, img_old, NV_SIZE), "flipped manifest bit");

	/* Newest manifest's GP header corrupt: the core drops the object. */
	fake_restore();
	fake_corrupt_header(mid(1), 7);
	CHECK(reboot_load(img_load) == NVS_LOAD_OK &&
	      !memcmp(img_load, img_old, NV_SIZE), "corrupt manifest header");
	CHECK(!fake_exists(mid(1), 7), "core should have dropped it");

	/* Chunk of gen1 that gen2 did not rewrite is shared: losing it
	 * leaves no valid generation. */
	fake_restore();
	fake_flip(cid(0, 0), 8, NVS_CHUNK_HDR_LEN + 5);
	lr = reboot_load(img_load);
	CHECK(lr == NVS_LOAD_INVALID, "shared chunk corrupt: load %d", lr);
	/* Re-manufacture: new generation numbered above everything seen. */
	random_image(gen3);
	CHECK(run_commit(gen3, 0) == 0, "commit after invalid");
	seq = NvStoreSequence();
	CHECK(seq == 3, "seq after invalid %" PRIu64, seq);
	CHECK(reboot_load(img_load) == NVS_LOAD_OK &&
	      !memcmp(img_load, gen3, NV_SIZE), "re-manufactured image");

	/* Both manifests bad. */
	fake_restore();
	fake_flip(mid(0), 7, 20);
	fake_flip(mid(1), 7, 20);
	CHECK(reboot_load(img_load) == NVS_LOAD_INVALID, "both manifests bad");

	/* All our objects erased. */
	fake_restore();
	fake_fill(mid(0), 7, 0xFF);
	fake_fill(mid(1), 7, 0xFF);
	for (c = 0; c < (int)CHUNKS; c++) {
		fake_fill(cid(c, 0), 8, 0xFF);
		fake_fill(cid(c, 1), 8, 0xFF);
	}
	CHECK(reboot_load(img_load) == NVS_LOAD_INVALID, "all erased");

	/* Chunks without manifests are not a first run. */
	fake_restore();
	fake_corrupt_header(mid(0), 7);
	fake_corrupt_header(mid(1), 7);
	lr = reboot_load(img_load);
	CHECK(lr == NVS_LOAD_INVALID, "orphan chunks: load %d", lr);
	lr = reboot_load(img_load);
	CHECK(lr == NVS_LOAD_INVALID, "orphan chunks, again: load %d", lr);

	/* A different NV layout is never loaded. */
	fake_restore();
	fake_reboot();
	CHECK(NvStoreLoad(img_load, NV_SIZE, LAYOUT + 1) == NVS_LOAD_INVALID,
	      "foreign layout");

	check_vendor_objects();
	check_clean("corruption");
	printf("  %-34s ok\n", "erased/flipped/foreign objects");
}

static void test_sequence_wrap(void)
{
	static uint8_t a[NV_SIZE];

	scenarios++;
	fake_reset_all();
	put_vendor_objects();
	random_image(img_old);
	reboot_load(img_load);
	NvStoreTestSetSequence(UINT64_MAX - 1);
	CHECK(run_commit(img_old, ALL_CHUNKS) == 0, "seq max");
	CHECK(NvStoreSequence() == UINT64_MAX, "seq %" PRIu64, NvStoreSequence());
	memcpy(a, img_old, NV_SIZE);
	mutate(a, 0x4);
	CHECK(run_commit(a, 0x4) == 0, "seq wraps");
	CHECK(NvStoreSequence() == 0, "seq %" PRIu64, NvStoreSequence());
	CHECK(reboot_load(img_load) == NVS_LOAD_OK && !memcmp(img_load, a, NV_SIZE),
	      "newest across the wrap");
	CHECK(NvStoreSequence() == 0, "loaded seq %" PRIu64, NvStoreSequence());
	check_clean("wrap");
	printf("  %-34s ok\n", "sequence wrap 2^64-1 -> 0");
}

int main(int argc, char **argv)
{
	fake_verbose = argc > 1 && !strcmp(argv[1], "-v");

	printf("NvStore host test: NV image %u bytes, %u chunks of %u, "
	       "objects of %u bytes (+24 GP header = 4 KiB)\n",
	       NV_SIZE, CHUNKS, NVS_CHUNK_PAYLOAD, NVS_OBJ_LEN);
	test_first_run_and_roundtrip();
	test_commit_point();
	reset_matrix(0, ALL_CHUNKS, 0, "reset: first commit (creates)");
	reset_matrix(1, 0x15, 0, "reset: 3 chunks, new B copies");
	reset_matrix(2, 0x15, 0, "reset: 3 chunks, in place");
	reset_matrix(2, 0x1, 0, "reset: 1 chunk, in place");
	reset_matrix(2, ALL_CHUNKS, 0, "reset: all chunks, in place");
	reset_matrix(1, ALL_CHUNKS, UINT64_MAX - 1, "reset: commit across seq wrap");
	test_double_reset();
	test_storage_errors();
	test_failed_commit_keeps_old();
	test_load_errors();
	test_corruption();
	test_sequence_wrap();

	printf("%d scenarios, %d checks, %d failures\n", scenarios, checks,
	       failures);
	return failures ? 1 : 0;
}

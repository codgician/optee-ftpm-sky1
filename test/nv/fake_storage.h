/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Host fake of the OP-TEE 3.17 GP persistent storage syscalls used by
 * NvStore, modelled on the deployed core's NOR FS behaviour:
 *  - one object per NOR sector, updated in place (erase, then program);
 *  - an object whose GP header cannot be parsed is reported as
 *    TEE_ERROR_CORRUPT_OBJECT on open and removed by the core;
 *  - storage errors are returned as-is (the SPI driver returns -1).
 * Faults are injected per storage operation; a "reset" abandons the running
 * NvStore call via longjmp, like a power loss.
 */
#ifndef FAKE_STORAGE_H
#define FAKE_STORAGE_H

#include <setjmp.h>
#include <stdbool.h>
#include <stdint.h>

enum fake_op {
	OP_OPEN, OP_CREATE, OP_READ, OP_WRITE, OP_SEEK, OP_DEL, OP_CLOSE,
	OP_INFO, OP_COUNT
};

/* What happens to the object content when a write/create is hit. */
enum fake_effect {
	EFF_NONE,	/* nothing reached the flash */
	EFF_ERASED,	/* sector erased, program skipped: header gone too */
	EFF_PARTIAL,	/* program cut half way: tail of the sector erased */
	EFF_GARBAGE,	/* header intact, data decrypts to garbage */
	EFF_COMPLETE,	/* the operation completed */
	EFF_COUNT
};

enum fake_action {
	ACT_PASS,	/* operation runs normally */
	ACT_ERROR,	/* returns 'error', applies 'effect' (writes) */
	ACT_SILENT,	/* returns success, applies 'effect' (writes) or
			 * returns garbage (reads) */
	ACT_SHORT,	/* read returns half the bytes; write stores half */
	ACT_RESET,	/* applies 'effect' (writes) then power loss */
};

struct fake_fault {
	enum fake_action action;
	enum fake_effect effect;
	uint32_t error;
};

/* Called before every storage op; ordinal counts all storage ops. */
typedef struct fake_fault (*fake_hook_fn)(enum fake_op op, uint64_t ordinal,
					  const char *id);

void fake_reset_all(void);		/* empty flash, no handles */
void fake_reboot(void);			/* drop handles and faults */
void fake_set_hook(fake_hook_fn hook);
extern jmp_buf fake_reset_point;
uint64_t fake_ops(void);
uint64_t fake_ops_of(enum fake_op op);
uint64_t fake_mutations(void);		/* writes, creates, deletes */
uint64_t fake_delay_ms(void);		/* virtual time spent waiting */
uint32_t fake_open_handles(void);
uint32_t fake_violations(void);		/* bad handles, wrong IDs, panics */
const char *fake_last_violation(void);

/* Direct flash manipulation for test setup. */
bool fake_exists(const char *id, uint32_t idlen);
void fake_put(const char *id, uint32_t idlen, const void *data, uint32_t len);
void fake_corrupt_header(const char *id, uint32_t idlen);
void fake_flip(const char *id, uint32_t idlen, uint32_t offset);
void fake_fill(const char *id, uint32_t idlen, uint8_t value);
uint32_t fake_object_writes(const char *id, uint32_t idlen);
uint64_t fake_digest(const char *id, uint32_t idlen);
unsigned fake_object_count(void);
void fake_save(void);			/* snapshot flash content */
void fake_restore(void);		/* restore the snapshot */
extern int fake_verbose;

#endif

// SPDX-License-Identifier: BSD-2-Clause
/*
 * Live acceptance test of the fTPM TA command boundary on the real OP-TEE
 * core, run from Linux through a temporary tee-supplicant (see run.sh).
 *
 * Each reply is judged with the exact acceptance rule of the firmware's
 * FTPMDxe FtpmSubmitCommand: TEEC_SUCCESS, 10 <= memref.size <= capacity,
 * tag 0x8001/0x8002 and header paramSize == memref.size. The deliberate
 * short-buffer case passes when the TA returns TEEC_ERROR_SHORT_BUFFER with
 * memref.size == the size the reply needs (from the same command with a
 * large buffer), writes nothing, and the following GetTestResult is healthy.
 *
 * With --revoke, the normal cases are followed by TA_FTPM_REVOKE: it must
 * succeed (twice), a command must then be denied with
 * TEEC_ERROR_ACCESS_DENIED without writing the buffer or its size, and the
 * session must still close. The live-test TA has no INSTANCE_KEEP_ALIVE, so
 * closing its last session destroys the instance: the reopen must then get
 * a fresh, unrevoked and healthy TPM (revocation lives only in the
 * instance) that loaded its NV from storage: its reset plus restart count
 * (TPM2_ReadClock) must have grown, where a re-manufactured TPM restarts
 * from zero.
 *
 * Exit status: 0 when every case passes, 1 otherwise, 2 when the TA cannot
 * be reached.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <tee_client_api.h>

static const TEEC_UUID kFtpm = { 0xbc50d971, 0xd4c9, 0x42c4,
	{ 0x82, 0xcb, 0x34, 0x3f, 0xb7, 0xf3, 0x78, 0x96 } };
static const uint8_t kTestResult[] = { 0x80, 0x01, 0, 0, 0, 0x0a, 0, 0, 0x01, 0x7c };
#define TA_FTPM_REVOKE 0x80000001	/* include/ftpm_ta.h */

static int sessOpen;
static TEEC_Context ctx;
static TEEC_Session sess;
static unsigned cases;
static unsigned failed;
static uint8_t buf[4096];
static size_t size;
static TEEC_Result res;

static uint32_t be32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void verdict(int pass)
{
	cases++;
	if (!pass)
		failed++;
}

static void invoke(const uint8_t *cmd, size_t len, size_t cap)
{
	TEEC_Operation op;
	uint32_t origin = 0;

	memset(&op, 0, sizeof(op));
	memset(buf, 0, sizeof(buf));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INOUT,
					 TEEC_NONE, TEEC_NONE);
	op.params[0].tmpref.buffer = (void *)cmd;
	op.params[0].tmpref.size = len;
	op.params[1].tmpref.buffer = buf;
	op.params[1].tmpref.size = cap;
	res = TEEC_InvokeCommand(&sess, 0, &op, &origin);
	size = op.params[1].tmpref.size;
	printf("res=0x%08x/%u cap=%-4zu memref.size=%-4zu ", res, origin, cap, size);
}

// Returns the response code when FTPMDxe would accept the reply, else -1.
static long submit(const char *name, const uint8_t *cmd, size_t len, size_t cap)
{
	uint16_t tag;
	uint32_t psize, rc;
	int ok;

	printf("%-26s ", name);
	invoke(cmd, len, cap);
	tag = (uint16_t)(buf[0] << 8 | buf[1]);
	psize = be32(buf + 2);
	rc = be32(buf + 6);
	ok = res == TEEC_SUCCESS && size >= 10 && size <= cap &&
	     (tag == 0x8001 || tag == 0x8002) && psize == size;
	printf("hdr{tag=0x%04x size=%u rc=0x%03x} FTPMDxe:%s\n",
	       tag, psize, rc, ok ? "accept" : "REJECT");
	return ok ? (long)rc : -1;
}

static void check(const char *name, const uint8_t *cmd, size_t len, size_t cap)
{
	verdict(submit(name, cmd, len, cap) >= 0);
}

// TPM2_GetTestResult: healthy = accepted, TPM_RC_SUCCESS and testResult 0
// (in failure mode TpmFail.c answers with fail data and TPM_RC_FAILURE).
static void test_result(const char *name)
{
	long rc = submit(name, kTestResult, sizeof(kTestResult), 4096);
	int healthy = rc == 0 && size >= 16 && be32(buf + size - 4) == 0;

	if (rc == 0 && size >= 16)
		printf("%-26s testResult=0x%03x outData=%u bytes\n", "",
		       be32(buf + size - 4), (unsigned)(buf[10] << 8 | buf[11]));
	printf("%-26s %s\n", "", healthy ? "healthy" : "NOT HEALTHY");
	verdict(healthy);
}

static int untouched(void)
{
	for (size_t i = 0; i < sizeof(buf); i++)
		if (buf[i])
			return 0;
	return 1;
}

// A buffer smaller than the reply: the TA must report the needed size
// without writing the buffer or corrupting the TPM state.
static void short_buffer(const char *name, const uint8_t *cmd, size_t len,
			 size_t cap, size_t needed)
{
	int pass;

	printf("%-26s ", name);
	invoke(cmd, len, cap);
	pass = res == TEEC_ERROR_SHORT_BUFFER && needed && size == needed &&
	       untouched();
	printf("needed=%zu buffer %s %s\n", needed,
	       untouched() ? "untouched" : "WRITTEN", pass ? "PASS" : "FAIL");
	verdict(pass);
}

static const uint8_t kManufacturer[] = { 0x80, 0x01, 0, 0, 0, 0x16, 0, 0, 0x01, 0x7a,
	0, 0, 0, 6, 0, 0, 0x01, 0x05, 0, 0, 0, 1 };
static const uint8_t kMaxCommand[] = { 0x80, 0x01, 0, 0, 0, 0x16, 0, 0, 0x01, 0x7a,
	0, 0, 0, 6, 0, 0, 0x01, 0x1e, 0, 0, 0, 1 };
static const uint8_t kMaxResponse[] = { 0x80, 0x01, 0, 0, 0, 0x16, 0, 0, 0x01, 0x7a,
	0, 0, 0, 6, 0, 0, 0x01, 0x1f, 0, 0, 0, 1 };
static const uint8_t kPcrs[] = { 0x80, 0x01, 0, 0, 0, 0x16, 0, 0, 0x01, 0x7a,
	0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 1 };
static const uint8_t kPcrRead[] = { 0x80, 0x01, 0, 0, 0, 0x14, 0, 0, 0x01, 0x7e,
	0, 0, 0, 1, 0, 0x0b, 3, 1, 0, 0 };
static const uint8_t kGetRandom[] = { 0x80, 0x01, 0, 0, 0, 0x0c, 0, 0, 0x01, 0x7b, 0, 0x10 };
static const uint8_t kReadClock[] = { 0x80, 0x01, 0, 0, 0, 0x0a, 0, 0, 0x01, 0x81 };
// PCR_Extend of the resettable debug PCR 16, empty password session, with the
// digests Tcg2Dxe always sends: SHA-1, SHA-256 and SHA-384 (zero here). One
// hash the TA lacks fails the whole command and every firmware measurement.
static const uint8_t kExtend16[137] = { 0x80, 0x02, 0, 0, 0, 137, 0, 0, 0x01, 0x82,
	0, 0, 0, 0x10, 0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 0, 0, 0,
	0, 0, 0, 3, [31] = 0, 0x04, [53] = 0, 0x0b, [87] = 0, 0x0c };

// resetCount + restartCount from TPMS_TIME_INFO, or 0 if not accepted.
static uint64_t starts(const char *name)
{
	if (submit(name, kReadClock, sizeof(kReadClock), 4096) != 0 || size < 35)
		return 0;
	printf("%-26s resetCount=%u restartCount=%u\n", "", be32(buf + 26),
	       be32(buf + 30));
	return (uint64_t)be32(buf + 26) + be32(buf + 30);
}

static void revoke(const char *name)
{
	TEEC_Operation op;
	uint32_t origin = 0;

	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE, TEEC_NONE, TEEC_NONE, TEEC_NONE);
	res = TEEC_InvokeCommand(&sess, TA_FTPM_REVOKE, &op, &origin);
	printf("%-26s res=0x%08x/%u %s\n", name, res, origin,
	       res == TEEC_SUCCESS ? "PASS" : "FAIL");
	verdict(res == TEEC_SUCCESS);
}

static void denied(const char *name, const uint8_t *cmd, size_t len)
{
	int pass;

	printf("%-26s ", name);
	invoke(cmd, len, 4096);
	pass = res == TEEC_ERROR_ACCESS_DENIED && size == 4096 && untouched();
	printf("buffer %s %s\n", untouched() ? "untouched" : "WRITTEN",
	       pass ? "PASS" : "FAIL");
	verdict(pass);
}

static void revoke_cases(void)
{
	uint32_t origin = 0;
	uint64_t before = starts("ReadClock (before)");

	revoke("REVOKE");
	revoke("REVOKE (again)");
	denied("GetTestResult (revoked)", kTestResult, sizeof(kTestResult));
	denied("PCR_Extend 16 (revoked)", kExtend16, sizeof(kExtend16));
	TEEC_CloseSession(&sess);
	sessOpen = 0;
	printf("%-26s done\n", "CloseSession");

	// No INSTANCE_KEEP_ALIVE: the close destroyed the revoked instance.
	res = TEEC_OpenSession(&ctx, &sess, &kFtpm, TEEC_LOGIN_PUBLIC, NULL, NULL, &origin);
	printf("%-26s res=0x%08x/%u (fresh instance expected) %s\n",
	       "OpenSession (reopen)", res, origin,
	       res == TEEC_SUCCESS ? "PASS" : "FAIL");
	verdict(res == TEEC_SUCCESS);
	if (res != TEEC_SUCCESS)
		return;
	sessOpen = 1;
	test_result("GetTestResult (reopened)");
	verdict(before && starts("ReadClock (reopened)") > before);
}

int main(int argc, char **argv)
{
	uint32_t origin = 0;
	size_t pcrsSize = 0;
	int withRevoke = 0;

	if (argc == 2 && !strcmp(argv[1], "--revoke")) {
		withRevoke = 1;
	} else if (argc != 1) {
		fprintf(stderr, "usage: %s [--revoke]\n", argv[0]);
		return 2;
	}

	if (TEEC_InitializeContext(NULL, &ctx) != TEEC_SUCCESS) {
		puts("no TEE context");
		return 2;
	}
	res = TEEC_OpenSession(&ctx, &sess, &kFtpm, TEEC_LOGIN_PUBLIC, NULL, NULL, &origin);
	printf("OpenSession                res=0x%08x/%u\n", res, origin);
	if (res != TEEC_SUCCESS) {
		TEEC_FinalizeContext(&ctx);
		return 2;
	}
	sessOpen = 1;

	test_result("GetTestResult (probe)");
	check("GetCap MANUFACTURER", kManufacturer, sizeof(kManufacturer), 1035);
	check("GetCap MAX_COMMAND_SIZE", kMaxCommand, sizeof(kMaxCommand), 1035);
	check("GetCap MAX_RESPONSE_SIZE", kMaxResponse, sizeof(kMaxResponse), 1035);
	if (submit("GetCap PCRS", kPcrs, sizeof(kPcrs), 1035) >= 0)
		pcrsSize = size;
	verdict(pcrsSize != 0);
	check("PCR_Read sha256:0", kPcrRead, sizeof(kPcrRead), 4096);
	check("PCR_Extend 16", kExtend16, sizeof(kExtend16), 4096);
	check("GetRandom 16", kGetRandom, sizeof(kGetRandom), 4096);
	short_buffer("GetCap PCRS (cap 16)", kPcrs, sizeof(kPcrs), 16, pcrsSize);
	test_result("GetTestResult (after)");
	if (withRevoke)
		revoke_cases();

	if (sessOpen)
		TEEC_CloseSession(&sess);
	TEEC_FinalizeContext(&ctx);
	printf("summary: %u of %u cases passed\n", cases - failed, cases);
	return failed ? 1 : 0;
}

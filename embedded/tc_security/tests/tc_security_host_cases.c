/* Host-only fault injection. This file is never a mission policy or a library member. */
#if defined(__sparc__) || defined(__BM3883Y__)
#error "Host-only test"
#endif
#include "tc_security_vectors.h"
#include "selftest.h"
#include "tc_security_kdf.h"
#include <stdio.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "TC_SECURITY_HOST_CASES FAIL line %d\n", __LINE__); return 1; } } while (0)

static int fail_self_test, fail_kdf;
static const uint8_t marker[] = "DEMO ONLY!";

/* Only the private test build of tc_security.c calls these two functions. */
int test_self_test(tcsec_crypto_backend_t *backend)
{
    return fail_self_test ? -1 : tcsec_crypto_self_test(backend);
}

int test_derive(const uint8_t *root, size_t length, uint16_t id, tcsec_suite_t suite,
                uint16_t spi, uint32_t epoch, uint32_t version, uint8_t *out, size_t capacity)
{
    return fail_kdf ? -1 : tcsec_derive_ordinary_key(root, length, id, suite, spi, epoch,
                                                     version, out, capacity);
}

static tcsec_status_t load(void *user, tcsec_config_t *out)
{
    *out = *(const tcsec_config_t *)user;
    return TCSEC_OK;
}

static tcsec_commit_result_t commit(void *user, const tcsec_commit_t *change)
{
    tcsec_ordinary_config_t *c = &((tcsec_config_t *)user)->ordinary;
    if (change->current_epoch != 9u || change->spi != 0x2002 || change->root_version != 8u ||
        !c->pending_root_present || change->root_prepare != NULL) return TCSEC_COMMIT_REJECTED;
    if (change->kind == TCSEC_COMMIT_AUTH_BUDGET &&
        change->auth_used == c->next_auth_used + 2u) {
        c->next_auth_used = change->auth_used;
        return TCSEC_COMMIT_NEW;
    }
    if (change->kind != TCSEC_COMMIT_EPOCH_PROMOTION ||
        change->auth_used != c->next_auth_used || change->replay.highest_iv != 10u ||
        change->replay.bitmap != 1u || !change->replay.seen) return TCSEC_COMMIT_REJECTED;
    c->current_spi = change->spi;
    c->current_epoch = change->current_epoch;
    c->root_version = change->root_version;
    c->replay = change->replay;
    c->current_auth_used = c->next_auth_used;
    c->next_auth_used = 0u;
    memcpy(c->operational_root, c->pending_operational_root, TCSEC_ROOT_KEY_LENGTH);
    memset(c->pending_operational_root, 0, TCSEC_ROOT_KEY_LENGTH);
    c->pending_transaction_id = 0;
    c->pending_root_version = 0;
    c->pending_root_present = 0;
    return TCSEC_COMMIT_NEW;
}

int main(void)
{
    tcsec_context_t locked = {0}, bad_key = {0}, valid = {0};
    tcsec_config_t s = recovery_seed();
    const tcsec_callbacks_t cb = {load, commit, NULL, &s};
    tcsec_runtime_status_t status;
    tcsec_result_t result;
    uint8_t output[16];

    fail_self_test = 1;
    CHECK(tcsec_init(&locked, &cb) == TCSEC_SELF_TEST_FAILED);
    fail_self_test = 0;
    CHECK(tcsec_get_runtime_status(&locked, &status) == TCSEC_SELF_TEST_FAILED);
    CHECK(status.self_test == TCSEC_SELF_TEST_LOCKED);
    CHECK(tcsec_reset(&locked) == TCSEC_SELF_TEST_FAILED);
    CHECK(tcsec_receive(&locked, next_frame, sizeof(next_frame), output, sizeof(output),
                        &result) == TCSEC_SELF_TEST_FAILED);
    CHECK(result.plaintext_length == 0);
    fail_kdf = 1;
    CHECK(tcsec_init(&bad_key, &cb) == TCSEC_KEY_DERIVATION_FAILED);
    CHECK(tcsec_get_runtime_status(&bad_key, &status) == TCSEC_NOT_INITIALIZED);
    fail_kdf = 0;

    /* Same pending root as the Recovery KAT, with two reservations already spent. */
    s.ordinary.pending_root_present = 1;
    s.ordinary.pending_root_version = 8;
    s.ordinary.pending_transaction_id = UINT64_C(0x0102030405060708);
    s.ordinary.next_auth_used = 4;
    for (size_t i = 0; i < TCSEC_ROOT_KEY_LENGTH; ++i)
        s.ordinary.pending_operational_root[i] = (uint8_t)(i * 17u);
    CHECK(tcsec_init(&valid, &cb) == TCSEC_OK);
    CHECK(tcsec_get_runtime_status(&valid, &status) == TCSEC_OK);
    CHECK(status.pending_root_present && status.pending_root_version == 8u &&
          status.pending_transaction_id == UINT64_C(0x0102030405060708));
    CHECK(tcsec_receive(&valid, next_frame, sizeof(next_frame), output, sizeof(output),
                        &result) == TCSEC_EPOCH_PROMOTED);
    CHECK(result.profile == TCSEC_PROFILE_ORDINARY_NEXT && result.security_epoch == 9u);
    CHECK(result.plaintext_length == sizeof(output) && result.spi == 0x2002 && result.iv_counter == 10u);
    CHECK(memcmp(output + 6, marker, sizeof(marker) - 1u) == 0);
    CHECK(tcsec_reset(&valid) == TCSEC_OK);
    CHECK(tcsec_get_runtime_status(&valid, &status) == TCSEC_OK);
    CHECK(status.root_version == 8u && !status.pending_root_present && status.current_spi == 0x2002);
    CHECK(status.pending_root_version == 0u && status.pending_transaction_id == 0u);
    CHECK(status.current_auth_used == 6u && status.next_auth_used == 0u);
    CHECK(tcsec_receive(&valid, next_frame, sizeof(next_frame), output, sizeof(output),
                        &result) == TCSEC_REPLAY_REJECTED);
    CHECK(result.plaintext_length == 0);
    puts("TC_SECURITY_HOST_CASES PASS (self-test lock, KDF failure, Next promotion)");
    return 0;
}

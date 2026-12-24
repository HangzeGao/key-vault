/* Boot test of the v1 .a and .h. All states and faults are local to this test. */
#if defined(TCSEC_ENABLE_TESTS) && (!defined(__BM3883Y__) || defined(DEBUG))
#include "tc_security.h"
#include "tc_security_vectors.h"
#include <string.h>
#ifdef __BM3883Y__
#include "BSPDebug.h"
#else
#include <stdio.h>
#endif

#if TCSEC_INTERFACE_VERSION != 1u
#error "Review the smoke fixture against the new TC security interface"
#endif

/* One context per simulated device. Only these RAM snapshots survive a reset. */
typedef struct {
    tcsec_config_t snapshot;
    tcsec_status_t load_error;
    tcsec_commit_result_t budget_result;
    unsigned loads, commits;
    int fail_replay;
    uint64_t now;
    int clock_mode;
} smoke_store_t;

static tcsec_status_t load_state(void *user, tcsec_config_t *out)
{
    smoke_store_t *s = user;
    ++s->loads;
    if (s->load_error != TCSEC_OK) return s->load_error;
    *out = s->snapshot;
    return TCSEC_OK;
}

/* A deterministic clock tests both cycle overruns and backward readings. */
static uint64_t test_clock(void *user)
{
    smoke_store_t *s = user;
    if (s->clock_mode < 0) return --s->now;
    s->now += s->clock_mode ? 120001u : 10u;
    return s->now;
}

/* Validate the exact changes for these vectors. Never call into the real TC bus or NVM. */
static tcsec_commit_result_t commit_state(void *user, const tcsec_commit_t *change)
{
    smoke_store_t *s = user;
    tcsec_ordinary_config_t *current = &s->snapshot.ordinary;
    ++s->commits;
    if (change->kind == TCSEC_COMMIT_ROOT_PREPARE) {
        const tcsec_root_prepare_t *p = change->root_prepare;
        int retry = current->pending_root_present;
        if (!p || change->spi != s->snapshot.recovery.spi ||
            change->current_epoch != 8u || change->root_version != 7u ||
            p->transaction_id != UINT64_C(0x0102030405060708) ||
            p->expected_current_root_version != 7u || p->new_root_version != 8u ||
            p->next_security_epoch != 9u || p->next_spi != 0x2002 ||
            change->auth_used != 0u || change->replay.seen != 1u ||
            change->replay.highest_iv != 0x01020304u + (unsigned)retry ||
            change->replay.bitmap != (retry ? 3u : 1u))
            return TCSEC_COMMIT_REJECTED;
        if (retry) {
            if (current->pending_transaction_id != p->transaction_id ||
                current->pending_root_version != p->new_root_version ||
                memcmp(current->pending_operational_root, p->new_operational_root,
                       TCSEC_ROOT_KEY_LENGTH) != 0)
                return TCSEC_COMMIT_REJECTED;
        } else {
            current->pending_transaction_id = p->transaction_id;
            current->pending_root_version = p->new_root_version;
            memcpy(current->pending_operational_root, p->new_operational_root, TCSEC_ROOT_KEY_LENGTH);
            current->pending_root_present = 1u;
            current->next_auth_used = 0u;
        }
        s->snapshot.recovery.replay = change->replay;
        return retry ? TCSEC_COMMIT_ALREADY_APPLIED : TCSEC_COMMIT_NEW;
    }

    if (change->root_prepare != NULL) return TCSEC_COMMIT_REJECTED;
    if (change->kind == TCSEC_COMMIT_AUTH_BUDGET && current->pending_root_present &&
        change->spi == 0x2002 && change->current_epoch == 9u &&
        change->root_version == current->pending_root_version &&
        change->auth_used == current->next_auth_used + 2u) {
        current->next_auth_used = change->auth_used;
        return TCSEC_COMMIT_NEW;
    }
    if (change->spi != current->current_spi || change->current_epoch != current->current_epoch ||
        change->root_version != current->root_version) return TCSEC_COMMIT_REJECTED;
    if (change->kind == TCSEC_COMMIT_AUTH_BUDGET &&
        change->auth_used == current->current_auth_used + 2u) {
        if (s->budget_result != TCSEC_COMMIT_NEW) return s->budget_result;
        current->current_auth_used = change->auth_used;
        return TCSEC_COMMIT_NEW;
    }
    if (change->kind == TCSEC_COMMIT_ORDINARY_REPLAY &&
        change->auth_used == current->current_auth_used &&
        change->replay.seen == 1u && change->replay.highest_iv == 9u &&
        change->replay.bitmap == 1u) {
        if (s->fail_replay) return TCSEC_COMMIT_PERSISTENCE_FAILED;
        current->replay = change->replay;
        return TCSEC_COMMIT_NEW;
    }
    return TCSEC_COMMIT_REJECTED;
}

/* Record actual public return codes only after comparing them to the expectation. */
#define BIT_OF(s) (UINT64_C(1) << (s))
static uint64_t observed;
static int matches(tcsec_status_t actual, tcsec_status_t expected_status)
{
    if (actual != expected_status) return 0;
    observed |= BIT_OF(actual);
    return 1;
}

static int no_plaintext(tcsec_context_t *ctx, const uint8_t *input, size_t length,
                        size_t capacity, tcsec_status_t reason)
{
    uint8_t output[sizeof(expected)];
    tcsec_result_t result;
    if (capacity > sizeof(output)) return 0;
    memset(output, 0xa5, sizeof(output));
    result.plaintext_length = sizeof(output);
    if (!matches(tcsec_receive(ctx, input, length, output, capacity, &result), reason) ||
        result.plaintext_length != 0u) return 0;
    if (reason == TCSEC_ROOT_PREPARED || reason == TCSEC_ROOT_ALREADY_PREPARED) {
        uint32_t iv = reason == TCSEC_ROOT_PREPARED ? 0x01020304u : 0x01020305u;
        if (result.profile != TCSEC_PROFILE_ROOT_PREPARE || result.security_epoch != 8u ||
            result.spi != 0x7002 || result.iv_counter != iv) return 0;
    }
    for (size_t i = 0; i < sizeof(output); ++i)
        if (output[i] != (i < capacity ? 0 : 0xa5)) return 0;
    return 1;
}

/* Failures report the line of the check, including within each subtest. */
#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)
#define EXPECT(call, rc) CHECK(matches((call), (rc)))
#define NO_DATA(ctx, input, rc) CHECK(no_plaintext(ctx, input, sizeof(input), sizeof(expected), rc))

static void progress(char *message)
{
#ifdef __BM3883Y__
    print2("[TCSEC] %s\r\n", message);
#else
    printf("[TCSEC] %s\n", message);
#endif
}

static int check_current(void)
{
    static tcsec_context_t ctx;
    static smoke_store_t store;
    tcsec_callbacks_t callbacks = {.load_state = load_state, .user_context = &store};
    tcsec_runtime_status_t status;
    tcsec_result_t result;
    uint8_t damaged[sizeof(frame)], output[sizeof(expected)];
    const tcsec_ordinary_config_t *saved = &store.snapshot.ordinary;

    store.snapshot = seed;
    store.budget_result = TCSEC_COMMIT_NEW;
    EXPECT(tcsec_init(NULL, &callbacks), TCSEC_INVALID_ARGUMENT);
    EXPECT(tcsec_reset(NULL), TCSEC_INVALID_ARGUMENT);
    EXPECT(tcsec_get_runtime_status(&ctx, NULL), TCSEC_INVALID_ARGUMENT);
    EXPECT(tcsec_reset(&ctx), TCSEC_NOT_INITIALIZED);
    EXPECT(tcsec_get_runtime_status(&ctx, &status), TCSEC_NOT_INITIALIZED);
    NO_DATA(&ctx, frame, TCSEC_NOT_INITIALIZED);
    EXPECT(tcsec_init(&ctx, &callbacks), TCSEC_MISSING_CALLBACK);
    callbacks.commit_state = commit_state;
    EXPECT(tcsec_init(&ctx, &callbacks), TCSEC_OK);
    EXPECT(tcsec_init(&ctx, &callbacks), TCSEC_ALREADY_INITIALIZED);
    EXPECT(tcsec_get_runtime_status(&ctx, &status), TCSEC_OK);
    CHECK(status.self_test == TCSEC_SELF_TEST_PASSED && !status.reception_paused);
    CHECK(status.crypto_backend == TCSEC_CRYPTO_BACKEND_SOFTWARE && store.loads == 1u);
    CHECK(status.current_spi == 0x2002 && status.next_spi == 0x2003 && status.recovery_spi == 0x7002);
    progress("1/8 init and self-test OK");

    CHECK(no_plaintext(&ctx, NULL, 0, sizeof(output), TCSEC_INVALID_ARGUMENT));
    CHECK(no_plaintext(&ctx, frame, 0, sizeof(output), TCSEC_FRAME_LENGTH_INVALID));
    CHECK(no_plaintext(&ctx, frame, sizeof(frame)-1u, sizeof(output), TCSEC_FRAME_LENGTH_INVALID));
    CHECK(no_plaintext(&ctx, frame, sizeof(frame), sizeof(output)-1u, TCSEC_OUTPUT_TOO_SMALL));
    /* Precomputed FECFs keep the selector and IV checks independent of frame integrity. */
    memcpy(damaged, frame, sizeof(frame));
    damaged[5] = 0; damaged[32] = 0x8a; damaged[33] = 0xfe;
    NO_DATA(&ctx, damaged, TCSEC_ASSOCIATION_NOT_FOUND);
    damaged[5] = 0x50; damaged[6] = 1; damaged[32] = 0xf6; damaged[33] = 0x37;
    NO_DATA(&ctx, damaged, TCSEC_IV_FORWARD_JUMP_REJECTED);
    memcpy(damaged, frame, sizeof(frame));
    damaged[7] ^= 1u;
    NO_DATA(&ctx, damaged, TCSEC_FECF_INVALID);
    CHECK(store.commits == 0u);
    damaged[32] = 0xc6; damaged[33] = 0x6f;
    NO_DATA(&ctx, damaged, TCSEC_AUTHENTICATION_FAILED);
    CHECK(store.commits == 1u && saved->current_auth_used == 2u && !saved->replay.seen);
    progress("2/8 length, capacity, selector, IV, FECF and tag OK");

    store.fail_replay = 1;
    NO_DATA(&ctx, frame, TCSEC_PERSISTENCE_FAILED);
    EXPECT(tcsec_get_runtime_status(&ctx, &status), TCSEC_OK);
    CHECK(status.reception_paused && status.last_status == TCSEC_PERSISTENCE_FAILED);
    NO_DATA(&ctx, frame, TCSEC_RECEPTION_PAUSED);
    CHECK(store.commits == 3u && saved->current_auth_used == 4u && !saved->replay.seen);
    progress("3/8 commit failure paused reception");

    store.fail_replay = 0;
    EXPECT(tcsec_reset(&ctx), TCSEC_OK);
    EXPECT(tcsec_get_runtime_status(&ctx, &status), TCSEC_OK);
    CHECK(!status.reception_paused && status.current_auth_used == 4u && store.loads == 2u);
    EXPECT(tcsec_receive(&ctx, frame, sizeof(frame), output, sizeof(output), &result), TCSEC_OK);
    CHECK(result.profile == TCSEC_PROFILE_ORDINARY_CURRENT && result.security_epoch == 7u);
    CHECK(result.spi == 0x2002 && result.iv_counter == 9u && result.plaintext_length == sizeof(expected));
    CHECK(memcmp(output, expected, sizeof(output)) == 0);
    memset(output, 0, sizeof(output));
    CHECK(store.commits == 5u && saved->replay.seen && saved->current_auth_used == 6u);
    progress("4/8 reset and decrypt OK, 21 bytes verified");

    NO_DATA(&ctx, frame, TCSEC_REPLAY_REJECTED);
    EXPECT(tcsec_reset(&ctx), TCSEC_OK);
    NO_DATA(&ctx, frame, TCSEC_REPLAY_REJECTED);
    EXPECT(tcsec_get_runtime_status(&ctx, &status), TCSEC_OK);
    CHECK(status.last_status == TCSEC_REPLAY_REJECTED && !status.reception_paused);
    CHECK(status.current_auth_used == 6u && status.next_auth_used == 0u);
    CHECK(store.loads == 3u && store.commits == 5u && status.receive_count == 1u);
    CHECK(status.max_receive_us == 0u && status.last_receive_us == 0u);
    progress("5/8 replay rejected before and after reset");
    return 0;
}

static int check_storage(void)
{
    static const tcsec_status_t load_errors[] = {
        TCSEC_STORAGE_UNAVAILABLE, TCSEC_STORAGE_NO_QUORUM, TCSEC_STORAGE_ROLLBACK_DETECTED,
        TCSEC_STORAGE_NOT_COMMISSIONED, TCSEC_STATE_INTEGRITY_FAILED
    };
    static const struct {
        tcsec_commit_result_t response;
        tcsec_status_t expected_status;
    } failures[] = {
        {TCSEC_COMMIT_REJECTED, TCSEC_STATE_COMMIT_REJECTED},
        {TCSEC_COMMIT_UNCERTAIN, TCSEC_STORAGE_COMMIT_UNCERTAIN},
        {TCSEC_COMMIT_ALREADY_APPLIED, TCSEC_CALLBACK_RESULT_INVALID}
    };
    static tcsec_context_t ctx;
    static smoke_store_t s;
    tcsec_runtime_status_t status;
    const tcsec_callbacks_t cb = {load_state, commit_state, test_clock, &s};
    s.snapshot = seed;
    s.snapshot.ordinary.current_auth_used = 1;
    EXPECT(tcsec_init(&ctx, &cb), TCSEC_INVALID_CONFIGURATION);
    s.snapshot.ordinary.current_auth_used = 0;
    /* 启动读取失败要保留存储错误，实例保持未初始化。同一组故障再验证复位。 */
    for (size_t i = 0; i < sizeof(load_errors)/sizeof(load_errors[0]); ++i) {
        s.load_error = load_errors[i];
        EXPECT(tcsec_init(&ctx, &cb), load_errors[i]);
        NO_DATA(&ctx, frame, TCSEC_NOT_INITIALIZED);
    }
    s.load_error = TCSEC_OK;
    EXPECT(tcsec_init(&ctx, &cb), TCSEC_OK);
    for (size_t i = 0; i < sizeof(load_errors)/sizeof(load_errors[0]); ++i) {
        s.load_error = load_errors[i];
        EXPECT(tcsec_reset(&ctx), load_errors[i]);
        NO_DATA(&ctx, frame, TCSEC_RECEPTION_PAUSED);
    }
    s.load_error = TCSEC_OK;
    s.snapshot.profile_digest[0] ^= 1u;
    EXPECT(tcsec_reset(&ctx), TCSEC_PROFILE_MISMATCH);
    NO_DATA(&ctx, frame, TCSEC_RECEPTION_PAUSED);
    s.snapshot.profile_digest[0] ^= 1u;
    for (size_t i = 0; i < sizeof(failures)/sizeof(failures[0]); ++i) {
        EXPECT(tcsec_reset(&ctx), TCSEC_OK);
        s.budget_result = failures[i].response;
        NO_DATA(&ctx, frame, failures[i].expected_status);
        NO_DATA(&ctx, frame, TCSEC_RECEPTION_PAUSED);
        CHECK(s.snapshot.ordinary.current_auth_used == 0u && !s.snapshot.ordinary.replay.seen);
    }

    s.budget_result = TCSEC_COMMIT_NEW;
    s.snapshot.ordinary.current_auth_used = TCSEC_ORDINARY_AUTH_LIMIT;
    EXPECT(tcsec_reset(&ctx), TCSEC_OK);
    s.clock_mode = 1;
    NO_DATA(&ctx, frame, TCSEC_AUTH_BUDGET_EXHAUSTED);
    s.clock_mode = -1;
    NO_DATA(&ctx, frame, TCSEC_AUTH_BUDGET_EXHAUSTED);
    EXPECT(tcsec_get_runtime_status(&ctx, &status), TCSEC_OK);
    CHECK(s.commits == 3u && status.receive_count == 2u && !status.reception_paused);
    CHECK(status.cycle_limit_exceeded_count == 1u && status.clock_anomaly_count == 1u);
    CHECK(status.last_receive_us == 0u && status.max_receive_us == 120001u);
    progress("6/8 storage, quota and clock faults OK");
    return 0;
}

static int check_recovery(void)
{
    static tcsec_context_t ctx;
    static smoke_store_t s;
    const tcsec_callbacks_t cb = {load_state, commit_state, NULL, &s};
    tcsec_runtime_status_t status;
    s.snapshot = recovery_seed();
    s.snapshot.ordinary.current_epoch = 7;
    EXPECT(tcsec_init(&ctx, &cb), TCSEC_OK);
    NO_DATA(&ctx, recovery_frame, TCSEC_ROOT_PREPARE_REJECTED);
    EXPECT(tcsec_get_runtime_status(&ctx, &status), TCSEC_OK);
    CHECK(!status.pending_root_present && status.pending_root_version == 0u &&
          status.pending_transaction_id == 0u);
    s.snapshot.ordinary.current_epoch = UINT32_MAX - 1u;
    EXPECT(tcsec_reset(&ctx), TCSEC_OK);
    NO_DATA(&ctx, recovery_frame, TCSEC_EPOCH_EXHAUSTED);
    CHECK(s.commits == 0u);

    s.snapshot.ordinary.current_epoch = 8;
    s.snapshot.ordinary.next_auth_used = 4;
    EXPECT(tcsec_reset(&ctx), TCSEC_OK);
    NO_DATA(&ctx, recovery_frame, TCSEC_ROOT_PREPARED);
    EXPECT(tcsec_get_runtime_status(&ctx, &status), TCSEC_OK);
    CHECK(status.pending_root_present && status.next_auth_used == 0u && s.commits == 1u);
    CHECK(status.pending_root_version == 8u &&
          status.pending_transaction_id == UINT64_C(0x0102030405060708));
    CHECK(status.current_spi == 0x2001 && status.root_version == 7u && status.security_epoch == 8u);
    EXPECT(tcsec_reset(&ctx), TCSEC_OK);
    NO_DATA(&ctx, recovery_frame, TCSEC_REPLAY_REJECTED);
    progress("7/8 Recovery prepared, no command released");

    /* The integration library denies Next. Its reserved quota must survive a retry. */
    NO_DATA(&ctx, next_frame, TCSEC_PLAINTEXT_REJECTED);
    NO_DATA(&ctx, recovery_retry, TCSEC_ROOT_ALREADY_PREPARED);
    EXPECT(tcsec_reset(&ctx), TCSEC_OK);
    NO_DATA(&ctx, recovery_retry, TCSEC_REPLAY_REJECTED);
    EXPECT(tcsec_get_runtime_status(&ctx, &status), TCSEC_OK);
    CHECK(s.commits == 3u && status.pending_root_present && status.current_spi == 0x2001);
    CHECK(status.pending_root_version == 8u &&
          status.pending_transaction_id == UINT64_C(0x0102030405060708));
    CHECK(status.next_auth_used == 2u && status.current_auth_used == 0u);
    progress("8/8 Next denied, retry preserved quota");
    return 0;
}

static int run_checks(void)
{
    /* Three additional results require a separate host-only test build. */
    const uint64_t host_only = BIT_OF(TCSEC_SELF_TEST_FAILED) | BIT_OF(TCSEC_KEY_DERIVATION_FAILED) |
                               BIT_OF(TCSEC_EPOCH_PROMOTED);
    progress("START");
    int line = check_current();
    if (!line) line = check_storage();
    if (!line) line = check_recovery();
    if (line) return line;
    const uint64_t all_statuses = BIT_OF(TCSEC_AUTH_BUDGET_EXHAUSTED + 1) - 1u;
    CHECK(observed == (all_statuses & ~host_only));
    return 0;
}

#ifdef __BM3883Y__
volatile int tcsec_smoke_result = -1;

void tc_security_smoke(void)
{
    tcsec_smoke_result = run_checks();
    if (tcsec_smoke_result == 0)
        print2("TC_SECURITY_SMOKE PASS\r\n");
    else
        print2("TC_SECURITY_SMOKE FAIL line %d\r\n", tcsec_smoke_result);
}
#else
int main(void)
{
    int line = run_checks();
    if (line != 0) {
        fprintf(stderr, "TC_SECURITY_SMOKE FAIL %s line %d\n", __FILE__, line);
        return 1;
    }
    puts("TC_SECURITY_SMOKE PASS");
    return 0;
}
#endif
#endif /* TCSEC_ENABLE_TESTS */

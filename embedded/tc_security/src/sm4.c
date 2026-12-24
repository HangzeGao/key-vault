#include "sm4.h"

#include <string.h>

#if defined(TCSEC_HAVE_ARMV7_NEON_ASM) && defined(__linux__)
#include <sys/auxv.h>
#ifndef AT_HWCAP
#define AT_HWCAP 16
#endif
#ifndef HWCAP_NEON
#define HWCAP_NEON (1UL << 12)
#endif
#endif

#define TCSEC_SM4_BACKEND_SOFTWARE 0u
#define TCSEC_SM4_BACKEND_ARMV7_NEON 1u

#if defined(TCSEC_HAVE_ARMV7_NEON_ASM)
void tcsec_sm4_armv7_neon_encrypt(const uint8_t input[16], uint8_t output[16],
                                  const uint32_t round_keys[32]);
void tcsec_sm4_armv7_neon_decrypt(const uint8_t input[16], uint8_t output[16],
                                  const uint32_t round_keys[32]);
#endif

/* Only the ARMv7 assembly object needs an external reference to the table. */
#if !defined(TCSEC_HAVE_ARMV7_NEON_ASM)
static
#endif
const uint8_t tcsec_sm4_sbox[256] = {
    0xd6,0x90,0xe9,0xfe,0xcc,0xe1,0x3d,0xb7,0x16,0xb6,0x14,0xc2,0x28,0xfb,0x2c,0x05,
    0x2b,0x67,0x9a,0x76,0x2a,0xbe,0x04,0xc3,0xaa,0x44,0x13,0x26,0x49,0x86,0x06,0x99,
    0x9c,0x42,0x50,0xf4,0x91,0xef,0x98,0x7a,0x33,0x54,0x0b,0x43,0xed,0xcf,0xac,0x62,
    0xe4,0xb3,0x1c,0xa9,0xc9,0x08,0xe8,0x95,0x80,0xdf,0x94,0xfa,0x75,0x8f,0x3f,0xa6,
    0x47,0x07,0xa7,0xfc,0xf3,0x73,0x17,0xba,0x83,0x59,0x3c,0x19,0xe6,0x85,0x4f,0xa8,
    0x68,0x6b,0x81,0xb2,0x71,0x64,0xda,0x8b,0xf8,0xeb,0x0f,0x4b,0x70,0x56,0x9d,0x35,
    0x1e,0x24,0x0e,0x5e,0x63,0x58,0xd1,0xa2,0x25,0x22,0x7c,0x3b,0x01,0x21,0x78,0x87,
    0xd4,0x00,0x46,0x57,0x9f,0xd3,0x27,0x52,0x4c,0x36,0x02,0xe7,0xa0,0xc4,0xc8,0x9e,
    0xea,0xbf,0x8a,0xd2,0x40,0xc7,0x38,0xb5,0xa3,0xf7,0xf2,0xce,0xf9,0x61,0x15,0xa1,
    0xe0,0xae,0x5d,0xa4,0x9b,0x34,0x1a,0x55,0xad,0x93,0x32,0x30,0xf5,0x8c,0xb1,0xe3,
    0x1d,0xf6,0xe2,0x2e,0x82,0x66,0xca,0x60,0xc0,0x29,0x23,0xab,0x0d,0x53,0x4e,0x6f,
    0xd5,0xdb,0x37,0x45,0xde,0xfd,0x8e,0x2f,0x03,0xff,0x6a,0x72,0x6d,0x6c,0x5b,0x51,
    0x8d,0x1b,0xaf,0x92,0xbb,0xdd,0xbc,0x7f,0x11,0xd9,0x5c,0x41,0x1f,0x10,0x5a,0xd8,
    0x0a,0xc1,0x31,0x88,0xa5,0xcd,0x7b,0xbd,0x2d,0x74,0xd0,0x12,0xb8,0xe5,0xb4,0xb0,
    0x89,0x69,0x97,0x4a,0x0c,0x96,0x77,0x7e,0x65,0xb9,0xf1,0x09,0xc5,0x6e,0xc6,0x84,
    0x18,0xf0,0x7d,0xec,0x3a,0xdc,0x4d,0x20,0x79,0xee,0x5f,0x3e,0xd7,0xcb,0x39,0x48
};

static const uint32_t fk[4] = {
    0xa3b1bac6u, 0x56aa3350u, 0x677d9197u, 0xb27022dcu
};

static const uint32_t ck[32] = {
    0x00070e15u,0x1c232a31u,0x383f464du,0x545b6269u,
    0x70777e85u,0x8c939aa1u,0xa8afb6bdu,0xc4cbd2d9u,
    0xe0e7eef5u,0xfc030a11u,0x181f262du,0x343b4249u,
    0x50575e65u,0x6c737a81u,0x888f969du,0xa4abb2b9u,
    0xc0c7ced5u,0xdce3eaf1u,0xf8ff060du,0x141b2229u,
    0x30373e45u,0x4c535a61u,0x686f767du,0x848b9299u,
    0xa0a7aeb5u,0xbcc3cad1u,0xd8dfe6edu,0xf4fb0209u,
    0x10171e25u,0x2c333a41u,0x484f565du,0x646b7279u
};

static uint32_t read_u32_be(const uint8_t value[4]) {
    return ((uint32_t)value[0] << 24) | ((uint32_t)value[1] << 16) |
           ((uint32_t)value[2] << 8) | (uint32_t)value[3];
}

static void write_u32_be(uint8_t output[4], uint32_t value) {
    output[0] = (uint8_t)(value >> 24);
    output[1] = (uint8_t)(value >> 16);
    output[2] = (uint8_t)(value >> 8);
    output[3] = (uint8_t)value;
}

static uint32_t rotate_left(uint32_t value, uint8_t count) {
    return (value << count) | (value >> (32u - count));
}

static uint32_t substitute(uint32_t value) {
    return ((uint32_t)tcsec_sm4_sbox[(value >> 24) & 0xffu] << 24) |
           ((uint32_t)tcsec_sm4_sbox[(value >> 16) & 0xffu] << 16) |
           ((uint32_t)tcsec_sm4_sbox[(value >> 8) & 0xffu] << 8) |
           (uint32_t)tcsec_sm4_sbox[value & 0xffu];
}

static uint32_t round_transform(uint32_t value) {
    uint32_t transformed = substitute(value);
    return transformed ^ rotate_left(transformed, 2u) ^ rotate_left(transformed, 10u) ^
           rotate_left(transformed, 18u) ^ rotate_left(transformed, 24u);
}

static uint32_t key_transform(uint32_t value) {
    uint32_t transformed = substitute(value);
    return transformed ^ rotate_left(transformed, 13u) ^ rotate_left(transformed, 23u);
}

static void zero_memory(void *memory, size_t length) {
    volatile uint8_t *cursor = (volatile uint8_t *)memory;
    while (length-- != 0u) {
        *cursor++ = 0u;
    }
}

static void expand_key(const uint8_t key[16], uint32_t round_keys[32]) {
    uint32_t state[36];
    uint32_t round;
    state[0] = read_u32_be(&key[0]) ^ fk[0];
    state[1] = read_u32_be(&key[4]) ^ fk[1];
    state[2] = read_u32_be(&key[8]) ^ fk[2];
    state[3] = read_u32_be(&key[12]) ^ fk[3];
    for (round = 0u; round < 32u; ++round) {
        state[round + 4u] = state[round] ^ key_transform(
            state[round + 1u] ^ state[round + 2u] ^ state[round + 3u] ^ ck[round]);
        round_keys[round] = state[round + 4u];
    }
    zero_memory(state, sizeof(state));
}

static void software_crypt_block(const uint8_t input[16], uint8_t output[16],
                                 const uint32_t round_keys[32], int decrypt) {
    uint32_t state[36];
    uint32_t round;
    state[0] = read_u32_be(&input[0]);
    state[1] = read_u32_be(&input[4]);
    state[2] = read_u32_be(&input[8]);
    state[3] = read_u32_be(&input[12]);
    for (round = 0u; round < 32u; ++round) {
        state[round + 4u] = state[round] ^ round_transform(
            state[round + 1u] ^ state[round + 2u] ^ state[round + 3u] ^
            round_keys[decrypt != 0 ? 31u - round : round]);
    }
    write_u32_be(&output[0], state[35]);
    write_u32_be(&output[4], state[34]);
    write_u32_be(&output[8], state[33]);
    write_u32_be(&output[12], state[32]);
    zero_memory(state, sizeof(state));
}

static uint8_t select_backend(void) {
#if defined(TCSEC_HAVE_ARMV7_NEON_ASM)
#if defined(TCSEC_TEST_ARMV7_CAPABILITY)
    extern int tcsec_test_armv7_neon_available(void);
    if (tcsec_test_armv7_neon_available() != 0) return TCSEC_SM4_BACKEND_ARMV7_NEON;
#elif defined(__linux__)
    if ((getauxval(AT_HWCAP) & HWCAP_NEON) != 0UL) return TCSEC_SM4_BACKEND_ARMV7_NEON;
#elif defined(__ARM_NEON) || defined(__ARM_NEON__)
    return TCSEC_SM4_BACKEND_ARMV7_NEON;
#endif
#endif
    return TCSEC_SM4_BACKEND_SOFTWARE;
}

static int armv7_neon_selected(const tcsec_sm4_key_t *context) {
    return context->backend == TCSEC_SM4_BACKEND_ARMV7_NEON &&
           context->backend_inverse == (uint8_t)~TCSEC_SM4_BACKEND_ARMV7_NEON;
}

int tcsec_sm4_key_init(tcsec_sm4_key_t *context, const uint8_t key[16]) {
    if (context == NULL || key == NULL) return -1;
    expand_key(key, context->round_keys);
    context->backend = select_backend();
    context->backend_inverse = (uint8_t)~context->backend;
    return 0;
}

void tcsec_sm4_key_clear(tcsec_sm4_key_t *context) {
    if (context != NULL) zero_memory(context, sizeof(*context));
}

void tcsec_sm4_encrypt_with_key(const tcsec_sm4_key_t *context,
                                const uint8_t input[16], uint8_t output[16]) {
#if defined(TCSEC_HAVE_ARMV7_NEON_ASM)
    if (armv7_neon_selected(context)) {
        tcsec_sm4_armv7_neon_encrypt(input, output, context->round_keys);
        return;
    }
#endif
    software_crypt_block(input, output, context->round_keys, 0);
}

void tcsec_sm4_decrypt_with_key(const tcsec_sm4_key_t *context,
                                const uint8_t input[16], uint8_t output[16]) {
#if defined(TCSEC_HAVE_ARMV7_NEON_ASM)
    if (armv7_neon_selected(context)) {
        tcsec_sm4_armv7_neon_decrypt(input, output, context->round_keys);
        return;
    }
#endif
    software_crypt_block(input, output, context->round_keys, 1);
}

int tcsec_sm4_encrypt_block(const uint8_t key[16],
                            const uint8_t input[16],
                            uint8_t output[16]) {
    tcsec_sm4_key_t context;
    if (key == NULL || input == NULL || output == NULL) {
        return -1;
    }
    if (tcsec_sm4_key_init(&context, key) != 0) return -1;
    tcsec_sm4_encrypt_with_key(&context, input, output);
    tcsec_sm4_key_clear(&context);
    return 0;
}

const char *tcsec_sm4_backend_name(const tcsec_sm4_key_t *context) {
    if (context != NULL && armv7_neon_selected(context)) return "armv7-neon";
    return "software";
}

uint8_t tcsec_sm4_backend_id(const tcsec_sm4_key_t *context) {
    if (context == NULL || (context->backend_inverse ^ context->backend) != UINT8_MAX)
        return UINT8_MAX;
    return context->backend;
}

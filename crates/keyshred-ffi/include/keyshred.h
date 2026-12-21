/*
 * keyshred.h: C interface to KeyShred (encryption format v1).
 * Copyright 2026 DataToGo Limited. Licensed under the Apache License, Version 2.0.
 *
 * Link against libkeyshred.a (built from crates/keyshred-ffi). All functions
 * return a KS_* status code. The caller owns every buffer. Strings are passed as (pointer, length) and
 * need not be NUL-terminated.
 */
#ifndef KEYSHRED_H
#define KEYSHRED_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KS_DEK_LEN 32
#define KS_KEY_ID_LEN 16

#define KS_OK 0
#define KS_ERR_INVALID_ARGUMENT 1
#define KS_ERR_BUFFER_TOO_SMALL 2   /* *out_len holds the size needed */
#define KS_ERR_TOO_SHORT 3
#define KS_ERR_UNSUPPORTED_VERSION 4
#define KS_ERR_UNSUPPORTED_MODE 5
#define KS_ERR_AUTHENTICATION_FAILED 6
#define KS_ERR_RNG 7
#define KS_ERR_INTERNAL 99

/* Library version, e.g. "0.0.1". */
const char *ks_version(void);

/* Ciphertext length for a plaintext of plaintext_len bytes. */
size_t ks_ciphertext_len(size_t plaintext_len);

/* Encrypt one value in randomised mode. dek: 32 bytes, key_id: 16 bytes. */
int32_t ks_encrypt(const uint8_t *dek, const uint8_t *key_id,
                   const uint8_t *table, size_t table_len,
                   const uint8_t *column, size_t column_len,
                   const uint8_t *subject_id, size_t subject_id_len,
                   const uint8_t *plaintext, size_t plaintext_len,
                   uint8_t *out, size_t out_cap, size_t *out_len);

/* Decrypt one value. Fails with KS_ERR_AUTHENTICATION_FAILED if the key,
 * the context (table, column, subject) or any byte is wrong. */
int32_t ks_decrypt(const uint8_t *dek,
                   const uint8_t *table, size_t table_len,
                   const uint8_t *column, size_t column_len,
                   const uint8_t *subject_id, size_t subject_id_len,
                   const uint8_t *ciphertext, size_t ciphertext_len,
                   uint8_t *out, size_t out_cap, size_t *out_len);

/* Copy the 16-byte key id of a ciphertext into out, without decrypting. */
int32_t ks_key_id(const uint8_t *ciphertext, size_t ciphertext_len, uint8_t *out);

#ifdef __cplusplus
}
#endif

#endif /* KEYSHRED_H */

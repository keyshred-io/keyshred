/*
 * Copyright 2026 DataToGo Limited
 * SPDX-License-Identifier: Apache-2.0
 *
 * Smoke test: link libkeyshred.a from C and round-trip one value.
 * Run by scripts/ffi-smoke.sh and in CI.
 */
#include <stdio.h>
#include <string.h>
#include "keyshred.h"

int main(void) {
    uint8_t dek[KS_DEK_LEN], key_id[KS_KEY_ID_LEN], got_id[KS_KEY_ID_LEN];
    memset(dek, 9, sizeof dek);   /* fixed test key, never a real key */
    memset(key_id, 3, sizeof key_id);
    const char *table = "customers", *column = "email", *subject = "4711";
    const char *plaintext = "ada@example.com";
    size_t pt_len = strlen(plaintext);

    uint8_t ct[256], back[256];
    size_t ct_len = 0, back_len = 0;
    if (ks_ciphertext_len(pt_len) > sizeof ct) return 1;

    int32_t rc = ks_encrypt(dek, key_id,
                            (const uint8_t *)table, strlen(table),
                            (const uint8_t *)column, strlen(column),
                            (const uint8_t *)subject, strlen(subject),
                            (const uint8_t *)plaintext, pt_len,
                            ct, sizeof ct, &ct_len);
    if (rc != KS_OK || ct_len != ks_ciphertext_len(pt_len)) {
        fprintf(stderr, "ks_encrypt failed: %d\n", rc);
        return 1;
    }
    rc = ks_decrypt(dek,
                    (const uint8_t *)table, strlen(table),
                    (const uint8_t *)column, strlen(column),
                    (const uint8_t *)subject, strlen(subject),
                    ct, ct_len, back, sizeof back, &back_len);
    if (rc != KS_OK || back_len != pt_len || memcmp(back, plaintext, pt_len) != 0) {
        fprintf(stderr, "ks_decrypt failed: %d\n", rc);
        return 1;
    }
    /* A different subject must fail to decrypt. */
    rc = ks_decrypt(dek,
                    (const uint8_t *)table, strlen(table),
                    (const uint8_t *)column, strlen(column),
                    (const uint8_t *)"4712", 4,
                    ct, ct_len, back, sizeof back, &back_len);
    if (rc != KS_ERR_AUTHENTICATION_FAILED) {
        fprintf(stderr, "wrong subject was not rejected: %d\n", rc);
        return 1;
    }
    if (ks_key_id(ct, ct_len, got_id) != KS_OK || memcmp(got_id, key_id, sizeof key_id) != 0) {
        fprintf(stderr, "ks_key_id failed\n");
        return 1;
    }
    printf("libkeyshred %s: C smoke test passed\n", ks_version());
    return 0;
}

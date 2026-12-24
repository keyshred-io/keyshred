/*
 * Copyright 2026 DataToGo Limited
 * SPDX-License-Identifier: Apache-2.0
 *
 * Smoke test: link libkeyshred.a from C and round-trip one value. Then, in
 * the empty folder given as the only argument, with the development KMS:
 * initialise a key store and audit log, open them as an existing
 * deployment, place, list and release a legal hold on several subjects,
 * and verify and export the audit log.
 * Run by scripts/ffi-smoke.sh and in CI.
 */
#include <stdio.h>
#include <string.h>
#include "keyshred.h"

#define N_SUBJECTS 3

static ks_bytes text_bytes(const char *s) {
    ks_bytes b = {(const uint8_t *)s, strlen(s)};
    return b;
}

/* Place (place != 0) or release hold L-17 on n subjects; check the return
 * code and every outcome. Returns 0 if all match. */
static int bulk(const ks_client *client, int place, const char *const *subjects,
                size_t n, const char *reason, int32_t want_rc, const int32_t *want) {
    ks_bytes ids[N_SUBJECTS + 1];
    int32_t outcomes[N_SUBJECTS + 1];
    const char *hold_id = "L-17";
    size_t i;
    int32_t rc;
    if (n > N_SUBJECTS + 1) return 1;
    for (i = 0; i < n; i++) {
        ids[i] = text_bytes(subjects[i]);
        outcomes[i] = -1;
    }
    rc = (place ? ks_legal_hold_place_many : ks_legal_hold_release_many)(
        client, ids, n,
        (const uint8_t *)hold_id, strlen(hold_id),
        (const uint8_t *)reason, strlen(reason),
        outcomes);
    if (rc != want_rc) {
        fprintf(stderr, "bulk %s: got %d, want %d (%s)\n",
                place ? "place" : "release", rc, want_rc, ks_last_error());
        return 1;
    }
    for (i = 0; i < n; i++) {
        if (outcomes[i] != want[i]) {
            fprintf(stderr, "bulk %s: subject %zu outcome %d, want %d\n",
                    place ? "place" : "release", i, outcomes[i], want[i]);
            return 1;
        }
    }
    return 0;
}

static int32_t forget(const ks_client *client, const char *subject) {
    char *certificate = NULL;
    const char *reason = "erasure request";
    int32_t rc = ks_forget(client, (const uint8_t *)subject, strlen(subject),
                           (const uint8_t *)reason, strlen(reason), &certificate);
    ks_string_free(certificate);
    return rc;
}

/* Returns 1 if the subject's hold list JSON contains needle. */
static int holds_contain(const ks_client *client, const char *subject, const char *needle) {
    char *holds = NULL;
    int found;
    if (ks_legal_holds(client, (const uint8_t *)subject, strlen(subject), &holds) != KS_OK) {
        fprintf(stderr, "ks_legal_holds failed: %s\n", ks_last_error());
        return -1;
    }
    found = strstr(holds, needle) != NULL;
    ks_string_free(holds);
    return found;
}

/* Verify the audit log of the local store in dir and check that its export
 * records the bulk runs. Needs no client: read access to the log only. */
static int audit(const char *dir) {
    char url[4096], *summary = NULL, *entries = NULL, *checked = NULL;
    int failed = 1;
    if (snprintf(url, sizeof url, "file://%s/audit", dir) >= (int)sizeof url) return 1;
    if (ks_audit_verify(url, &summary) != KS_OK || strstr(summary, "\"entries\":") == NULL) {
        fprintf(stderr, "ks_audit_verify failed: %s\n", ks_last_error());
        goto done;
    }
    if (ks_audit_export(url, 0, 1, &entries, &checked) != KS_OK || checked == NULL) {
        fprintf(stderr, "ks_audit_export failed: %s\n", ks_last_error());
        goto done;
    }
    if (strstr(entries, "bulk_done") == NULL || strstr(entries, "\"4712\"") != NULL) {
        fprintf(stderr, "audit export lacks bulk entries or holds a subject id\n");
        goto done;
    }
    failed = 0;
done:
    ks_string_free(summary);
    ks_string_free(entries);
    ks_string_free(checked);
    return failed;
}

/* A minimal C Data Interface producer: an empty int64 column, not a struct,
 * so ks_decrypt_from_metadata must refuse it, and must still release it. */
static int released_schema, released_array;
static void release_schema(struct ArrowSchema *s) { released_schema++; s->release = NULL; }
static void release_array(struct ArrowArray *a) { released_array++; a->release = NULL; }

static int arrow_input_is_moved(const ks_client *client) {
    const void *buffers[2] = {NULL, NULL};
    struct ArrowSchema schema = {"l", "x", NULL, 0, 0, NULL, NULL, release_schema, NULL};
    struct ArrowArray array = {0, 0, 0, 2, 0, buffers, NULL, NULL, release_array, NULL};
    struct ArrowSchema out_schema;
    struct ArrowArray out_array;
    const char *purpose = "smoke";
    int32_t rc = ks_decrypt_from_metadata(client, &array, &schema,
                                          (const uint8_t *)purpose, strlen(purpose),
                                          &out_array, &out_schema, NULL, 0);
    if (rc != KS_ERR_INVALID_ARGUMENT || schema.release != NULL || array.release != NULL ||
        released_schema != 1 || released_array != 1) {
        fprintf(stderr, "ks_decrypt_from_metadata: rc %d, released %d/%d\n",
                rc, released_schema, released_array);
        return 1;
    }
    return 0;
}

static int bulk_holds(const char *dir) {
    ks_client *client = NULL;
    const char *subjects[N_SUBJECTS] = {"4711", "4712", "4713"};
    const char *overlap[2] = {"4711", "4714"};
    const char *all[N_SUBJECTS + 1] = {"4711", "4712", "4713", "4714"};
    const int32_t changed[N_SUBJECTS + 1] = {KS_HOLD_CHANGED, KS_HOLD_CHANGED,
                                             KS_HOLD_CHANGED, KS_HOLD_CHANGED};
    const int32_t unchanged[N_SUBJECTS] = {KS_HOLD_UNCHANGED, KS_HOLD_UNCHANGED,
                                           KS_HOLD_UNCHANGED};
    const int32_t conflict[2] = {KS_HOLD_CONFLICT, KS_HOLD_CHANGED};
    int failed = 1;

    char keys[4096], audit_url[4096], kms[4096];
    ks_client_config config;
    ks_init_report report;

    /* Development KMS and local folders, in the layout ks_client_open_local
     * uses, so audit() below finds the log. */
    if (snprintf(keys, sizeof keys, "file://%s/store", dir) >= (int)sizeof keys ||
        snprintf(audit_url, sizeof audit_url, "file://%s/audit", dir) >= (int)sizeof audit_url ||
        snprintf(kms, sizeof kms, "dev://%s/dev-master.key", dir) >= (int)sizeof kms)
        return 1;
    config.key_store = keys;
    config.audit = audit_url;
    config.kms = kms;
    config.actor = "c-smoke";
    config.cache_ttl_seconds = -1;
    config.allow_unverified_versioning = 0;

    /* Nothing exists yet: open_existing must refuse, init creates both. */
    if (ks_client_open_existing(&config, &client) == KS_OK) {
        fprintf(stderr, "ks_client_open_existing opened a store that does not exist\n");
        ks_client_free(client);
        return 1;
    }
    if (ks_client_init(&config, NULL, &report) != KS_OK ||
        report.key_store_created != 1 || report.audit_created != 1 || report.shard_count == 0) {
        fprintf(stderr, "ks_client_init failed: %s\n", ks_last_error());
        return 1;
    }
    if (ks_client_init(&config, NULL, &report) != KS_OK ||
        report.key_store_created != 0 || report.audit_created != 0) {
        fprintf(stderr, "second ks_client_init was not a no-op: %s\n", ks_last_error());
        return 1;
    }
    if (ks_client_open_existing(&config, &client) != KS_OK) {
        fprintf(stderr, "ks_client_open_existing failed: %s\n", ks_last_error());
        return 1;
    }
    if (arrow_input_is_moved(client)) goto done;
    if (bulk(client, 1, subjects, N_SUBJECTS, "litigation", KS_OK, changed)) goto done;
    /* The same call again changes nothing. */
    if (bulk(client, 1, subjects, N_SUBJECTS, "litigation", KS_OK, unchanged)) goto done;
    if (forget(client, "4712") != KS_ERR_LEGAL_HOLD) {
        fprintf(stderr, "forget of a held subject was not refused\n");
        goto done;
    }
    if (holds_contain(client, "4712", "\"hold_id\":\"L-17\"") != 1) {
        fprintf(stderr, "ks_legal_holds does not list L-17\n");
        goto done;
    }
    /* Another reason conflicts on 4711; 4714 is placed anyway. */
    if (bulk(client, 1, overlap, 2, "other matter", KS_ERR_PARTIAL, conflict)) goto done;
    if (bulk(client, 0, all, N_SUBJECTS + 1, "settled", KS_OK, changed)) goto done;
    if (holds_contain(client, "4712", "L-17") != 0) {
        fprintf(stderr, "ks_legal_holds still lists a released hold\n");
        goto done;
    }
    if (forget(client, "4712") != KS_OK) {
        fprintf(stderr, "forget after release failed: %s\n", ks_last_error());
        goto done;
    }
    failed = 0;
done:
    ks_client_free(client);
    return failed;
}

int main(int argc, char **argv) {
    /* The folder becomes a file:// URL, which needs an absolute path. */
    if (argc != 2 || argv[1][0] != '/') {
        fprintf(stderr, "usage: %s ABSOLUTE_EMPTY_DIR\n", argv[0]);
        return 2;
    }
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
    if (bulk_holds(argv[1]) != 0 || audit(argv[1]) != 0) return 1;
    printf("libkeyshred %s: C smoke test passed\n", ks_version());
    return 0;
}

/*
 * keyshred.h: C interface to KeyShred (encryption format v1 and the SDK).
 * Copyright 2026 DataToGo Limited. Licensed under the Apache License, Version 2.0.
 *
 * Link against libkeyshred.a (built from crates/keyshred-ffi). Functions
 * return a KS_* status code. The format functions write into buffers the
 * caller owns; SDK results (ks_result, certificates) are owned by the library
 * and freed with the matching *_free function. Strings are passed as
 * (pointer, length) and need not be NUL-terminated, except in
 * ks_client_config, ks_client_open_local and the audit locations.
 */
#ifndef KEYSHRED_H
#define KEYSHRED_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The Arrow C Data Interface, as defined by the Arrow specification
 * (https://arrow.apache.org/docs/format/CDataInterface.html). The guard
 * lets this header coexist with Arrow's, DuckDB's or nanoarrow's copy. */
#ifndef ARROW_C_DATA_INTERFACE
#define ARROW_C_DATA_INTERFACE

#define ARROW_FLAG_DICTIONARY_ORDERED 1
#define ARROW_FLAG_NULLABLE 2
#define ARROW_FLAG_MAP_KEYS_SORTED 4

struct ArrowSchema {
    const char *format;
    const char *name;
    const char *metadata;
    int64_t flags;
    int64_t n_children;
    struct ArrowSchema **children;
    struct ArrowSchema *dictionary;
    void (*release)(struct ArrowSchema *);
    void *private_data;
};

struct ArrowArray {
    int64_t length;
    int64_t null_count;
    int64_t offset;
    int64_t n_buffers;
    int64_t n_children;
    const void **buffers;
    struct ArrowArray **children;
    struct ArrowArray *dictionary;
    void (*release)(struct ArrowArray *);
    void *private_data;
};

#endif /* ARROW_C_DATA_INTERFACE */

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
#define KS_ERR_LEGAL_HOLD 8         /* the subject is on legal hold */
#define KS_ERR_CONFIG 9             /* invalid configuration, table or column */
#define KS_ERR_KEY_ACCESS 10        /* key store, KMS or audit log failed (or no permission) */
#define KS_ERR_PARTIAL 11           /* bulk hold: some subjects conflict or failed, the rest succeeded */
#define KS_ERR_INTERNAL 99

/* Library version, e.g. "0.1.0". */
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

/* ------------------------------------------------------------------------
 * SDK: client handle, batch encrypt and decrypt, forget, legal holds.
 *
 * Calls block until done (each client owns its own async runtime) and must
 * not be made from inside a Tokio runtime. A client is thread-safe: many
 * threads may use one handle at once. After a failure, ks_last_error()
 * describes it; messages never contain plaintext, keys or subject ids.
 * ---------------------------------------------------------------------- */

typedef struct KsClient ks_client;
typedef struct KsResult ks_result;

typedef struct {
    const char *key_store;   /* s3://, gs://, az://, file:///abs, memory:// */
    const char *audit;       /* must differ from key_store */
    const char *kms;         /* aws-kms://<arn>, dev:///abs (development only) */
    const char *actor;       /* recorded in every audit entry */
    int64_t cache_ttl_seconds;            /* < 0: default (60 s) */
    int32_t allow_unverified_versioning;  /* non-zero: accept GCS */
} ks_client_config;           /* strings are NUL-terminated */

typedef struct {
    const uint8_t *data;
    size_t len;
} ks_bytes;

/* Message of the last failed call on this thread ("" if none). Valid until
 * the next KeyShred call on the same thread. */
const char *ks_last_error(void);

/* Open a client from URLs, creating the key store and audit log if they do
 * not exist. Free with ks_client_free. For forget and other operations on
 * an existing deployment, prefer ks_client_open_existing. */
int32_t ks_client_open(const ks_client_config *config, ks_client **out);

/* Open a client whose key store and audit log must already exist. Nothing
 * is created, not even a development key file, so a mistyped location fails
 * (KS_ERR_CONFIG for a missing development key, KS_ERR_KEY_ACCESS for a
 * missing store) instead of starting an empty store, where ks_forget would
 * certify that no key was found. Free with ks_client_free. */
int32_t ks_client_open_existing(const ks_client_config *config, ks_client **out);

typedef struct {
    int32_t key_store_created;   /* 1: created now, 0: already existed */
    int32_t audit_created;       /* 1: created now, 0: already existed */
    uint32_t shard_count;        /* fixed when the key store was created */
} ks_init_report;

/* Create the key store and audit log where they do not exist and check the
 * storage (key-store versioning must be off, also for an existing store)
 * and the KMS, as `keyshred init` does. Safe to run again. report, if not
 * NULL, receives what was found; out, if not NULL, receives a client to
 * free with ks_client_free (pass NULL to only initialise). */
int32_t ks_client_init(const ks_client_config *config, ks_client **out,
                       ks_init_report *report);

/* Open a local development client in dir (key store, audit log and an
 * unencrypted development master key). Development only. */
int32_t ks_client_open_local(const char *dir, const char *actor, ks_client **out);

/* Close a client. NULL is ignored. No other thread may be using it. */
void ks_client_free(ks_client *client);

/* Encrypt n values of one column, fetching or creating every subject's key
 * in one call. subjects[i]: row i's subject id (UTF-8 text, decimal digits
 * for integers, or raw bytes). No NULLs: skip those rows before calling. */
int32_t ks_encrypt_batch(const ks_client *client,
                         const uint8_t *table, size_t table_len,
                         const uint8_t *column, size_t column_len,
                         const ks_bytes *subjects, const ks_bytes *values,
                         size_t n, ks_result **out);

/* Decrypt n ciphertexts of one column. purpose (non-empty) goes to the audit
 * log. Rows of forgotten subjects are flagged erased (empty value), not an
 * error. A moved or altered value fails the call with
 * KS_ERR_AUTHENTICATION_FAILED. */
int32_t ks_decrypt_batch(const ks_client *client,
                         const uint8_t *table, size_t table_len,
                         const uint8_t *column, size_t column_len,
                         const uint8_t *purpose, size_t purpose_len,
                         const ks_bytes *subjects, const ks_bytes *ciphertexts,
                         size_t n, ks_result **out);

/* Decrypt a whole record batch written by encrypt (from Rust, Python or
 * C), using the table name and subject column in its schema metadata
 * (keyshred.table, keyshred.subject), so no policy is needed. The batch
 * crosses as an Arrow C Data Interface struct array: the form DuckDB,
 * pyarrow and nanoarrow export a record batch in.
 *
 * *array and *schema are always moved in: after the call their release is
 * NULL, whether it succeeded or not; do not release them. On success
 * *out_array and *out_schema hold the decrypted batch (other metadata
 * kept; the keyshred.* metadata is removed once no column is encrypted);
 * release each with its release callback. Their previous contents
 * are overwritten, not released. Decrypted values are plaintext in those
 * buffers and are not overwritten on release.
 *
 * erased, if not NULL, needs erased_len = the number of rows and receives 1
 * where a protected value was present but its subject's key has been
 * destroyed (the value is now null), else 0. purpose (non-empty) goes to
 * the audit log. Columns without KeyShred metadata are returned unchanged;
 * a batch with no encrypted column uses no key. */
int32_t ks_decrypt_from_metadata(const ks_client *client,
                                 struct ArrowArray *array, struct ArrowSchema *schema,
                                 const uint8_t *purpose, size_t purpose_len,
                                 struct ArrowArray *out_array,
                                 struct ArrowSchema *out_schema,
                                 uint8_t *erased, size_t erased_len);

/* View a result without copying: value i is data[offsets[i] .. offsets[i+1]]
 * (offsets has n + 1 entries). erased has n flags (1 = erased) for decrypt
 * results and is NULL for encrypt results. Valid until ks_result_free. */
int32_t ks_result_view(const ks_result *result, const uint8_t **data,
                       const size_t **offsets, const uint8_t **erased, size_t *n);

/* Free a result, overwriting its values first. NULL is ignored. */
void ks_result_free(ks_result *result);

/* Forget a subject: check legal holds, destroy the key, write the audit
 * entry. *certificate receives the erasure certificate as JSON; free it with
 * ks_string_free. Fails with KS_ERR_LEGAL_HOLD while any hold is active. */
int32_t ks_forget(const ks_client *client,
                  const uint8_t *subject_id, size_t subject_id_len,
                  const uint8_t *reason, size_t reason_len,
                  char **certificate);

/* Free a string returned by the library. NULL is ignored. */
void ks_string_free(char *s);

/* Place or release legal hold hold_id (UTF-8, the legal matter's reference,
 * for example "L-17") on a subject. A subject can have several holds;
 * ks_forget fails while any remains, and each is released separately.
 * *changed is 0 if nothing changed. Placing an existing hold id with a
 * different reason fails with KS_ERR_LEGAL_HOLD. Hold ids and reasons are
 * logged in the clear: never put personal data in them. */
int32_t ks_legal_hold_place(const ks_client *client,
                            const uint8_t *subject_id, size_t subject_id_len,
                            const uint8_t *hold_id, size_t hold_id_len,
                            const uint8_t *reason, size_t reason_len,
                            int32_t *changed);
int32_t ks_legal_hold_release(const ks_client *client,
                              const uint8_t *subject_id, size_t subject_id_len,
                              const uint8_t *hold_id, size_t hold_id_len,
                              const uint8_t *reason, size_t reason_len,
                              int32_t *changed);

/* A subject's legal holds as JSON in *holds: an array sorted by hold id,
 * each element {"hold_id", "reason", "actor", "placed_at" (RFC 3339, UTC)};
 * "[]" if none. Free it with ks_string_free. Not recorded in the audit log;
 * the JSON never contains the subject id. */
int32_t ks_legal_holds(const ks_client *client,
                       const uint8_t *subject_id, size_t subject_id_len,
                       char **holds);

/* Describe the KeyShred columns recorded in a Parquet file's ARROW:schema
 * key-value entry (the base64 Arrow IPC schema that pyarrow and arrow-rs
 * write), for readers that do not decode it, such as DuckDB. On success
 * *info receives JSON, freed with ks_string_free:
 *   {"table": "customers", "subject": "customer_id",
 *    "columns": [{"name": "email", "original_type": "Utf8"}]}
 * table, subject and original_type are null when absent; columns is empty
 * when nothing is encrypted. Input that is not a base64 Arrow IPC schema,
 * an unsupported keyshred.encryption version or an unknown original type
 * gives KS_ERR_CONFIG. Uses no key and no client. */
int32_t ks_arrow_schema_info(const uint8_t *arrow_schema, size_t arrow_schema_len,
                             char **info);

/* ------------------------------------------------------------------------
 * Audit log: read access to the audit log only, no client, key store or KMS,
 * so an auditor can check it without any key access. location is a
 * NUL-terminated URL (s3://, gs://, az://, file:///abs). Each call starts
 * and stops its own runtime. Entries contain no subject ids, only
 * pseudonymous subject hashes.
 * ---------------------------------------------------------------------- */

/* Verify the audit log's hash chain. *summary receives JSON
 * {"entries", "head_hash", "head_at"}: record head_hash elsewhere to detect
 * a later truncation. Free it with ks_string_free. Fails with
 * KS_ERR_AUTHENTICATION_FAILED if any entry was altered, reordered or
 * removed, and KS_ERR_KEY_ACCESS if no audit log exists there. */
int32_t ks_audit_verify(const char *location, char **summary);

/* Export the audit log as JSON Lines in *entries: one entry per line, oldest
 * first, as stored (the lines `keyshred audit export` writes), only entries
 * with seq > after_seq (0 for all); "" if none. With verify non-zero the
 * hash chain is checked first and nothing is exported unless it is intact;
 * summary, if not NULL, receives the ks_audit_verify JSON. With verify 0
 * entries are returned as stored (to investigate a damaged log) and
 * *summary is set to NULL. Free both with ks_string_free. The whole export
 * is held in memory: use after_seq to export a large log in steps. */
int32_t ks_audit_export(const char *location, uint64_t after_seq, int32_t verify,
                        char **entries, char **summary);

/* Per-subject outcomes of the bulk legal-hold functions. */
#define KS_HOLD_CHANGED 0     /* placed, or released */
#define KS_HOLD_UNCHANGED 1   /* already had the hold, or did not have it */
#define KS_HOLD_CONFLICT 2    /* has this hold id with a different reason */
#define KS_HOLD_FAILED 3      /* storage failed for this subject: call again */

/* Place or release one legal hold id on n subjects, for example everyone a
 * legal matter covers. outcomes (n entries, caller-allocated) receives one
 * KS_HOLD_* value per subject, in order; up to 16 subjects are written at
 * once. Returns KS_OK if every subject succeeded, KS_ERR_PARTIAL if some
 * conflict or failed (ks_last_error has the counts and the first error).
 * Each subject succeeds or fails on its own and the calls are idempotent,
 * so calling again with the same arguments completes a partial run. Any
 * other return code means the call failed as a whole: outcomes is
 * unspecified and some subjects may have changed, so call again. The audit
 * log gets two entries per call (bulk_started, bulk_done with counts), not
 * one per subject. subject_ids and outcomes may be NULL when n is 0. */
int32_t ks_legal_hold_place_many(const ks_client *client,
                                 const ks_bytes *subject_ids, size_t n,
                                 const uint8_t *hold_id, size_t hold_id_len,
                                 const uint8_t *reason, size_t reason_len,
                                 int32_t *outcomes);
int32_t ks_legal_hold_release_many(const ks_client *client,
                                   const ks_bytes *subject_ids, size_t n,
                                   const uint8_t *hold_id, size_t hold_id_len,
                                   const uint8_t *reason, size_t reason_len,
                                   int32_t *outcomes);

#ifdef __cplusplus
}
#endif

#endif /* KEYSHRED_H */

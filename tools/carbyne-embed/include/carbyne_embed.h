#ifndef CARBYNE_EMBED_H
#define CARBYNE_EMBED_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns 1 if carbyne_embed_attach() has succeeded in this process, 0 otherwise. */
int32_t carbyne_embed_is_attached(void);

/*
 * Verifies that constructing an OsReactor before carbyne_embed_attach() fails with
 * RuntimeError::NotInitialized. Returns 0 when the guard fires as expected.
 */
int32_t carbyne_embed_probe_uninit_reactor(void);

/*
 * Idempotently initializes carbyne for embedded (hosted) use: caches page size and CPU features
 * and runs the O_RESOLVE_BENEATH confinement self-test inside the container temp directory.
 * Returns 0 on success, negative on error.
 */
int32_t carbyne_embed_attach(void);

/*
 * Queries the OS process dirty-memory budget (jetsam limit on iOS).
 * Returns 1 and writes *out_bytes on iOS, 0 when unsupported (macOS/Linux), or -1 on invalid args.
 */
int32_t carbyne_embed_mem_budget(size_t *out_bytes);

/*
 * Copies the OS container temp directory path (without trailing NUL) into buf[..cap].
 * Returns byte length (>= 0) on success, or -1 on error / insufficient capacity.
 */
ptrdiff_t carbyne_embed_temp_dir(uint8_t *buf, size_t cap);

/*
 * Copies the OS container cache directory path (without trailing NUL) into buf[..cap].
 * Returns byte length (>= 0) on success, or -1 on error / insufficient capacity.
 */
ptrdiff_t carbyne_embed_cache_dir(uint8_t *buf, size_t cap);

/*
 * Runs a 2-shard embedded smoke workload (async TLS 1.3 HTTPS/H2 loopback on shard 0 and
 * durable F_FULLFSYNC WAL write + replay on shard 1) and verifies io_pool conservation.
 * Returns 0 on success, or a positive step code on failure.
 */
int32_t carbyne_embed_run_hosted_smoke(void);

#ifdef __cplusplus
}
#endif

#endif /* CARBYNE_EMBED_H */

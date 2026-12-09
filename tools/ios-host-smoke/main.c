#include "carbyne_embed.h"

#include <TargetConditionals.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

static void write_msg(int fd, const char *s) {
    size_t n = 0;
    while (s[n] != '\0') {
        n++;
    }
    ssize_t unused = write(fd, s, n);
    (void)unused;
}

static int fail(int code, const char *msg) {
    write_msg(2, "ios_host_smoke FAIL: ");
    write_msg(2, msg);
    write_msg(2, "\n");
    return code;
}

int main(void) {
    /* 1. Before attach(), embedded runtime must refuse reactor construction. */
    if (carbyne_embed_is_attached() != 0) {
        return fail(1, "already attached before carbyne_embed_attach()");
    }
    if (carbyne_embed_probe_uninit_reactor() != 0) {
        return fail(2, "OsReactor did not fail with NotInitialized before attach()");
    }

    /* 2. Idempotent attach() initialization (page size, CpuFeatures, O_RESOLVE_BENEATH). */
    if (carbyne_embed_attach() != 0) {
        return fail(3, "carbyne_embed_attach() #1 failed");
    }
    if (carbyne_embed_attach() != 0) {
        return fail(4, "carbyne_embed_attach() #2 (idempotency) failed");
    }
    if (carbyne_embed_is_attached() != 1) {
        return fail(5, "carbyne_embed_is_attached() != 1 after attach()");
    }

    /* 3. Query jetsam memory budget (Some on iOS, None on macOS). */
    size_t budget = 0;
    int32_t budget_rc = carbyne_embed_mem_budget(&budget);
#if TARGET_OS_IPHONE
    if (budget_rc != 1) {
        return fail(6, "carbyne_embed_mem_budget() expected 1 on iOS");
    }
#else
    if (budget_rc != 0) {
        return fail(6, "carbyne_embed_mem_budget() expected 0 on macOS");
    }
#endif

    /* 4. Query container temp_dir and cache_dir (zero-heap caller buffers). */
    uint8_t path_buf[512];
    ptrdiff_t tlen = carbyne_embed_temp_dir(path_buf, sizeof(path_buf));
    if (tlen <= 0) {
        return fail(7, "carbyne_embed_temp_dir() failed");
    }
    ptrdiff_t clen = carbyne_embed_cache_dir(path_buf, sizeof(path_buf));
    if (clen <= 0) {
        return fail(8, "carbyne_embed_cache_dir() failed");
    }

    /* 5. Record lowest-free-fd watermark, run 2-shard HTTPS + WAL workload, verify zero leaks. */
    int fd_before = dup(0);
    if (fd_before < 0) {
        return fail(9, "dup(0) before workload failed");
    }
    close(fd_before);

    int32_t smoke_rc = carbyne_embed_run_hosted_smoke();
    if (smoke_rc != 0) {
        return fail(10 + smoke_rc, "carbyne_embed_run_hosted_smoke() failed");
    }

    int fd_after = dup(0);
    if (fd_after < 0) {
        return fail(98, "dup(0) after workload failed");
    }
    close(fd_after);

    if (fd_after != fd_before) {
        return fail(99, "file descriptor leak detected (dup(0) watermark moved)");
    }

    write_msg(1, "ios_host_smoke ok\n");
    return 0;
}

/*
 * 密径双进程接管演练的自建工作进程。
 *
 * 每个进程由编排器通过 stdin 命令驱动，真实执行已授权的 provider 共享库中的
 * provider_digest，并把 /proc/self/maps 中真实的可执行映射与探针地址写入
 * 指定的标记文件（每行一条 CIPHER-MARKERS 记录，不含文件头与 COMPLETE）。
 * stdout 只用于返回 OK 协议应答，标记证据全部走标记文件，避免两路输出竞态。
 *
 * 命令（空格分隔）：
 *   OPEN
 *   CLOSE
 *   WARM <alias> <phase> <episode> <mapid>
 *   SERVE <request> <phase> <episode> <alias> <mapid> [loss]
 *   BEGIN <request> <phase> <episode> <alias> <mapid>
 *   CALL-PENDING
 *   END-PENDING
 *   HANDOFF <request> <phase> <fromEpisode> <toEpisode> <cause> <fromProcess> <toProcess>
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static const unsigned char MESSAGE[] = "cipher route dual fixture";

static FILE *markers;
static long tid;

typedef void (*observer)(void *);
typedef int (*provider)(observer, const unsigned char *, size_t);

static void stamp(char *out, size_t size) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        exit(2);
    }
    uint64_t ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
    snprintf(out, size, "%" PRIx64, ns);
}

static void marker(const char *kind, const char *format, ...) {
    char ns[32];
    stamp(ns, sizeof(ns));
    fprintf(markers, "%s\t%s\t%d", kind, ns, (int)getpid());
    if (format != NULL) {
        va_list args;
        va_start(args, format);
        fputc('\t', markers);
        vfprintf(markers, format, args);
        va_end(args);
    }
    fputc('\n', markers);
    fflush(markers);
}

static void observe(void *received) {
    marker("PROBE", "%ld\t%" PRIxPTR, tid, (uintptr_t)received);
}

static void register_code(void *entry, const char *alias, const char *map_id) {
    FILE *maps = fopen("/proc/self/maps", "r");
    if (maps == NULL) {
        exit(3);
    }
    char *line = NULL;
    size_t capacity = 0;
    int found = 0;
    while (getline(&line, &capacity, maps) > 0) {
        uintptr_t first, end, offset;
        char permissions[5];
        if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %4s %" SCNxPTR,
                   &first, &end, permissions, &offset) != 4) {
            continue;
        }
        if (permissions[2] == 'x' && (uintptr_t)entry >= first && (uintptr_t)entry < end) {
            marker("MAP", "%s\t%" PRIxPTR "\t%" PRIxPTR "\t%" PRIxPTR "\t%s",
                   map_id, first, end, offset, alias);
            found = 1;
            break;
        }
    }
    free(line);
    fclose(maps);
    if (!found) {
        exit(4);
    }
}

static void *open_provider(const char *alias) {
    char path[160];
    snprintf(path, sizeof(path), "./%s.so", alias);
    void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "dlopen %s: %s\n", path, dlerror());
        exit(5);
    }
    return handle;
}

static provider resolve_provider(void *handle) {
    void *entry = dlsym(handle, "provider_digest");
    if (entry == NULL) {
        exit(6);
    }
    return (provider)entry;
}

static void run_provider(const char *alias, const char *phase, const char *episode,
                         const char *request, const char *map_id, int lose_map) {
    void *handle = open_provider(alias);
    provider call = resolve_provider(handle);
    register_code((void *)call, alias, map_id);
    if (request != NULL) {
        marker("ENTER", "%ld\t%s\t%s\t%s", tid, phase, episode, request);
    } else {
        marker("ENTER", "%ld\t%s\t%s", tid, phase, episode);
    }
    if (lose_map) {
        marker("LOSS", "maps\t1");
    }
    if (call(observe, MESSAGE, sizeof(MESSAGE) - 1) < 0) {
        exit(7);
    }
    if (request != NULL) {
        marker("LEAVE", "%ld\t%s\t%s", tid, episode, request);
    } else {
        marker("LEAVE", "%ld\t%s", tid, episode);
    }
    if (dlclose(handle) != 0) {
        exit(8);
    }
    marker("UNMAP", "%s", map_id);
}

static void *pending_handle = NULL;
static provider pending_call = NULL;
static char pending_episode[128];
static char pending_request[128];
static char pending_map[128];

static void begin_pending(const char *request, const char *phase, const char *episode,
                          const char *alias, const char *map_id) {
    pending_handle = open_provider(alias);
    pending_call = resolve_provider(pending_handle);
    register_code((void *)pending_call, alias, map_id);
    marker("ENTER", "%ld\t%s\t%s\t%s", tid, phase, episode, request);
    snprintf(pending_episode, sizeof(pending_episode), "%s", episode);
    snprintf(pending_request, sizeof(pending_request), "%s", request);
    snprintf(pending_map, sizeof(pending_map), "%s", map_id);
}

static void call_pending(void) {
    if (pending_call == NULL || pending_call(observe, MESSAGE, sizeof(MESSAGE) - 1) < 0) {
        exit(7);
    }
}

static void end_pending(void) {
    marker("LEAVE", "%ld\t%s\t%s", tid, pending_episode, pending_request);
    if (dlclose(pending_handle) != 0) {
        exit(8);
    }
    marker("UNMAP", "%s", pending_map);
    pending_handle = NULL;
    pending_call = NULL;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: dual-worker <role> <markers-path>\n");
        return 1;
    }
    const char *role = argv[1];
    markers = fopen(argv[2], "a");
    if (markers == NULL) {
        perror("open markers");
        return 10;
    }
    tid = (long)syscall(SYS_gettid);

    char line[4096];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == '\0') {
            continue;
        }
        char *op = strtok(line, " \t");
        if (op == NULL) {
            continue;
        }
        if (strcmp(op, "OPEN") == 0) {
            marker("OPEN", "%s", role);
        } else if (strcmp(op, "CLOSE") == 0) {
            marker("EXIT", NULL);
        } else if (strcmp(op, "WARM") == 0) {
            char *alias = strtok(NULL, " \t");
            char *phase = strtok(NULL, " \t");
            char *episode = strtok(NULL, " \t");
            char *map_id = strtok(NULL, " \t");
            if (alias == NULL || phase == NULL || episode == NULL || map_id == NULL) {
                fprintf(stderr, "WARM arguments incomplete\n");
                return 2;
            }
            run_provider(alias, phase, episode, NULL, map_id, 0);
        } else if (strcmp(op, "SERVE") == 0) {
            char *request = strtok(NULL, " \t");
            char *phase = strtok(NULL, " \t");
            char *episode = strtok(NULL, " \t");
            char *alias = strtok(NULL, " \t");
            char *map_id = strtok(NULL, " \t");
            char *loss = strtok(NULL, " \t");
            if (request == NULL || phase == NULL || episode == NULL || alias == NULL || map_id == NULL) {
                fprintf(stderr, "SERVE arguments incomplete\n");
                return 2;
            }
            run_provider(alias, phase, episode, request, map_id, loss != NULL && strcmp(loss, "loss") == 0);
        } else if (strcmp(op, "BEGIN") == 0) {
            char *request = strtok(NULL, " \t");
            char *phase = strtok(NULL, " \t");
            char *episode = strtok(NULL, " \t");
            char *alias = strtok(NULL, " \t");
            char *map_id = strtok(NULL, " \t");
            if (request == NULL || phase == NULL || episode == NULL || alias == NULL || map_id == NULL) {
                fprintf(stderr, "BEGIN arguments incomplete\n");
                return 2;
            }
            begin_pending(request, phase, episode, alias, map_id);
        } else if (strcmp(op, "CALL-PENDING") == 0) {
            call_pending();
        } else if (strcmp(op, "END-PENDING") == 0) {
            end_pending();
        } else if (strcmp(op, "HANDOFF") == 0) {
            char *request = strtok(NULL, " \t");
            char *phase = strtok(NULL, " \t");
            char *from_episode = strtok(NULL, " \t");
            char *to_episode = strtok(NULL, " \t");
            char *cause = strtok(NULL, " \t");
            char *from_process = strtok(NULL, " \t");
            char *to_process = strtok(NULL, " \t");
            if (request == NULL || phase == NULL || from_episode == NULL || to_episode == NULL
                || cause == NULL || from_process == NULL || to_process == NULL) {
                fprintf(stderr, "HANDOFF arguments incomplete\n");
                return 2;
            }
            marker("HANDOFF", "%s\t%s\t%s\t%s\t%s\t%s\t%s",
                   request, phase, from_episode, to_episode, cause, from_process, to_process);
        } else {
            fprintf(stderr, "unknown command: %s\n", op);
            return 2;
        }
        if (printf("OK\n") < 0 || fflush(stdout) != 0) {
            fprintf(stderr, "protocol write failed\n");
            return 11;
        }
    }
    fclose(markers);
    return 0;
}

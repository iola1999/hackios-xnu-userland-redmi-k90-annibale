#!/usr/bin/env python3
"""Run Mesa's C draw/flush paths and C++ recorder against a fake batch and clock."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

MESA = Path(__file__).resolve().parents[4] / "hackios-xnu-kernel/out/ios26-resume/mesa-arm64e/mesa-26.2.5"
PATCH = Path(__file__).resolve().parents[1] / "rebase-26/0051-fd-draw-probes.patch"
FD = Path("src/gallium/drivers/freedreno")
PERF = Path("src/gallium/auxiliary/util/perf_draw.h")
SOURCES = [PERF, FD / "freedreno_batch.c", FD / "freedreno_draw.c", FD / "a6xx/fd6_draw.cc", FD / "ir3/ir3_cache.c"]

CLOCK = r'''
#pragma once
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct { uint32_t numer, denom; } mach_timebase_info_data_t;
uint64_t mach_absolute_time(void);
int mach_timebase_info(mach_timebase_info_data_t *base);
#ifdef __cplusplus
}
#endif
'''

C = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <mach/mach_time.h>
#include "perf_draw.h"

static uint64_t ticks, bases, reports, report_draws, report_checks, report_client;
static __thread unsigned clocks, ran, ring_checks, batches, cuts, refs, uploads, split;
static __thread bool blocked, fail_upload, fail_batch, flush_first, ring_full, nested;
static __thread unsigned check_us, hooks;
static __thread bool homogeneous;
static __thread uint64_t nano;

uint64_t mach_absolute_time(void) {
   return __atomic_add_fetch(&ticks, 1000, __ATOMIC_RELAXED);
}
int mach_timebase_info(mach_timebase_info_data_t *base) {
   __atomic_add_fetch(&bases, 1, __ATOMIC_RELAXED);
   *base = (mach_timebase_info_data_t){1, 1};
   return 0;
}
static uint64_t os_time_get_nano(void) {
   clocks++;
   return nano += (uint64_t)check_us * 1000;
}

struct pipe_framebuffer_state { int unused; };
struct pipe_draw_indirect_info { void *buffer; };
struct pipe_draw_start_count_bias { unsigned count; };
struct pipe_resource { int unused; };
struct pipe_draw_info {
   unsigned index_size;
   bool has_user_indices;
   union { struct pipe_resource *resource; const void *user; } index;
};
struct fd_batch {
   unsigned cost, num_draws, prim_strm_bits, draw_strm_bits;
   struct fd_batch *subpass;
   struct pipe_framebuffer_state framebuffer;
   bool flushed;
   void *draw;
};
struct fd_context {
   unsigned dirty, draw_cost, stats_users;
   struct { unsigned num_targets, offsets[1]; } streamout;
   struct fd_batch *batch;
   void (*draw_vbos)(struct fd_context *, const struct pipe_draw_info *, unsigned,
                     const struct pipe_draw_indirect_info *, const struct pipe_draw_start_count_bias *,
                     unsigned, unsigned);
};
struct pipe_context { struct fd_context *fd; };
static struct pipe_resource buffer;

#define unlikely(v) (v)
#define in_dt
#define FD_DBG(x) 0
#define DBG(...) ((void)pfb)
#define fd_context(p) ((p)->fd)
#define fd_render_condition_check(p) (!blocked)
#define fd_print_dirty_state(...) ((void)0)
#define update_draw_stats(...) ((void)0)
#define fd_batch_needs_flush(...) ((void)0)
#define fd_batch_reference(ptr, val) (*(ptr) = (val))
#define util_draw_indirect(...) assert(0)
#define util_draw_multi(...) (++split)
#define util_upload_index_buffer(p, i, d, r, o, a) upload(r, o, a)
#define fd_probe_check_size_flush(reason, batch) ((void)0)

static bool upload(struct pipe_resource **out, unsigned *offset, unsigned alignment) {
   uploads++;
   assert(alignment == 4);
   if (fail_upload) return false;
   *out = &buffer;
   refs++;
   *offset = 16;
   return true;
}
static void pipe_resource_reference(struct pipe_resource **ptr, void *value) {
   assert(!value && *ptr == &buffer && refs);
   refs--;
   *ptr = NULL;
}
static struct fd_batch *fd_context_batch_draw(struct fd_context *ctx) {
   batches++;
   return fail_batch ? NULL : ctx->batch;
}
static void batch_draw_tracking(struct fd_batch *b, const void *i, const void *ind) {
   if (flush_first) {
      b->flushed = true;
      fail_batch = true;
   }
}
static bool fd_ringbuffer_check_size(void *ring) {
   ring_checks++;
   return !ring_full;
}
static void fd_batch_flush(struct fd_batch *b) { cuts++; }

__BATCH__
__COUNTERS__
__VBO__
__CONFIG__

/* Check the exact totals before printf rounds the per-frame values. */
static void record(const char *format, const struct fd_perf_window *window) {
   if (strncmp(format, "perf flush %u", 13)) return;
   assert(window->frames == FD_PERF_WINDOW);
   if (homogeneous) assert(window->checks == 5 * window->draws);
   __atomic_add_fetch(&reports, 1, __ATOMIC_RELAXED);
   __atomic_add_fetch(&report_draws, window->draws, __ATOMIC_RELAXED);
   __atomic_add_fetch(&report_checks, window->checks, __ATOMIC_RELAXED);
   __atomic_add_fetch(&report_client, window->client, __ATOMIC_RELAXED);
}
#define printf(fmt, ...) (record(fmt, w), printf(fmt, __VA_ARGS__))
__WINDOW__
#undef printf
__SYNC__

void fd6_seg_mark_hook(const char *name);
struct hash_entry { void *data; };
#define key_hash(key) 1u
#define _mesa_hash_table_search_pre_hashed(cache, hash, key) ((void)(hash), (struct hash_entry *)NULL)
#define fd6_seg_mark_hook(name) (++hooks, fd6_seg_mark_hook(name))
void *lookup(void) {
   __LOOKUP_IR3__
   return NULL;
}
#undef fd6_seg_mark_hook
unsigned record_segments(bool nested);

static void emit(struct fd_context *ctx, const struct pipe_draw_info *info, unsigned id,
                 const struct pipe_draw_indirect_info *indirect,
                 const struct pipe_draw_start_count_bias *draws, unsigned count, unsigned offset) {
   if (info->index_size) {
      assert(!info->has_user_indices && info->index.resource == &buffer);
      assert(offset == (refs ? 16 : 0));
   }
   ran++;
   assert(record_segments(nested) == (fd_perf_on() ? 4u : 0u));
}
static void issue(const struct pipe_draw_info *info, unsigned count) {
   struct fd_batch subpass = {0}, batch = { .subpass = &subpass };
   struct fd_context context = { .batch = &batch, .draw_vbos = emit };
   struct pipe_context pipe = { &context };
   struct pipe_draw_start_count_bias draws[2] = {{1}, {1}};
   fd_draw_vbo(&pipe, info, 0, NULL, draws, count);
}
void child_draw(void) {
   assert(nested);
   nested = false;
   issue(&(struct pipe_draw_info){0}, 1);
}
static void check_entry(bool timed) {
   check_us = 5;
   struct pipe_draw_info info = {0};
   for (int i = 0; i < 10000; ++i) issue(&info, 1);
   assert(ran == 10000 && ring_checks == ran && batches == ran);
   assert(fd_perf_entry_calls == (timed ? ran : 0));
   assert(fd_perf_win.checks == (timed ? 5 * ran : 0));
   assert(clocks == (timed ? 2 * ran : 0));
   assert(fd_perf_driver.draws == (timed ? ran : 0));
   assert(fd_perf_progs == (timed ? ran : 0));
   assert(fd_perf_variants == (timed ? ran : 0));
   assert(fd_perf_cache_misses == (timed ? ran : 0));
   assert(hooks == (timed ? 2 * ran : 0));

   info.index_size = 2;
   info.index.resource = &buffer;
   issue(&info, 1);
   assert(ran == 10001 && !uploads && !refs);
   blocked = true;
   issue(&info, 1);
   blocked = false;
   assert(fd_perf_entry_cond == (unsigned)timed);
   info.has_user_indices = true;
   fail_upload = true;
   issue(&info, 1);
   assert(ran == 10001 && uploads == 1 && !refs);
   fail_upload = false;
   issue(&info, 2);
   assert(ran == 10001 && split == 1 && uploads == 1);
   issue(&info, 1);
   assert(ran == 10002 && uploads == 2 && !refs);
   fail_batch = true;
   issue(&info, 1);
   assert(ran == 10002 && uploads == 3 && !refs);
   fail_batch = false;
   flush_first = true;
   issue(&info, 1);
   assert(ran == 10002 && uploads == 4 && !refs && ring_checks == ran);
   fail_batch = flush_first = false;

   nested = true;
   issue(&(struct pipe_draw_info){0}, 1);
   assert(!fd_perf_current && ran == 10004 && ring_checks == ran);
   assert(fd_perf_driver.draws == (timed ? ran : 0));
   assert(fd_perf_entry_calls == (timed ? 10009u : 0));
   struct fd_batch b = { .num_draws = 100001 };
   fd_batch_check_size(&b);
   b.num_draws = 0;
   b.prim_strm_bits = 0xffffffffu;
   fd_batch_check_size(&b);
   b.prim_strm_bits = 0;
   ring_full = true;
   fd_batch_check_size(&b);
   assert(cuts == 3 && fd_perf_batch_cuts == (timed ? 3u : 0u));
}

static void draw_frame(void) {
   issue(&(struct pipe_draw_info){0}, 1);
   if (fd_perf_on()) {
      struct fd_perf_draw d = { .entry = fd_perf_us(), .wait = 7 };
      fd_perf_note_client(&d);
      fd_perf_close(&fd_perf_client);
   }
}
static void check_windows(void) {
   for (int i = 0; i < 401; ++i) {
      check_us = (i < 256 ? 5 : 3);
      draw_frame();
      fd_perf_close(&fd_perf_driver);
   }
   assert(reports == 3 && report_draws == 384 && report_checks == 128 * 13);
   assert(fd_perf_win.frames == 17 && fd_perf_win.draws == 17);
   assert(fd_perf_win.checks == 17 * 3 && fd_perf_win.max_check == 5);
   assert(report_client + fd_perf_win.client == 401 * 7);
}

struct totals { unsigned frames, draws; };
static void close_window(struct totals *t) {
   struct fd_perf_frame frame;
   if (fd_perf_window_add(&fd_perf_driver, &frame)) {
      assert(frame.draws);
      t->frames++;
      t->draws += frame.draws;
   }
}
static void *worker(void *arg) {
   homogeneous = true;
   check_us = 5;
   for (int i = 0; i < 256; ++i) {
      draw_frame();
      if (fd_perf_on()) {
         close_window(arg);
         uint64_t start = fd_perf_us();
         fd_perf_window_sync(start);
         fd_perf_window_pass(start);
         fd_perf_window_submit(start);
      } else {
         fd_perf_close(&fd_perf_driver);
      }
   }
   assert(!fd_perf_current && ring_checks == 256 && ran == 256);
   return NULL;
}
static void check_threads(bool timed) {
   pthread_t a, b;
   struct totals t[2] = {0};
   assert(!pthread_create(&a, NULL, worker, &t[0]));
   assert(!pthread_create(&b, NULL, worker, &t[1]));
   assert(!pthread_join(a, NULL) && !pthread_join(b, NULL));
   unsigned draws = timed ? 512 : 0;
   assert(t[0].draws + t[1].draws == draws);
   assert(t[0].frames + t[1].frames == reports * FD_PERF_WINDOW + fd_perf_win.frames);
   assert(report_draws + fd_perf_win.draws == draws);
   assert(report_checks + fd_perf_win.checks == draws * 5);
   assert(report_client + fd_perf_win.client == draws * 7);
   assert(fd_perf_entry_calls == draws && !fd_perf_driver.draws);
}
static void *producer(void *arg) {
   check_us = 5;
   draw_frame();
   draw_frame();
   return NULL;
}
static void check_transfer(void) {
   pthread_t a;
   assert(!pthread_create(&a, NULL, producer, NULL));
   assert(!pthread_join(a, NULL));
   struct totals t = {0};
   close_window(&t);
   close_window(&t);
   assert(t.frames == 1 && t.draws == 2);
   assert(fd_perf_win.frames == 1 && fd_perf_win.draws == 2);
   assert(fd_perf_win.checks == 10 && fd_perf_win.client == 14);
}
int main(int argc, char **argv) {
   assert(argc == 2);
   const char *flag = getenv("FD_PERF_DRAW");
   bool timed = flag && flag[0] == '1';
   if (!strcmp(argv[1], "entry")) check_entry(timed);
   else if (!strcmp(argv[1], "windows")) check_windows();
   else if (!strcmp(argv[1], "threads")) check_threads(timed);
   else if (!strcmp(argv[1], "transfer")) check_transfer();
   else assert(0);
   assert(fd_perf_on() == timed && bases == (unsigned)timed);
   assert(timed ? ticks > 0 : ticks == 0);
   return 0;
}
'''

CPP = r'''
#include <cassert>
#include <thread>
#include "perf_draw.h"

__SEGMENTS__
__STAMPS__
extern "C" void child_draw();
extern "C" void *lookup();
static thread_local bool crossing;

template<int PIPELINE>
static int get_program_state(int, int, struct fd_draw_seg_recorder *rec) {
   __PROGS__
   __VARIANTS__
   if (crossing) {
      auto *parent = fd_perf_current;
      std::thread peer([] { fd6_seg_mark_hook("foreign"); });
      peer.join();
      child_draw();
      assert(fd_perf_current == parent && fd_active_rec == rec);
   }
   assert(!lookup());
   return 41;
}
extern "C" unsigned record_segments(bool nested) {
   crossing = nested;
   int ctx = 0, info = 1;
   const int PIPELINE = 0;
   struct { int prog; } emit;
   static uint64_t fd_draw_vbos_calls;
   auto *prior = fd_active_rec;
   __INIT__
   mark("vsc_sizes");
   __LOOKUP__
   mark("prog_state");
   __PROGRAM__
   assert(emit.prog == 41 && fd_active_rec == prior);
   assert(timed ? timing && timing->prog >= entry.wall : !timing && !entry.wall);
   if (!state_said) say_state();
   return seg_count;
}
'''


def section(source, begin, end):
    start = source.index(begin)
    return source[start:source.index(end, start)]


def prepare(mesa, folder):
    for name in SOURCES:
        dest = folder / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(mesa / name, dest)
    cmd = ["patch", "--batch", "--fuzz=0", "-s", "-p1"]
    data = PATCH.read_bytes()
    test = subprocess.run([*cmd, "--forward", "--dry-run"], input=data, cwd=folder, capture_output=True)
    applied = test.returncode != 0
    if applied:
        subprocess.run([*cmd, "-R", "--force"], input=data, cwd=folder, check=True)
    subprocess.run([*cmd, "--forward"], input=data, cwd=folder, check=True)
    if applied:
        assert all((folder / name).read_bytes() == (mesa / name).read_bytes() for name in SOURCES)

    driver = (folder / FD / "freedreno_draw.c").read_text()
    batch = (folder / FD / "freedreno_batch.c").read_text()
    fd6 = (folder / FD / "a6xx/fd6_draw.cc").read_text()
    cache = (folder / FD / "ir3/ir3_cache.c").read_text()
    parts = {
        "LOOKUP_IR3": section(cache, "   const bool timed = fd_perf_on();", "   MESA_TRACE_FUNC()"),
        "BATCH": section(batch, "unsigned fd_perf_batch_cuts;", "/* emit a WAIT_FOR_IDLE"),
        "COUNTERS": section(driver, "static uint64_t fd_perf_entry_calls;", "static bool\nbatch_references_resource("),
        "VBO": section(driver, "static void\nfd_draw_early(", "struct fd_perf_frame fd_perf_client,"),
        "CONFIG": section(driver, "struct fd_perf_frame fd_perf_client,", "uint64_t\nfd_perf_window_add("),
        "WINDOW": section(driver, "uint64_t\nfd_perf_window_add(", "/* This file's draw entry"),
        "SYNC": section(driver, "void\nfd_perf_window_sync(", "static void\nfd_draw_vbo_dbg("),
    }
    source = C
    for name, code in parts.items():
        source = source.replace(f"__{name}__", code)
    (folder / "driver.c").write_text(source)
    prog = section(fd6, "if (unlikely(ctx->gen_dirty & BIT(FD6_GROUP_PROG_KEY))) {", "   } else {")
    cpp = {
        "SEGMENTS": section(fd6, "struct fd_draw_state_seg {", "template <fd6_pipeline_type PIPELINE>"),
        "STAMPS": section(fd6, "struct fd_draw_stamp {", "static void\nfd_draw_seg_say("),
        "PROGS": section(fd6, "   if (rec)\n      __atomic_add_fetch(&fd_perf_progs", "   struct ir3_cache_key"),
        "VARIANTS": section(fd6, "      if (rec)\n         __atomic_add_fetch(&fd_perf_variants", "      struct ir3_program_state"),
        "INIT": section(fd6, "   const bool timed = fd_perf_on();", "   emit.ctx = ctx;"),
        "LOOKUP": prog.split("{", 1)[1],
        "PROGRAM": section(fd6, "   if (timing)\n      timing->prog", "\n\n"),
    }
    source = CPP
    for name, code in cpp.items():
        source = source.replace(f"__{name}__", code)
    (folder / "recorder.cc").write_text(source)
    (folder / "mach").mkdir()
    (folder / "mach/mach_time.h").write_text(CLOCK)
    return applied


def run(folder, sanitizer):
    flags = ["-g", "-Wall", "-Werror", "-O2", "-fno-omit-frame-pointer", "-pthread",
             "-fno-sanitize-recover=all", f"-fsanitize={sanitizer}", "-I.", "-I" + str(PERF.parent)]
    subprocess.run(["clang", "-std=c11", *flags, "-c", "driver.c"], check=True, cwd=folder)
    subprocess.run(["clang++", "-std=c++17", *flags, "recorder.cc", "driver.o", "-o", "probe"],
                   check=True, cwd=folder)
    for test, flag in (("entry", None), ("entry", "0"), ("entry", "1"), ("windows", "1"),
                       ("threads", "0"), ("threads", "1"), ("transfer", "1")):
        env = dict(os.environ, FD_PERF_SLOW_US="5000000")
        env.pop("FD_PERF_DRAW", None)
        if flag is not None:
            env["FD_PERF_DRAW"] = flag
        text = subprocess.check_output(["./probe", test], cwd=folder, env=env, text=True, timeout=20)
        if flag != "1":
            assert not text, text
        else:
            assert text.count("perf draw: timing on") == 1
            if test == "entry":
                assert text.count("fd draw calls ") == text.count("fd draw vbos calls ") == 10
            if test == "windows":
                assert text.count("batch submit 5 max 5 us") == 2 and text.count("batch submit 3 max 5 us") == 1
    print(f"PASS Mesa draw timing, index upload and shared windows ({sanitizer})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mesa-dir", type=Path, default=MESA)
    args = parser.parse_args()
    if not all((args.mesa_dir / path).is_file() for path in SOURCES):
        print("SKIP missing prepared Mesa 26 sources")
        return 77
    with tempfile.TemporaryDirectory() as td:
        folder = Path(td)
        applied = prepare(args.mesa_dir, folder)
        print("0051 already applied" if applied else "0051 applied in temporary directory", flush=True)
        for sanitizer in ("address,undefined", "thread"):
            run(folder, sanitizer)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

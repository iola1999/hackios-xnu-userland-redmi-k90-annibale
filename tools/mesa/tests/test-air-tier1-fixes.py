#!/usr/bin/env python3
"""Host ASan+UBSan and Metal/Gallium execution tests for AIR Tier-1 fixes and rwa_buffer_gpu_address."""

from __future__ import annotations

import math
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import air_replay


USERLAND = pathlib.Path(__file__).resolve().parents[3]
AIR_DIR = USERLAND / "tools/mesa/air"


class BitcodeWriter:
    def __init__(self) -> None:
        self.buf = bytearray()
        self.bitpos = 0

    def write(self, width: int, val: int) -> None:
        for i in range(width):
            bi = self.bitpos >> 3
            bo = self.bitpos & 7
            if bi >= len(self.buf):
                self.buf.append(0)
            if (val >> i) & 1:
                self.buf[bi] |= 1 << bo
            self.bitpos += 1

    def write_vbr(self, width: int, val: int) -> None:
        mask = (1 << (width - 1)) - 1
        hi = 1 << (width - 1)
        while val > mask:
            self.write(width, (val & mask) | hi)
            val >>= width - 1
        self.write(width, val)

    def align32(self) -> None:
        while self.bitpos & 31:
            self.write(1, 0)

    def enter_block(self, cur_aw: int, block_id: int, new_aw: int) -> int:
        self.write(cur_aw, 1)
        self.write_vbr(8, block_id)
        self.write_vbr(4, new_aw)
        self.align32()
        off = len(self.buf)
        self.write(32, 0)
        return off

    def exit_block(self, cur_aw: int, len_off: int) -> None:
        self.write(cur_aw, 0)
        self.align32()
        words = (len(self.buf) - (len_off + 4)) // 4
        struct.pack_into("<I", self.buf, len_off, words)

    def record(self, cur_aw: int, code: int, ops: list[int]) -> None:
        self.write(cur_aw, 3)
        self.write_vbr(6, code)
        self.write_vbr(6, len(ops))
        for op in ops:
            self.write_vbr(6, op)


def build_alignment_bitcode(g_align: int = 33, f_align: int = 33) -> bytes:
    bw = BitcodeWriter()
    bw.write(32, 0xDEC04342)  # 'BC\xc0\xde'
    mod_off = bw.enter_block(2, 8, 3)  # MODULE_BLOCK_ID = 8
    bw.record(3, 1, [1])  # MODULE_CODE_VERSION = 1

    # TYPE_BLOCK_ID_NEW = 17: 0=i32, 1=ptr(i32, as=0), 2=void, 3=fn void(ptr), 4=ptr(fn)
    ty_off = bw.enter_block(3, 17, 3)
    bw.record(3, 1, [5])
    bw.record(3, 7, [32])
    bw.record(3, 8, [0, 0])
    bw.record(3, 2, [])
    bw.record(3, 21, [0, 2, 1])
    bw.record(3, 8, [3, 0])
    bw.exit_block(3, ty_off)

    # CONSTANTS_BLOCK_ID = 11: val 0 = i32 1 (for alloca count)
    cst_off = bw.enter_block(3, 11, 3)
    bw.record(3, 1, [0])  # SETTYPE i32
    bw.record(3, 4, [2])  # CST_CODE_INTEGER: encoded signed 1 -> 2
    bw.exit_block(3, cst_off)

    # MODULE_CODE_GLOBALVAR = 7 (val 1): [type=1, flags=0, init=0, linkage=0, align, section=0]
    bw.record(3, 7, [1, 0, 0, 0, g_align, 0])
    # MODULE_CODE_FUNCTION = 8 (val 2): [type=4, cc=0, is_decl=0, linkage=0, paramattr=0, align]
    bw.record(3, 8, [4, 0, 0, 0, 0, f_align])

    # FUNCTION_BLOCK_ID = 12; arg0 is val 3
    fn_off = bw.enter_block(3, 12, 3)
    bw.record(3, 1, [1])  # DECLAREBLOCKS 1
    # Alloca exponents: 0 (unspec), 3 (align 4), 30 (2^29), 31 (2^30), 32 (2^31), 33 (2^32), huge
    alloca_encs = [
        (1 << 6) | 0,
        (1 << 6) | 3,
        (1 << 6) | 30,
        (1 << 6) | 31,
        (1 << 8) | (1 << 6) | 0,
        (1 << 8) | (1 << 6) | 1,
        (0xFFFF << 8) | (1 << 6) | 31,
    ]
    for enc in alloca_encs:
        # FUNC_CODE_INST_ALLOCA = 19: [ty=0 (i32), opty=0, size_val=0 (abs), align=enc]
        bw.record(3, 19, [0, 0, 0, enc])
    # At this point num_values = 4 + 7 = 11; arg0 is val 3 (rel = 8)
    # FUNC_CODE_INST_LOAD = 20: [ptr_rel=8, ty=0, align=33, vol=0] -> produces val 11
    bw.record(3, 20, [8, 0, 33, 0])
    # num_values = 12; ptr arg0 rel = 9, loaded val 11 rel = 1
    # FUNC_CODE_INST_STORE = 44: [ptr_rel=9, val_rel=1, align=33, vol=0]
    bw.record(3, 44, [9, 1, 33, 0])
    bw.record(3, 10, [])  # RET void
    bw.exit_block(3, fn_off)

    bw.exit_block(3, mod_off)
    return bytes(bw.buf)


def test_bitcode_alignment_asan_ubsan() -> None:
    mesa_src, mesa_bld = air_replay.find_replay_dirs()
    bc_ok = build_alignment_bitcode(33, 33)
    bc_bad_g = build_alignment_bitcode(34, 0)
    bc_bad_f = build_alignment_bitcode(0, 34)

    harness = r"""
#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "air_module.h"
#include "util/ralloc.h"

static uint8_t *
read_all(const char *path, size_t *out_len)
{
   FILE *f = fopen(path, "rb");
   assert(f);
   fseek(f, 0, SEEK_END);
   long n = ftell(f);
   assert(n > 0);
   fseek(f, 0, SEEK_SET);
   uint8_t *buf = malloc((size_t)n);
   assert(buf);
   assert(fread(buf, 1, (size_t)n, f) == (size_t)n);
   fclose(f);
   *out_len = (size_t)n;
   return buf;
}

int
main(int argc, char **argv)
{
   assert(argc == 4);
   void *ctx = ralloc_context(NULL);
   size_t len_ok = 0, len_bg = 0, len_bf = 0;
   uint8_t *ok = read_all(argv[1], &len_ok);
   uint8_t *bg = read_all(argv[2], &len_bg);
   uint8_t *bf = read_all(argv[3], &len_bf);

   const char *err = NULL;
   struct air_module *m = air_module_read(ctx, ok, len_ok, &err);
   assert(m && !err);
   assert(m->num_globals == 1 && m->globals[0]->align == (1u << 29));
   assert(m->num_functions == 1 && m->functions[0]->align == (1u << 29));

   const struct air_block *b = &m->functions[0]->blocks[0];
   assert(b->num_insts == 10);
   const unsigned expected_alloca[7] = {
      0u, 4u, 1u << 29, 1u << 29, 1u << 29, 1u << 29, 1u << 29,
   };
   for (unsigned i = 0; i < 7; i++) {
      assert(b->insts[i]->op == AIR_OP_ALLOCA);
      assert(b->insts[i]->align == expected_alloca[i]);
   }
   assert(b->insts[7]->op == AIR_OP_LOAD && b->insts[7]->align == (1u << 29));
   assert(b->insts[8]->op == AIR_OP_STORE && b->insts[8]->align == (1u << 29));

   err = NULL;
   struct air_module *mg = air_module_read(ctx, bg, len_bg, &err);
   assert(!mg && err && strstr(err, "GLOBALVAR alignment is out of range"));

   err = NULL;
   struct air_module *mf = air_module_read(ctx, bf, len_bf, &err);
   assert(!mf && err && strstr(err, "FUNCTION alignment is out of range"));

   free(ok);
   free(bg);
   free(bf);
   ralloc_free(ctx);
   printf("bitcode_alignment_asan_ubsan: OK\n");
   return 0;
}
"""
    with tempfile.TemporaryDirectory(prefix="air-bc-align-") as td:
        tdir = pathlib.Path(td)
        p_ok = tdir / "ok.bc"
        p_bg = tdir / "bad_g.bc"
        p_bf = tdir / "bad_f.bc"
        c_file = tdir / "test_align.c"
        exe = tdir / "test_align"
        p_ok.write_bytes(bc_ok)
        p_bg.write_bytes(bc_bad_g)
        p_bf.write_bytes(bc_bad_f)
        c_file.write_text(harness)
        subprocess.run(
            [
                "xcrun", "clang", "-std=c11", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-parameter", "-g", "-O1",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                "-DHAVE_FUNC_ATTRIBUTE_UNUSED", "-DHAVE_FUNC_ATTRIBUTE_PACKED",
                "-DMESA_DEBUG=0",
                str(c_file), str(AIR_DIR / "air_module.c"), str(AIR_DIR / "air_bitcode.c"),
                f"-I{AIR_DIR}",
                f"-I{mesa_src}/include", f"-I{mesa_src}/src", f"-I{mesa_src}/src/util",
                f"-I{mesa_bld}/include", f"-I{mesa_bld}/src", f"-I{mesa_bld}/src/util",
                str(mesa_bld / "src/util/libmesa_util.a"),
                str(mesa_bld / "src/util/libmesa_util_simd.a"),
                str(mesa_bld / "src/util/blake3/libblake3.a"),
                str(mesa_bld / "src/c11/impl/libmesa_util_c11.a"),
                "-lm", "-lz", "/opt/homebrew/opt/zstd/lib/libzstd.dylib",
                "-o", str(exe),
            ],
            check=True,
        )
        env = dict(os.environ, UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        subprocess.run([str(exe), str(p_ok), str(p_bg), str(p_bf)], check=True, env=env)


def test_rwa_buffer_gpu_address() -> None:
    mesa_src, mesa_bld = air_replay.find_replay_dirs()
    host_dylib = mesa_bld / "src/gallium/libannibaleair.dylib"
    assert host_dylib.is_file(), f"missing {host_dylib}"

    # 1. Verify mock hardware resource_get_address + software + NULL under ASan+UBSan
    src = (AIR_DIR / "air_metal.c").read_text()
    marker = "uint64_t\nrwa_buffer_gpu_address(struct rwa_buffer *buffer)\n{"
    idx = src.index(marker)
    end = src.index("\n}\n", idx) + 3
    fn_body = src[idx:end]

    unit_c = f"""
#undef NDEBUG
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

struct pipe_resource {{ int dummy; }};
struct pipe_screen {{
   uint64_t (*resource_get_address)(struct pipe_screen *screen, struct pipe_resource *res);
}};
struct rwa_device {{
   struct pipe_screen *screen;
   bool software;
}};
struct rwa_buffer {{
   struct rwa_device *device;
   struct pipe_resource *res;
   void *map;
   size_t size;
}};

{fn_body}

static uint64_t
mock_get_addr(struct pipe_screen *s, struct pipe_resource *r)
{{
   (void)s;
   return r ? 0x500012000ULL : 0ULL;
}}

int
main(void)
{{
   assert(rwa_buffer_gpu_address(NULL) == 0);

   struct rwa_buffer no_dev = {{0}};
   assert(rwa_buffer_gpu_address(&no_dev) == 0);

   uint64_t word = 0;
   struct rwa_device sw_dev = {{ .screen = NULL, .software = true }};
   struct rwa_buffer sw_buf = {{ .device = &sw_dev, .map = &word }};
   assert(rwa_buffer_gpu_address(&sw_buf) == (uint64_t)(uintptr_t)&word);

   struct pipe_resource hw_res = {{ .dummy = 1 }};
   struct pipe_screen hw_screen = {{ .resource_get_address = mock_get_addr }};
   struct rwa_device hw_dev = {{ .screen = &hw_screen, .software = false }};
   struct rwa_buffer hw_buf = {{ .device = &hw_dev, .res = &hw_res, .map = &word }};
   assert(rwa_buffer_gpu_address(&hw_buf) == 0x500012000ULL);

   hw_buf.res = NULL;
   assert(rwa_buffer_gpu_address(&hw_buf) == 0);
   hw_buf.res = &hw_res;
   hw_screen.resource_get_address = NULL;
   assert(rwa_buffer_gpu_address(&hw_buf) == 0);

   printf("rwa_buffer_gpu_address_unit: OK\\n");
   return 0;
}}
"""
    with tempfile.TemporaryDirectory(prefix="air-gpu-addr-") as td:
        tdir = pathlib.Path(td)
        uc = tdir / "unit.c"
        uexe = tdir / "unit"
        uc.write_text(unit_c)
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsanitize=address,undefined",
                "-fno-sanitize-recover=all",
                str(uc),
                "-o",
                str(uexe),
            ],
            check=True,
        )
        subprocess.run([str(uexe)], check=True)


def test_non_relaxed_atomics_nir_and_exec() -> None:
    metal_src = r"""
#include <metal_stdlib>
using namespace metal;

kernel void atomic_relaxed_k(device atomic_uint *out [[buffer(0)]],
                             uint tid [[thread_position_in_grid]])
{
   atomic_fetch_add_explicit(&out[0], tid + 1u, memory_order_relaxed);
   uint cur = atomic_load_explicit(&out[0], memory_order_relaxed);
   atomic_store_explicit(&out[1], cur, memory_order_relaxed);
   uint exp = 0u;
   atomic_compare_exchange_weak_explicit(&out[2], &exp, 9u,
                                         memory_order_relaxed, memory_order_relaxed);
}

kernel void atomic_ordered_k(device atomic_uint *out [[buffer(0)]],
                             uint tid [[thread_position_in_grid]],
                             uint lid [[thread_index_in_threadgroup]])
{
   threadgroup atomic_uint tg_acc;
   if (lid == 0u)
      atomic_store_explicit(&tg_acc, 10u, memory_order_release,
                            mem_flags::mem_threadgroup);
   threadgroup_barrier(mem_flags::mem_threadgroup);

   atomic_fetch_add_explicit(&tg_acc, 3u, memory_order_acq_rel,
                             mem_flags::mem_threadgroup);
   atomic_fetch_sub_explicit(&tg_acc, 1u, memory_order_seq_cst,
                             mem_flags::mem_threadgroup);
   uint tg_v = atomic_load_explicit(&tg_acc, memory_order_acquire,
                                    mem_flags::mem_threadgroup);

   if (lid == 0u) {
      atomic_fetch_add_explicit(&out[0], tg_v, memory_order_acq_rel,
                                mem_flags::mem_device);
      uint expected = 0u;
      bool ok = atomic_compare_exchange_weak_explicit(
         &out[1], &expected, 77u, memory_order_acq_rel, memory_order_acquire,
         mem_flags(uint(mem_flags::mem_device) | uint(mem_flags::mem_threadgroup)));
      atomic_store_explicit(&out[2], ok ? 1u : expected, memory_order_release,
                            mem_flags::mem_device);
   }
}
"""
    # Check exact NIR barriers emitted for relaxed (0) vs ordered (>0)
    nir_harness = r"""
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nir.h"
#include "nir_air.h"
#include "util/ralloc.h"

static unsigned
count_mem_barriers(nir_shader *nir, mesa_scope *saw_dev, mesa_scope *saw_wg,
                   bool *saw_both_modes)
{
   unsigned n = 0;
   nir_foreach_function_impl(impl, nir) {
      nir_foreach_block(block, impl) {
         nir_foreach_instr(instr, block) {
            if (instr->type != nir_instr_type_intrinsic)
               continue;
            nir_intrinsic_instr *intr = nir_instr_as_intrinsic(instr);
            if (intr->intrinsic != nir_intrinsic_barrier)
               continue;
            if (nir_intrinsic_execution_scope(intr) != SCOPE_NONE)
               continue;
            assert(nir_intrinsic_memory_semantics(intr) == NIR_MEMORY_ACQ_REL);
            if (nir_intrinsic_memory_scope(intr) == SCOPE_DEVICE)
               *saw_dev = SCOPE_DEVICE;
            if (nir_intrinsic_memory_scope(intr) == SCOPE_WORKGROUP)
               *saw_wg = SCOPE_WORKGROUP;
            nir_variable_mode m = nir_intrinsic_memory_modes(intr);
            if ((m & nir_var_mem_ssbo) && (m & nir_var_mem_shared))
               *saw_both_modes = true;
            n++;
         }
      }
   }
   return n;
}

static const struct air_metallib_function *
find_fn(const struct air_metallib *lib, const char *name)
{
   for (unsigned i = 0; i < lib->num_functions; i++) {
      if (!strcmp(lib->functions[i].name, name))
         return &lib->functions[i];
   }
   return NULL;
}

int
main(int argc, char **argv)
{
   assert(argc >= 2);
   FILE *f = fopen(argv[1], "rb");
   assert(f);
   fseek(f, 0, SEEK_END);
   long sz = ftell(f);
   fseek(f, 0, SEEK_SET);
   void *bytes = malloc((size_t)sz);
   assert(fread(bytes, 1, (size_t)sz, f) == (size_t)sz);
   fclose(f);

   glsl_type_singleton_init_or_ref();
   static const nir_shader_compiler_options opts = {0};

   void *ctx = ralloc_context(NULL);
   struct air_metallib lib = {0};
   const char *err = NULL;
   assert(air_metallib_parse(ctx, bytes, (size_t)sz, &lib, &err) && !err);
   const struct air_metallib_function *fn_rel = find_fn(&lib, "atomic_relaxed_k");
   const struct air_metallib_function *fn_ord = find_fn(&lib, "atomic_ordered_k");
   assert(fn_rel && fn_ord);

   nir_shader *n_rel = air_to_nir(ctx, fn_rel->bitcode, fn_rel->bitcode_size,
                                  fn_rel->name, NULL, &opts, NULL, &err);
   assert(n_rel && !err);
   mesa_scope d0 = SCOPE_NONE, w0 = SCOPE_NONE;
   bool both0 = false;
   assert(count_mem_barriers(n_rel, &d0, &w0, &both0) == 0);
   assert(!n_rel->info.uses_memory_barrier);

   nir_shader *n_ord = air_to_nir(ctx, fn_ord->bitcode, fn_ord->bitcode_size,
                                  fn_ord->name, NULL, &opts, NULL, &err);
   assert(n_ord && !err);
   mesa_scope d1 = SCOPE_NONE, w1 = SCOPE_NONE;
   bool both1 = false;
   unsigned nb = count_mem_barriers(n_ord, &d1, &w1, &both1);
   /* 7 non-relaxed atomic operations -> 14 ACQ_REL memory barriers (before & after each). */
   assert(nb == 14);
   assert(d1 == SCOPE_DEVICE && w1 == SCOPE_WORKGROUP && both1);
   assert(n_ord->info.uses_memory_barrier);

   ralloc_free(ctx);
   glsl_type_singleton_decref();
   free(bytes);
   printf("atomic_nir_barriers: relaxed=0 ordered=%u OK\n", nb);
   return 0;
}
"""
    air_replay.run_shader_test(metal_src, nir_harness)


def to_signed(val: int, bits: int) -> int:
    mask = (1 << bits) - 1
    val &= mask
    return val - (1 << bits) if val >= (1 << (bits - 1)) else val


def mad_sat_ref(a: int, b: int, c: int, bits: int, signed: bool) -> int:
    mask = (1 << bits) - 1
    if not signed:
        return min((a & mask) * (b & mask) + (c & mask), mask)
    sa, sb, sc = to_signed(a, bits), to_signed(b, bits), to_signed(c, bits)
    smin = -(1 << (bits - 1))
    smax = (1 << (bits - 1)) - 1
    return max(smin, min(smax, sa * sb + sc)) & mask


def hadd_ref(a: int, b: int, bits: int, signed: bool, round_up: bool) -> int:
    mask = (1 << bits) - 1
    if not signed:
        return (((a & mask) + (b & mask) + (1 if round_up else 0)) >> 1) & mask
    sa, sb = to_signed(a, bits), to_signed(b, bits)
    return ((sa + sb + (1 if round_up else 0)) >> 1) & mask


def test_math_and_atomics_end_to_end() -> None:
    _, mesa_bld = air_replay.find_replay_dirs()
    host_dylib = mesa_bld / "src/gallium/libannibaleair.dylib"

    metal_src = r"""
#include <metal_stdlib>
using namespace metal;

struct IntRow32_64 {
   ulong a, b, c;
   ulong u64_mad, s64_mad, u64_hadd, s64_hadd, u64_rhadd, s64_rhadd;
   uint  u32_mad, s32_mad, u32_hadd, s32_hadd, u32_rhadd, s32_rhadd;
};

struct IntRow8_16 {
   uint a, b, c, pad;
   uint u16_mad, s16_mad, u16_hadd, s16_hadd, u16_rhadd, s16_rhadd;
   uint u8_mad,  s8_mad,  u8_hadd,  s8_hadd,  u8_rhadd,  s8_rhadd;
};

#ifdef K_INT
kernel void int_math_32_64_k(device const IntRow32_64 *in [[buffer(0)]],
                             device IntRow32_64 *out [[buffer(1)]],
                             uint id [[thread_position_in_grid]])
{
   ulong ra = in[id].a, rb = in[id].b, rc = in[id].c;
   IntRow32_64 r;
   r.a = ra;
   r.b = rb;
   r.c = rc;
   /* Test vector2 paths alongside scalar width lowering */
   ulong2 uv64 = madsat(ulong2(ra, rb), ulong2(rb, ra), ulong2(rc, rc));
   long2 sv64 = madsat(long2(as_type<long>(ra), 1), long2(as_type<long>(rb), 1),
                       long2(as_type<long>(rc), 0));
   r.u64_mad = uv64.x;
   r.s64_mad = as_type<ulong>(sv64.x);
   r.u64_hadd = hadd(ra, rb);
   r.s64_hadd = as_type<ulong>(hadd(as_type<long>(ra), as_type<long>(rb)));
   r.u64_rhadd = rhadd(ra, rb);
   r.s64_rhadd = as_type<ulong>(rhadd(as_type<long>(ra), as_type<long>(rb)));

   uint a32 = uint(ra), b32 = uint(rb), c32 = uint(rc);
   r.u32_mad = madsat(a32, b32, c32);
   r.s32_mad = as_type<uint>(madsat(as_type<int>(a32), as_type<int>(b32), as_type<int>(c32)));
   r.u32_hadd = hadd(a32, b32);
   r.s32_hadd = as_type<uint>(hadd(as_type<int>(a32), as_type<int>(b32)));
   r.u32_rhadd = rhadd(a32, b32);
   r.s32_rhadd = as_type<uint>(rhadd(as_type<int>(a32), as_type<int>(b32)));
   out[id] = r;
}
#endif

#ifdef K_SM
kernel void int_math_8_16_k(device const IntRow8_16 *in [[buffer(0)]],
                            device IntRow8_16 *out [[buffer(1)]],
                            uint id [[thread_position_in_grid]])
{
   uint ra = in[id].a, rb = in[id].b, rc = in[id].c;
   IntRow8_16 r;
   r.a = ra;
   r.b = rb;
   r.c = rc;
   r.pad = 0;

   ushort a16 = ushort(ra), b16 = ushort(rb), c16 = ushort(rc);
   r.u16_mad = uint(madsat(a16, b16, c16));
   r.s16_mad = uint(as_type<ushort>(madsat(as_type<short>(a16), as_type<short>(b16), as_type<short>(c16))));
   r.u16_hadd = uint(hadd(a16, b16));
   r.s16_hadd = uint(as_type<ushort>(hadd(as_type<short>(a16), as_type<short>(b16))));
   r.u16_rhadd = uint(rhadd(a16, b16));
   r.s16_rhadd = uint(as_type<ushort>(rhadd(as_type<short>(a16), as_type<short>(b16))));

   uchar a8 = uchar(ra), b8 = uchar(rb), c8 = uchar(rc);
   r.u8_mad = uint(madsat(a8, b8, c8));
   r.s8_mad = uint(as_type<uchar>(madsat(as_type<char>(a8), as_type<char>(b8), as_type<char>(c8))));
   r.u8_hadd = uint(hadd(a8, b8));
   r.s8_hadd = uint(as_type<uchar>(hadd(as_type<char>(a8), as_type<char>(b8))));
   r.u8_rhadd = uint(rhadd(a8, b8));
   r.s8_rhadd = uint(as_type<uchar>(rhadd(as_type<char>(a8), as_type<char>(b8))));

   out[id] = r;
}
#endif

struct FloatRow {
   uint x_bits, y_bits;
   uint fdim_bits, copysign_bits, asinh_bits, acosh_bits, atanh_bits;
   uint atomic_out;
};

#ifdef K_FLT
extern "C" float llvm_copysign_f32(float, float) asm("llvm.copysign.f32");

kernel void float_and_atomic_k(device const FloatRow *in [[buffer(0)]],
                               device FloatRow *out [[buffer(1)]],
                               device atomic_uint *counter [[buffer(2)]],
                               uint id [[thread_position_in_grid]])
{
   FloatRow r = in[id];
   float x = as_type<float>(r.x_bits);
   float y = as_type<float>(r.y_bits);
   float2 fd = fdim(float2(x, y), float2(y, x));
   float2 cs = float2(llvm_copysign_f32(x, y), copysign(y, x));
   r.fdim_bits = as_type<uint>(fd.x);
   r.copysign_bits = as_type<uint>(cs.x);
   r.asinh_bits = as_type<uint>(asinh(x));
   r.acosh_bits = as_type<uint>(acosh(x));
   r.atanh_bits = as_type<uint>(atanh(x));

   atomic_fetch_add_explicit(&counter[0], 2u, memory_order_acq_rel,
                             mem_flags::mem_device);
   uint exp = 0u;
   atomic_compare_exchange_weak_explicit(&counter[1], &exp, 99u,
                                         memory_order_seq_cst, memory_order_acquire,
                                         mem_flags::mem_device);
   r.atomic_out = atomic_load_explicit(&counter[1], memory_order_acquire,
                                       mem_flags::mem_device);
   out[id] = r;
}
#endif
"""
    u64_max = (1 << 64) - 1
    i64_max = (1 << 63) - 1
    i64_min = -(1 << 63)
    int_triples = [
        (0, 0, 0),
        (u64_max, 0, u64_max),
        (u64_max, 1, 0),
        (u64_max, 1, 1),
        (u64_max, 2, 0),
        (1 << 32, 1 << 32, 0),
        (i64_min & u64_max, (-1) & u64_max, 0),
        (i64_min & u64_max, (-1) & u64_max, (-1) & u64_max),
        (i64_max, 2, (-i64_max) & u64_max),
        (i64_max, 2, (-i64_max + 1) & u64_max),
        (i64_min & u64_max, 2, i64_max),
        (i64_min & u64_max, 2, i64_max + 1),
        (0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF),
        (0x7FFFFFFF, 2, (-0x7FFFFFFF) & u64_max),
        (0x80000000, (-1) & u64_max, (-1) & u64_max),
        (0xFFFF, 0xFFFF, 0xFFFF),
        (0x8000, 0x8000, 0x7FFF),
        (0xFF, 0xFF, 0xFF),
        (0x80, 0x80, 0x80),
        ((-1) & u64_max, 0, 5),
    ]

    def f2u(f: float) -> int:
        return struct.unpack("<I", struct.pack("<f", f))[0]

    def u2f(u: int) -> float:
        return struct.unpack("<f", struct.pack("<I", u))[0]

    float_pairs = [
        (f2u(5.5), f2u(2.0)),
        (f2u(2.0), f2u(5.5)),
        (0x80000000, 0x80000000),  # (-0.0, -0.0) -> fdim must be +0.0 (0x00000000)
        (0x00000000, 0x80000000),  # (+0.0, -0.0) -> copysign must be -0.0 (0x80000000)
        (0x7F800000, 0x7F800000),  # (+inf, +inf) -> fdim +0.0
        (0x7FC00123, 0xBF800000),  # (+qNaN, -1.0) -> fdim NaN, copysign negative qNaN
        (f2u(1.0), 0x7FC00000),    # (1.0, qNaN) -> fdim NaN
        (f2u(0.5), f2u(-3.0)),
        (f2u(1.0001), f2u(2.0)),
        (f2u(25.0), f2u(-1.0)),
        (f2u(-1e-8), f2u(1.0)),
    ]

    int_fmt = "<9Q6I"
    assert struct.calcsize(int_fmt) == 96
    int_small_fmt = "<16I"
    assert struct.calcsize(int_small_fmt) == 64

    int_in = b"".join(
        struct.pack(int_fmt, a, b, c, *([0] * 12)) for (a, b, c) in int_triples
    )
    int_small_in = b"".join(
        struct.pack(int_small_fmt, a & 0xFFFFFFFF, b & 0xFFFFFFFF, c & 0xFFFFFFFF, 0, *([0] * 12))
        for (a, b, c) in int_triples
    )
    float_fmt = "<8I"
    float_in = b"".join(
        struct.pack(float_fmt, xb, yb, 0, 0, 0, 0, 0, 0) for (xb, yb) in float_pairs
    )

    runner_c = r"""
#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "air_metal.h"

static void *
load_file(const char *path, size_t *sz)
{
   FILE *f = fopen(path, "rb");
   assert(f);
   fseek(f, 0, SEEK_END);
   long n = ftell(f);
   fseek(f, 0, SEEK_SET);
   void *p = malloc((size_t)n);
   assert(fread(p, 1, (size_t)n, f) == (size_t)n);
   fclose(f);
   *sz = (size_t)n;
   return p;
}

static void
save_file(const char *path, const void *p, size_t sz)
{
   FILE *f = fopen(path, "wb");
   assert(f);
   assert(fwrite(p, 1, sz, f) == sz);
   fclose(f);
}

int
main(int argc, char **argv)
{
   assert(argc == 12);
   size_t lib_int_sz = 0, lib_sm_sz = 0, lib_flt_sz = 0;
   size_t int_sz = 0, sm_sz = 0, flt_sz = 0;
   void *lib_int = load_file(argv[1], &lib_int_sz);
   void *lib_sm = load_file(argv[2], &lib_sm_sz);
   void *lib_flt = load_file(argv[3], &lib_flt_sz);
   void *int_in = load_file(argv[4], &int_sz);
   void *sm_in = load_file(argv[5], &sm_sz);
   void *flt_in = load_file(argv[6], &flt_sz);
   int run_small = atoi(argv[7]);
   unsigned int_n = (unsigned)(int_sz / 96);
   unsigned sm_n = (unsigned)(sm_sz / 64);
   unsigned flt_n = (unsigned)(flt_sz / 32);

   char why[512] = {0};
   struct rwa_device *dev = rwa_device_open(why, sizeof(why));
   assert(dev && "rwa_device_open failed");

   struct rwa_buffer *b_int_in = rwa_buffer_create(dev, int_sz, why, sizeof(why));
   struct rwa_buffer *b_int_out = rwa_buffer_create(dev, int_sz, why, sizeof(why));
   assert(b_int_in && b_int_out);
   assert(rwa_buffer_gpu_address(b_int_in) == (uint64_t)(uintptr_t)rwa_buffer_map(b_int_in));
   memcpy(rwa_buffer_map(b_int_in), int_in, int_sz);
   memset(rwa_buffer_map(b_int_out), 0, int_sz);

   struct rwa_compute_info cinfo = {0};
   struct rwa_compute *k_int = rwa_compute_create(dev, lib_int, lib_int_sz, "int_math_32_64_k",
                                                  &cinfo, why, sizeof(why));
   if (!k_int) {
      fprintf(stderr, "int_math_32_64_k failed: %s\n", why);
      return 1;
   }
   struct rwa_buffer * const int_bufs[2] = { b_int_in, b_int_out };
   struct rwa_bindings int_bind = { .buffers = int_bufs, .buffer_count = 2 };
   const unsigned int_groups[3] = { int_n, 1, 1 }, one[3] = { 1, 1, 1 };
   if (rwa_dispatch(k_int, &int_bind, int_groups, one, why, sizeof(why)) != 0) {
      fprintf(stderr, "int_math_32_64_k dispatch failed: %s\n", why);
      return 1;
   }
   save_file(argv[8], rwa_buffer_map(b_int_out), int_sz);

   if (run_small) {
      struct rwa_buffer *b_sm_in = rwa_buffer_create(dev, sm_sz, why, sizeof(why));
      struct rwa_buffer *b_sm_out = rwa_buffer_create(dev, sm_sz, why, sizeof(why));
      assert(b_sm_in && b_sm_out);
      memcpy(rwa_buffer_map(b_sm_in), sm_in, sm_sz);
      memset(rwa_buffer_map(b_sm_out), 0, sm_sz);
      struct rwa_compute *k_sm = rwa_compute_create(dev, lib_sm, lib_sm_sz, "int_math_8_16_k",
                                                    &cinfo, why, sizeof(why));
      if (!k_sm) {
         fprintf(stderr, "int_math_8_16_k failed: %s\n", why);
         return 1;
      }
      struct rwa_buffer * const sm_bufs[2] = { b_sm_in, b_sm_out };
      struct rwa_bindings sm_bind = { .buffers = sm_bufs, .buffer_count = 2 };
      const unsigned sm_groups[3] = { sm_n, 1, 1 };
      if (rwa_dispatch(k_sm, &sm_bind, sm_groups, one, why, sizeof(why)) != 0) {
         fprintf(stderr, "int_math_8_16_k dispatch failed: %s\n", why);
         return 1;
      }
      save_file(argv[9], rwa_buffer_map(b_sm_out), sm_sz);
      rwa_compute_destroy(k_sm);
      rwa_buffer_destroy(b_sm_out);
      rwa_buffer_destroy(b_sm_in);
   }

   struct rwa_buffer *b_flt_in = rwa_buffer_create(dev, flt_sz, why, sizeof(why));
   struct rwa_buffer *b_flt_out = rwa_buffer_create(dev, flt_sz, why, sizeof(why));
   struct rwa_buffer *b_cnt = rwa_buffer_create(dev, 16, why, sizeof(why));
   assert(b_flt_in && b_flt_out && b_cnt);
   memcpy(rwa_buffer_map(b_flt_in), flt_in, flt_sz);
   memset(rwa_buffer_map(b_flt_out), 0, flt_sz);
   memset(rwa_buffer_map(b_cnt), 0, 16);

   struct rwa_compute *k_flt = rwa_compute_create(dev, lib_flt, lib_flt_sz, "float_and_atomic_k",
                                                  &cinfo, why, sizeof(why));
   if (!k_flt) {
      fprintf(stderr, "float_and_atomic_k failed: %s\n", why);
      return 1;
   }
   struct rwa_buffer * const flt_bufs[3] = { b_flt_in, b_flt_out, b_cnt };
   struct rwa_bindings flt_bind = { .buffers = flt_bufs, .buffer_count = 3 };
   const unsigned flt_groups[3] = { flt_n, 1, 1 };
   if (rwa_dispatch(k_flt, &flt_bind, flt_groups, one, why, sizeof(why)) != 0) {
      fprintf(stderr, "float_and_atomic_k dispatch failed: %s\n", why);
      return 1;
   }
   save_file(argv[10], rwa_buffer_map(b_flt_out), flt_sz);
   save_file(argv[11], rwa_buffer_map(b_cnt), 16);

   rwa_compute_destroy(k_flt);
   rwa_compute_destroy(k_int);
   rwa_buffer_destroy(b_cnt);
   rwa_buffer_destroy(b_flt_out);
   rwa_buffer_destroy(b_flt_in);
   rwa_buffer_destroy(b_int_out);
   rwa_buffer_destroy(b_int_in);
   rwa_device_close(dev);
   free(flt_in);
   free(sm_in);
   free(int_in);
   free(lib_flt);
   free(lib_sm);
   free(lib_int);
   return 0;
}
"""
    with tempfile.TemporaryDirectory(prefix="air-e2e-tier1-") as td:
        tdir = pathlib.Path(td)
        m_file = tdir / "k.metal"
        a_int = tdir / "k_int.air"
        a_sm = tdir / "k_sm.air"
        a_flt = tdir / "k_flt.air"
        c_file = tdir / "run.c"
        exe = tdir / "run"
        p_iin = tdir / "int.in"
        p_sin = tdir / "sm.in"
        p_fin = tdir / "flt.in"
        m_file.write_text(metal_src)
        for flag, out_air in (("-DK_INT", a_int), ("-DK_SM", a_sm), ("-DK_FLT", a_flt)):
            subprocess.run(
                ["xcrun", "-sdk", "iphoneos", "metal", "-fno-fast-math", flag, "-c", str(m_file), "-o", str(out_air)],
                check=True,
            )
        c_file.write_text(runner_c)
        p_iin.write_bytes(int_in)
        p_sin.write_bytes(int_small_in)
        p_fin.write_bytes(float_in)

        subprocess.run(
            [
                "xcrun",
                "clang",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                f"-I{AIR_DIR}",
                str(c_file),
                str(host_dylib),
                f"-Wl,-rpath,{host_dylib.parent}",
                "-o",
                str(exe),
            ],
            check=True,
        )

        for driver in ("softpipe", "llvmpipe"):
            p_iout = tdir / f"int.{driver}.out"
            p_sout = tdir / f"sm.{driver}.out"
            p_fout = tdir / f"flt.{driver}.out"
            p_cout = tdir / f"cnt.{driver}.out"
            run_sm = "1" if driver == "llvmpipe" else "0"
            env = dict(os.environ, RWA_SOFTWARE="1", GALLIUM_DRIVER=driver)
            subprocess.run(
                [
                    str(exe), str(a_int), str(a_sm), str(a_flt),
                    str(p_iin), str(p_sin), str(p_fin), run_sm,
                    str(p_iout), str(p_sout), str(p_fout), str(p_cout),
                ],
                check=True,
                env=env,
            )

            rows = list(struct.iter_unpack(int_fmt, p_iout.read_bytes()))
            assert len(rows) == len(int_triples)
            for idx, ((a, b, c), row) in enumerate(zip(int_triples, rows)):
                got_64 = row[3:9]
                want_64 = (
                    mad_sat_ref(a, b, c, 64, False),
                    mad_sat_ref(a, b, c, 64, True),
                    hadd_ref(a, b, 64, False, False),
                    hadd_ref(a, b, 64, True, False),
                    hadd_ref(a, b, 64, False, True),
                    hadd_ref(a, b, 64, True, True),
                )
                assert got_64 == want_64, f"{driver} row {idx} 64-bit: got {got_64} != {want_64}"

                got_32 = row[9:15]
                want_32 = (
                    mad_sat_ref(a, b, c, 32, False),
                    mad_sat_ref(a, b, c, 32, True),
                    hadd_ref(a, b, 32, False, False),
                    hadd_ref(a, b, 32, True, False),
                    hadd_ref(a, b, 32, False, True),
                    hadd_ref(a, b, 32, True, True),
                )
                assert got_32 == want_32, f"{driver} row {idx} 32-bit: got {got_32} != {want_32}"

            if driver == "llvmpipe":
                srows = list(struct.iter_unpack(int_small_fmt, p_sout.read_bytes()))
                assert len(srows) == len(int_triples)
                for idx, ((a, b, c), srow) in enumerate(zip(int_triples, srows)):
                    got_16 = srow[4:10]
                    want_16 = (
                        mad_sat_ref(a, b, c, 16, False),
                        mad_sat_ref(a, b, c, 16, True),
                        hadd_ref(a, b, 16, False, False),
                        hadd_ref(a, b, 16, True, False),
                        hadd_ref(a, b, 16, False, True),
                        hadd_ref(a, b, 16, True, True),
                    )
                    assert got_16 == want_16, f"{driver} row {idx} 16-bit: got {got_16} != {want_16}"

                    got_8 = srow[10:16]
                    want_8 = (
                        mad_sat_ref(a, b, c, 8, False),
                        mad_sat_ref(a, b, c, 8, True),
                        hadd_ref(a, b, 8, False, False),
                        hadd_ref(a, b, 8, True, False),
                        hadd_ref(a, b, 8, False, True),
                        hadd_ref(a, b, 8, True, True),
                    )
                    assert got_8 == want_8, f"{driver} row {idx} 8-bit: got {got_8} != {want_8}"

            frows = list(struct.iter_unpack(float_fmt, p_fout.read_bytes()))
            cnt0, cnt1, _, _ = struct.unpack("<4I", p_cout.read_bytes())
            assert cnt0 == 2 * len(float_pairs), f"{driver} atomic add count {cnt0}"
            assert cnt1 == 99, f"{driver} atomic cmpxchg {cnt1}"

            for idx, ((xb, yb), frow) in enumerate(zip(float_pairs, frows)):
                _, _, fdim_b, cs_b, asinh_b, acosh_b, atanh_b, aout = frow
                assert aout == 99
                xf, yf = u2f(xb), u2f(yb)

                # copysign bit check (exact sign transfer, exact magnitude bits)
                assert cs_b == ((xb & 0x7FFFFFFF) | (yb & 0x80000000)), (
                    f"{driver} copysign row {idx}: {hex(cs_b)}"
                )

                # fdim check (including NaN propagation and +0.0 sign on <=)
                if math.isnan(xf) or math.isnan(yf):
                    assert math.isnan(u2f(fdim_b)), f"{driver} fdim row {idx} expected NaN"
                elif xf <= yf:
                    assert fdim_b == 0x00000000, f"{driver} fdim row {idx} expected +0.0, got {hex(fdim_b)}"
                else:
                    assert math.isclose(u2f(fdim_b), xf - yf, rel_tol=1e-6), f"{driver} fdim row {idx}"

                # inverse hyperbolic checks
                if math.isnan(xf):
                    assert math.isnan(u2f(asinh_b)) and math.isnan(u2f(acosh_b)) and math.isnan(u2f(atanh_b))
                else:
                    if math.isinf(xf):
                        assert u2f(asinh_b) == xf
                    elif xf == 0.0:
                        assert asinh_b == xb  # preserves -0.0
                    else:
                        assert math.isclose(u2f(asinh_b), math.asinh(xf), rel_tol=1e-5, abs_tol=1e-6)

                    if xf < 1.0:
                        assert math.isnan(u2f(acosh_b)), f"{driver} acosh({xf}) expected NaN"
                    elif math.isinf(xf):
                        assert math.isinf(u2f(acosh_b)) and u2f(acosh_b) > 0
                    else:
                        assert math.isclose(u2f(acosh_b), math.acosh(xf), rel_tol=2e-4, abs_tol=1e-5)

                    if abs(xf) > 1.0:
                        assert math.isnan(u2f(atanh_b)), f"{driver} atanh({xf}) expected NaN"
                    elif abs(xf) == 1.0:
                        assert math.isinf(u2f(atanh_b))
                    elif xf == 0.0:
                        assert atanh_b == xb
                    else:
                        assert math.isclose(u2f(atanh_b), math.atanh(xf), rel_tol=1e-5, abs_tol=1e-6)

            print(f"math_and_atomics_{driver}: OK ({len(int_triples)} int rows, {len(float_pairs)} float rows)")


def test_direct_air_float_and_cmpxchg_bitcode() -> None:
    llvm_as = shutil.which("llvm-as") or "/opt/homebrew/opt/llvm/bin/llvm-as"
    assert pathlib.Path(llvm_as).is_file(), f"missing llvm-as at {llvm_as}"
    _, mesa_bld = air_replay.find_replay_dirs()
    host_dylib = mesa_bld / "src/gallium/libannibaleair.dylib"

    ll_src = r"""
target datalayout = "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-i64:64:64-f32:32:32-f64:64:64-v16:16:16-v24:32:32-v32:32:32-v48:64:64-v64:64:64-v96:128:128-v128:128:128-v192:256:256-v256:256:256-v512:512:512-v1024:1024:1024-n8:16:32"
target triple = "air64-apple-ios26.0.0"

define void @direct_k(ptr addrspace(1) %buf, ptr addrspace(1) %abuf) {
  %exp_slot = alloca i32, align 4
  %p0 = getelementptr inbounds float, ptr addrspace(1) %buf, i64 0
  %p1 = getelementptr inbounds float, ptr addrspace(1) %buf, i64 1
  %x = load float, ptr addrspace(1) %p0, align 4
  %y = load float, ptr addrspace(1) %p1, align 4
  %fd = call float @air.fdim.f32(float %x, float %y)
  %cs = call float @air.copysign.f32(float %x, float %y)
  %v0 = insertelement <2 x float> undef, float %y, i32 0
  %v1 = insertelement <2 x float> %v0, float %x, i32 1
  %w0 = insertelement <2 x float> undef, float %x, i32 0
  %w1 = insertelement <2 x float> %w0, float %y, i32 1
  %ffd = call <2 x float> @air.fast_fdim.v2f32(<2 x float> %v1, <2 x float> %w1)
  %fcs = call <2 x float> @air.fast_copysign.v2f32(<2 x float> %v1, <2 x float> %w1)
  %ffd0 = extractelement <2 x float> %ffd, i32 0
  %fcs0 = extractelement <2 x float> %fcs, i32 0
  %p2 = getelementptr inbounds float, ptr addrspace(1) %buf, i64 2
  %p3 = getelementptr inbounds float, ptr addrspace(1) %buf, i64 3
  %p4 = getelementptr inbounds float, ptr addrspace(1) %buf, i64 4
  %p5 = getelementptr inbounds float, ptr addrspace(1) %buf, i64 5
  store float %fd, ptr addrspace(1) %p2, align 4
  store float %cs, ptr addrspace(1) %p3, align 4
  store float %ffd0, ptr addrspace(1) %p4, align 4
  store float %fcs0, ptr addrspace(1) %p5, align 4

  store i32 42, ptr %exp_slot, align 4
  %old_ok = call i32 @air.atomic.global.cmpxchg.weak.i32(ptr addrspace(1) %abuf, ptr %exp_slot, i32 99, i32 4, i32 2, i32 2, i32 1, i1 false)
  store i32 11, ptr %exp_slot, align 4
  %old_fail = call i32 @air.atomic.global.cmpxchg.weak.i32(ptr addrspace(1) %abuf, ptr %exp_slot, i32 123, i32 5, i32 2, i32 2, i32 1, i1 false)
  %wb = load i32, ptr %exp_slot, align 4
  %a1 = getelementptr inbounds i32, ptr addrspace(1) %abuf, i64 1
  %a2 = getelementptr inbounds i32, ptr addrspace(1) %abuf, i64 2
  %a3 = getelementptr inbounds i32, ptr addrspace(1) %abuf, i64 3
  store i32 %old_ok, ptr addrspace(1) %a1, align 4
  store i32 %old_fail, ptr addrspace(1) %a2, align 4
  store i32 %wb, ptr addrspace(1) %a3, align 4
  ret void
}

declare float @air.fdim.f32(float, float)
declare float @air.copysign.f32(float, float)
declare <2 x float> @air.fast_fdim.v2f32(<2 x float>, <2 x float>)
declare <2 x float> @air.fast_copysign.v2f32(<2 x float>, <2 x float>)
declare i32 @air.atomic.global.cmpxchg.weak.i32(ptr addrspace(1), ptr, i32, i32, i32, i32, i32, i1)

!air.kernel = !{!0}
!air.version = !{!5}
!0 = !{ptr @direct_k, !1, !2}
!1 = !{}
!2 = !{!3, !4}
!3 = !{i32 0, !"air.buffer", !"air.location_index", i32 0, i32 1, !"air.read_write", !"air.address_space", i32 1, !"air.arg_type_size", i32 4, !"air.arg_type_align_size", i32 4, !"air.arg_type_name", !"float", !"air.arg_name", !"buf"}
!4 = !{i32 1, !"air.buffer", !"air.location_index", i32 1, i32 1, !"air.read_write", !"air.address_space", i32 1, !"air.arg_type_size", i32 4, !"air.arg_type_align_size", i32 4, !"air.arg_type_name", !"uint", !"air.arg_name", !"abuf"}
!5 = !{i32 2, i32 6, i32 0}
"""

    c_src = r"""
#undef NDEBUG
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "air_metal.h"

int
main(int argc, char **argv)
{
   assert(argc == 2);
   FILE *f = fopen(argv[1], "rb");
   assert(f);
   fseek(f, 0, SEEK_END);
   long sz = ftell(f);
   fseek(f, 0, SEEK_SET);
   void *bc = malloc((size_t)sz);
   assert(fread(bc, 1, (size_t)sz, f) == (size_t)sz);
   fclose(f);

   char why[512] = {0};
   struct rwa_device *dev = rwa_device_open(why, sizeof(why));
   assert(dev);
   struct rwa_buffer *b0 = rwa_buffer_create(dev, 32, why, sizeof(why));
   struct rwa_buffer *b1 = rwa_buffer_create(dev, 16, why, sizeof(why));
   assert(b0 && b1);

   uint32_t *fbuf = (uint32_t *)rwa_buffer_map(b0);
   uint32_t *abuf = (uint32_t *)rwa_buffer_map(b1);
   memset(fbuf, 0, 32);
   memset(abuf, 0, 16);
   /* x = -0.0, y = -0.0 -> air.fdim = +0.0 (0), air.copysign(+2.5 on second run) */
   fbuf[0] = 0x80000000u;
   fbuf[1] = 0x80000000u;
   abuf[0] = 42u;

   struct rwa_compute_info info = {0};
   struct rwa_compute *k = rwa_compute_create(dev, bc, (size_t)sz, "direct_k",
                                              &info, why, sizeof(why));
   assert(k);
   struct rwa_buffer * const bufs[2] = { b0, b1 };
   struct rwa_bindings bind = { .buffers = bufs, .buffer_count = 2 };
   const unsigned one[3] = { 1, 1, 1 };
   assert(rwa_dispatch(k, &bind, one, one, why, sizeof(why)) == 0);
   assert(fbuf[2] == 0x00000000u);
   assert(fbuf[3] == 0x80000000u);
   assert(fbuf[4] == 0x00000000u);
   assert(fbuf[5] == 0x80000000u);
   assert(abuf[0] == 99u && abuf[1] == 42u && abuf[2] == 99u && abuf[3] == 99u);

   /* Second dispatch: x = +5.5 (0x40b00000), y = -2.0 (0xc0000000) */
   fbuf[0] = 0x40b00000u;
   fbuf[1] = 0xc0000000u;
   abuf[0] = 42u;
   assert(rwa_dispatch(k, &bind, one, one, why, sizeof(why)) == 0);
   float fd_out = 0.0f;
   memcpy(&fd_out, &fbuf[2], 4);
   assert(fabsf(fd_out - 7.5f) < 1e-6f);
   assert(fbuf[3] == 0xc0b00000u); /* -5.5 */
   assert(fbuf[4] == 0x00000000u); /* fdim(-2.0, +5.5) = +0.0 */
   assert(fbuf[5] == 0x40000000u); /* copysign(-2.0, +5.5) = +2.0 */

   rwa_compute_destroy(k);
   rwa_buffer_destroy(b1);
   rwa_buffer_destroy(b0);
   rwa_device_close(dev);
   free(bc);
   printf("direct_air_float_and_cmpxchg: OK\n");
   return 0;
}
"""
    with tempfile.TemporaryDirectory(prefix="air-direct-bc-") as td:
        tdir = pathlib.Path(td)
        ll_f = tdir / "direct.ll"
        bc_f = tdir / "direct.bc"
        c_f = tdir / "direct.c"
        exe = tdir / "direct"
        ll_f.write_text(ll_src)
        c_f.write_text(c_src)
        subprocess.run([llvm_as, "-o", str(bc_f), str(ll_f)], check=True)
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                f"-I{AIR_DIR}",
                str(c_f),
                str(host_dylib),
                f"-Wl,-rpath,{host_dylib.parent}",
                "-lm",
                "-o",
                str(exe),
            ],
            check=True,
        )
        env = dict(os.environ, RWA_SOFTWARE="1", GALLIUM_DRIVER="llvmpipe")
        subprocess.run([str(exe), str(bc_f)], check=True, env=env)


def main() -> int:
    test_bitcode_alignment_asan_ubsan()
    test_rwa_buffer_gpu_address()
    test_non_relaxed_atomics_nir_and_exec()
    test_math_and_atomics_end_to_end()
    test_direct_air_float_and_cmpxchg_bitcode()
    print("test-air-tier1-fixes: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

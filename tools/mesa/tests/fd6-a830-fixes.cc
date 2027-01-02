/* SPDX-License-Identifier: MIT */

/* Host regression cases for rebase-26/0048 (A830 PC_DGEN_RAST_CNTL quirk in
 * Gallium fd6_rasterizer), rebase-26/0049 (Gallium unpadded linear import
 * sysmem_only flag in fd6_resource), and rebase-26/0052 (A830 autotune fence
 * CACHE_FLUSH_TS, GMEM fb_read barriers, VSC prim stream overflow tag, 32-bit
 * buffer descriptor NUM_ELEMENTS, and >4 GiB texture layout rejection).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "drm-uapi/drm_fourcc.h"
#include "frontend/winsys_handle.h"

#include "freedreno_batch.h"
#include "freedreno_context.h"
#include "freedreno_resource.h"
#include "freedreno_screen.h"
#include "fdl/freedreno_layout.h"
#include "a6xx/fd6_blitter.h"
#include "a6xx/fd6_context.h"
#include "a6xx/fd6_emit.h"
#include "a6xx/fd6_rasterizer.h"
#include "a6xx/fd6_resource.h"

unsigned
fd6_tile_mode_for_format(const struct fd_dev_info *info, enum pipe_format pfmt)
{
   (void)info;
   (void)pfmt;
   return TILE6_3;
}

unsigned
fd6_tile_mode(const struct pipe_resource *tmpl)
{
   (void)tmpl;
   return TILE6_3;
}

/* Minimal standalone stubs so fd6_rasterizer.cc and fd6_resource.cc link
 * without a DRM device or air runtime.
 */
extern "C" {

int fd_mesa_debug = 0;

void rwa_copy_rect_guard(const void *src, long stride, unsigned rows, unsigned len);
void
rwa_copy_rect_guard(const void *src, long stride, unsigned rows, unsigned len)
{
   (void)src;
   (void)stride;
   (void)rows;
   (void)len;
}

static void
stub_ring_destroy(struct fd_ringbuffer *ring)
{
   free(ring->start);
   free(ring);
}

static void
stub_ring_attach_bo(struct fd_ringbuffer *ring, struct fd_bo *bo)
{
   (void)ring;
   (void)bo;
}

static void
stub_ring_assert_attached(struct fd_ringbuffer *ring, struct fd_bo *bo)
{
   (void)ring;
   (void)bo;
}

static void
stub_ring_emit_reloc(struct fd_ringbuffer *ring, const struct fd_reloc *reloc)
{
   uint64_t iova = (reloc->bo ? reloc->bo->iova : 0) + reloc->offset;
   *(ring->cur++) = (uint32_t)iova;
   *(ring->cur++) = (uint32_t)(iova >> 32);
}

static const struct fd_ringbuffer_funcs stub_ring_funcs = {
   .attach_bo = stub_ring_attach_bo,
   .assert_attached = stub_ring_assert_attached,
   .emit_reloc = stub_ring_emit_reloc,
   .destroy = stub_ring_destroy,
};

struct fd_ringbuffer *
fd_ringbuffer_new_object(struct fd_pipe *pipe, uint32_t size)
{
   (void)pipe;
   struct fd_ringbuffer *ring = (struct fd_ringbuffer *)calloc(1, sizeof(*ring));
   uint32_t *buf = (uint32_t *)calloc(1, size + 64);
   ring->start = buf;
   ring->cur = buf;
   ring->end = buf + (size + 64) / sizeof(uint32_t);
   ring->size = size;
   ring->flags = _FD_RINGBUFFER_OBJECT;
   ring->funcs = &stub_ring_funcs;
   ring->refcnt = 1;
   return ring;
}

struct fd_ringbuffer *
fd_ringbuffer_sink(void)
{
   abort();
}

uint32_t
fd_bo_size(struct fd_bo *bo)
{
   return bo->size;
}

void *
fd_bo_map(struct fd_bo *bo)
{
   return bo->map;
}

struct fd_ringbuffer *
fd_submit_new_ringbuffer(struct fd_submit *submit, uint32_t size,
                         enum fd_ringbuffer_flags flags)
{
   (void)submit;
   struct fd_ringbuffer *ring = fd_ringbuffer_new_object(NULL, size);
   ring->flags = flags;
   return ring;
}

int
fd_bo_get_metadata(struct fd_bo *bo, void *metadata, uint32_t size)
{
   (void)bo;
   (void)metadata;
   (void)size;
   return -1;
}

struct fd_bo *
_fd_bo_new(struct fd_device *dev, uint32_t size, uint32_t flags)
{
   (void)dev;
   (void)size;
   (void)flags;
   return NULL;
}

void
_fd_bo_set_name(struct fd_bo *bo, const char *fmt, va_list ap)
{
   (void)bo;
   (void)fmt;
   (void)ap;
}

void
fd_resource_uncompress(struct fd_context *ctx, struct fd_resource *rsc, bool linear)
{
   (void)ctx;
   (void)rsc;
   (void)linear;
}

const char *
util_str_tex_target(unsigned value, bool shortened)
{
   (void)value;
   (void)shortened;
   return "2d";
}

} /* extern "C" */

static unsigned failures;

static void
check(const char *name, bool pass)
{
   printf("%s: %s\n", pass ? "PASS" : "FAIL", name);
   failures += !pass;
}

/* Extract the value written to a given 32-bit register inside a single
 * CP_CONTEXT_REG_BUNCH packet emitted by fd_crb.
 */
static bool
find_crb_reg(const struct fd_ringbuffer *ring, uint32_t reg, uint32_t *out)
{
   const uint32_t *p = ring->start;
   const uint32_t *end = ring->cur;
   if (p >= end)
      return false;
   /* Skip CP_CONTEXT_REG_BUNCH type-7 header dword. */
   p++;
   while (p + 1 < end) {
      if (p[0] == reg) {
         *out = p[1];
         return true;
      }
      p += 2;
   }
   return false;
}

/* 0048: A830 emits POLYMODE6_LINES in PC_DGEN_RAST_CNTL for filled triangles,
 * while VPC_RAST_CNTL and GRAS_RAST_CNTL keep POLYMODE6_TRIANGLES; A829 does
 * not remap; PIPE_POLYGON_MODE_POINT keeps POLYMODE6_POINTS on A830.
 */
static void
case_rasterizer_quirk(void)
{
   struct {
      const char *label;
      uint64_t chip_id;
      unsigned fill_front;
      uint32_t expect_vpc;
      uint32_t expect_pc;
      uint32_t expect_gras;
   } cases[] = {
      {"a830-fill", 0xffff44050000ULL, PIPE_POLYGON_MODE_FILL,
       POLYMODE6_TRIANGLES, POLYMODE6_LINES, POLYMODE6_TRIANGLES},
      {"a829-fill", 0x44030a20ULL, PIPE_POLYGON_MODE_FILL,
       POLYMODE6_TRIANGLES, POLYMODE6_TRIANGLES, POLYMODE6_TRIANGLES},
      {"a830-point", 0xffff44050000ULL, PIPE_POLYGON_MODE_POINT,
       POLYMODE6_POINTS, POLYMODE6_POINTS, POLYMODE6_POINTS},
   };

   for (unsigned i = 0; i < ARRAY_SIZE(cases); i++) {
      const struct fd_dev_id id = {.chip_id = cases[i].chip_id};
      struct fd_screen *screen = (struct fd_screen *)calloc(1, sizeof(*screen));
      screen->dev_id = &id;
      screen->info = fd_dev_info_raw(&id);

      struct fd_context *ctx = (struct fd_context *)calloc(1, sizeof(*ctx));
      ctx->screen = screen;

      struct pipe_rasterizer_state cso = {};
      cso.fill_front = cases[i].fill_front;
      cso.fill_back = cases[i].fill_front;
      cso.line_width = 1.0f;
      cso.point_size = 1.0f;

      struct fd_ringbuffer *ring =
         __fd6_setup_rasterizer_stateobj<A8XX>(ctx, &cso, false, false);

      uint32_t vpc = ~0u, pc = ~0u, gras = ~0u;
      bool has_vpc = find_crb_reg(ring, VPC_RAST_CNTL(A8XX, POLYMODE6_POINTS).reg, &vpc);
      bool has_pc = find_crb_reg(ring, PC_DGEN_RAST_CNTL(A8XX, POLYMODE6_POINTS).reg, &pc);
      bool has_gras = find_crb_reg(ring, GRAS_RAST_CNTL(A8XX, POLYMODE6_POINTS).reg, &gras);

      printf("%s: vpc=%u pc=%u gras=%u\n", cases[i].label, vpc, pc, gras);
      char msg[96];
      snprintf(msg, sizeof(msg), "%s VPC_RAST_CNTL=%u", cases[i].label, cases[i].expect_vpc);
      check(msg, has_vpc && vpc == cases[i].expect_vpc);
      snprintf(msg, sizeof(msg), "%s PC_DGEN_RAST_CNTL=%u", cases[i].label, cases[i].expect_pc);
      check(msg, has_pc && pc == cases[i].expect_pc);
      snprintf(msg, sizeof(msg), "%s GRAS_RAST_CNTL=%u", cases[i].label, cases[i].expect_gras);
      check(msg, has_gras && gras == cases[i].expect_gras);

      stub_ring_destroy(ring);
      free(ctx);
      free(screen);
   }
}

/* 0049: imported linear textures with height % 4 != 0 must set sysmem_only
 * even when the underlying BO is larger than layout.size (e.g., an MTLBuffer
 * alias or multi-plane IOSurface), while 4-aligned heights keep GMEM eligible.
 */
static void
case_linear_import_sysmem(void)
{
   const struct fd_dev_id id = {.chip_id = 0xffff44050000ULL};
   struct fd_screen *screen = (struct fd_screen *)calloc(1, sizeof(*screen));
   screen->dev_id = &id;
   screen->info = fd_dev_info_raw(&id);
   fd6_resource_screen_init<A8XX>(&screen->base);

   enum backing { BUFFER, IOSURFACE, PADDED_SURFACE, PADDED_ALIAS, UBWC };
   struct {
      const char *label;
      enum pipe_format fmt;
      unsigned width;
      unsigned height;
      unsigned stride;
      uint32_t bo_size;
      bool expect_ok;
      bool expect_sysmem;
      backing storage = BUFFER;
   } cases[] = {
      /* 45x42 RGBA8888 inside a 1 MiB BO: layout.size (44*256=11264) < bo_size,
       * yet height 42 has no 4-row vertical padding in the caller's buffer.
       */
      {"odd-height-in-large-bo", PIPE_FORMAT_R8G8B8A8_UNORM, 45, 42, 256,
       1024 * 1024, true, true},
      /* 64x64 RGBA8888 inside a 1 MiB BO: height is 4-aligned, GMEM is safe. */
      {"aligned-height-in-large-bo", PIPE_FORMAT_R8G8B8A8_UNORM, 64, 64, 256,
       1024 * 1024, true, false},
      /* 45x42 RGBA16F inside a 16 KiB IOSurface (0005 case): rows_end=16128 <=
       * 16384 < layout.size=16896.
       */
      {"odd-height-end-of-bo", PIPE_FORMAT_R16G16B16A16_FLOAT, 45, 42, 384,
       16384, true, true},
#ifdef PIPE_RESOURCE_FLAG_FD_PADDED_IOSURFACE
      {"linear-bo-as-ubwc", PIPE_FORMAT_B8G8R8A8_UNORM, 1206, 2622, 4864,
       12763136, false, false, UBWC},
      {"ubwc-with-metadata", PIPE_FORMAT_B8G8R8A8_UNORM, 1206, 2622, 4864,
       12849152, true, false, UBWC},
      {"owned-page-tail", PIPE_FORMAT_B8G8R8A8_UNORM, 1206, 2622, 4864,
       12763136, true, false, PADDED_SURFACE},
      {"same-bo-no-tail-grant", PIPE_FORMAT_B8G8R8A8_UNORM, 1206, 2622, 4864,
       12763136, true, true, IOSURFACE},
      {"buffer-alias", PIPE_FORMAT_B8G8R8A8_UNORM, 1206, 2622, 4864,
       12763136, true, true, PADDED_ALIAS},
      {"short-page-tail", PIPE_FORMAT_B8G8R8A8_UNORM, 1206, 2622, 4864,
       12754944, true, true, PADDED_SURFACE},
#endif
   };

   for (unsigned i = 0; i < ARRAY_SIZE(cases); i++) {
      struct fd_bo bo = {};
      bo.size = cases[i].bo_size;

      struct fd_resource *rsc = (struct fd_resource *)calloc(1, sizeof(*rsc));
      rsc->b.b.screen = &screen->base;
      rsc->b.b.target = PIPE_TEXTURE_2D;
      rsc->b.b.format = cases[i].fmt;
      rsc->b.b.width0 = cases[i].width;
      rsc->b.b.height0 = cases[i].height;
      rsc->b.b.depth0 = 1;
      rsc->b.b.array_size = 1;
      rsc->b.b.last_level = 0;
      rsc->b.b.nr_samples = 0;
      rsc->b.b.bind = PIPE_BIND_RENDER_TARGET | PIPE_BIND_SAMPLER_VIEW;
      rsc->bo = &bo;

      struct winsys_handle wh = {};
      backing storage = cases[i].storage;
      wh.type = storage == BUFFER || storage == PADDED_ALIAS ? WINSYS_HANDLE_TYPE_KMS : WINSYS_HANDLE_TYPE_FD;
#ifdef PIPE_RESOURCE_FLAG_FD_PADDED_IOSURFACE
      if (storage == PADDED_SURFACE || storage == PADDED_ALIAS)
         rsc->b.b.flags |= PIPE_RESOURCE_FLAG_FD_PADDED_IOSURFACE;
#endif
      wh.stride = cases[i].stride;
      wh.offset = 0;
      wh.modifier = storage == UBWC ? DRM_FORMAT_MOD_QCOM_COMPRESSED : DRM_FORMAT_MOD_LINEAR;

      bool ok = screen->layout_resource_for_handle(rsc, &wh);
      printf("%s: ok=%d sysmem_only=%d layout.size=%llu bo_size=%u\n",
             cases[i].label, ok, rsc->sysmem_only,
             (unsigned long long)rsc->layout.size, bo.size);
      char msg[96];
      snprintf(msg, sizeof(msg), "%s import ok=%d", cases[i].label, cases[i].expect_ok);
      check(msg, ok == cases[i].expect_ok);
      snprintf(msg, sizeof(msg), "%s sysmem_only=%d", cases[i].label, cases[i].expect_sysmem);
      check(msg, rsc->sysmem_only == cases[i].expect_sysmem);
      free(rsc);
   }
   free(screen);
}

/* Pull in static prepare_tile_setup<CHIP> and emit_vsc_overflow_test from
 * fd6_gmem.cc without instantiating FD_GENX(fd6_gmem_init)'s full draw stack.
 */
#undef FD_GENX
#define FD_GENX(x)
#include "a6xx/fd6_gmem.cc"

/* 0052 (f968168a): fd6_fence_write<A8XX> must emit CACHE_FLUSH_TS with
 * write_enabled=1, 64-bit destination IOVA, and the 32-bit fence seqno, while
 * ordinary FD_CACHE_CLEAN keeps needs_seqno=false.
 */
static void
case_fence_write_a8xx(void)
{
   struct fd_bo bo = {};
   bo.iova = 0x500000000ULL;
   bo.size = 4096;

   struct fd_ringbuffer *ring = fd_ringbuffer_new_object(NULL, 256);
   {
      fd_cs cs(ring);
      fd6_fence_write<A8XX>(cs, 0xdeadbeefu, &bo, 0x40);
   }

   unsigned dwords = (unsigned)(ring->cur - ring->start);
   bool has_addr_lo = dwords >= 5 && ring->start[2] == 0x00000040u;
   bool has_addr_hi = dwords >= 5 && ring->start[3] == 0x00000005u;
   bool has_seqno = dwords >= 5 && ring->start[4] == 0xdeadbeefu;
   bool cache_clean_plain = !fd_gpu_events<A8XX>[FD_CACHE_CLEAN].needs_seqno;

   printf("fence-write-a8xx: dwords=%u has_seqno=%d clean_plain=%d\n",
          dwords, has_seqno, cache_clean_plain);
   check("fd6_fence_write<A8XX> emits 5-dword timestamped event packet",
         dwords == 5 && has_addr_lo && has_addr_hi && has_seqno);
   check("ordinary FD_CACHE_CLEAN<A8XX> keeps needs_seqno=false",
         cache_clean_plain);

   stub_ring_destroy(ring);
}

static unsigned
extract_event_writes(const struct fd_ringbuffer *ring, uint32_t *events, unsigned cap)
{
   if (!ring)
      return 0;
   unsigned count = 0;
   const uint32_t *p = ring->start;
   const uint32_t *end = ring->cur;
   while (p < end) {
      uint32_t hdr = *p;
      if ((hdr >> 28) == 7) {
         uint32_t opc = (hdr >> 16) & 0x7f;
         uint32_t cnt = hdr & 0x7fff;
         if (opc == CP_EVENT_WRITE && cnt >= 1 && p + 1 < end && count < cap)
            events[count++] = p[1] & 0xff;
         p += 1 + cnt;
      } else if ((hdr >> 28) == 4) {
         uint32_t cnt = hdr & 0x7f;
         p += 1 + cnt;
      } else {
         p++;
      }
   }
   return count;
}

/* 0052 (313d972d + c51e70c3): GMEM fb_read batches synchronize tile_loads and
 * subpass_clears with CCU_RESOLVE_CLEAN + DUMMY_EVENT + SUBPASS_SLICE_FENCE +
 * DUMMY_EVENT on A8XX, and emit_vsc_overflow_test tags VSC_PRIM_STRM with 3.
 */
static void
case_gmem_fb_read_and_vsc(void)
{
   const struct fd_dev_id id = {.chip_id = 0xffff44050000ULL};
   struct fd_screen *screen = (struct fd_screen *)calloc(1, sizeof(*screen));
   screen->dev_id = &id;
   screen->info = fd_dev_info_raw(&id);

   struct fd_bo control_bo = {};
   control_bo.iova = 0x600000000ULL;
   control_bo.size = 4096;

   struct fd6_context *fd6_ctx = (struct fd6_context *)calloc(1, sizeof(*fd6_ctx));
   fd6_ctx->base.screen = screen;
   fd6_ctx->control_mem = &control_bo;
   fd6_ctx->vsc_draw_strm_pitch = 0x1000;
   fd6_ctx->vsc_prim_strm_pitch = 0x2000;

   /* 1. FD_GMEM_FB_READ with color restore and no fast clear -> barrier in tile_loads */
   struct fd_batch *batch = (struct fd_batch *)calloc(1, sizeof(*batch));
   struct fd_batch_subpass *subpass = (struct fd_batch_subpass *)calloc(1, sizeof(*subpass));
   batch->ctx = &fd6_ctx->base;
   batch->gmem_reason = FD_GMEM_FB_READ;
   batch->restore = FD_BUFFER_COLOR;
   list_inithead(&batch->subpasses);
   list_addtail(&subpass->node, &batch->subpasses);

   prepare_tile_setup<A8XX>(batch);
   uint32_t ev[8] = {};
   unsigned n_loads = extract_event_writes(batch->tile_loads, ev, ARRAY_SIZE(ev));
   printf("gmem-fb-read: loads_events=%u\n", n_loads);
   check("tile_loads emits 4-event A8XX fb_read barrier",
         n_loads == 4 &&
         ev[0] == CCU_RESOLVE_CLEAN &&
         ev[1] == DUMMY_EVENT &&
         ev[2] == SUBPASS_SLICE_FENCE &&
         ev[3] == DUMMY_EVENT);
   if (batch->tile_loads)
      stub_ring_destroy(batch->tile_loads);

   /* 2. FD_GMEM_FB_READ with color fast clear -> skip tile_loads barrier, emit in subpass_clears */
   memset(batch, 0, sizeof(*batch));
   memset(subpass, 0, sizeof(*subpass));
   batch->ctx = &fd6_ctx->base;
   batch->gmem_reason = FD_GMEM_FB_READ;
   batch->restore = FD_BUFFER_COLOR;
   subpass->fast_cleared = FD_BUFFER_COLOR;
   list_inithead(&batch->subpasses);
   list_addtail(&subpass->node, &batch->subpasses);

   prepare_tile_setup<A8XX>(batch);
   unsigned n_loads_fc = extract_event_writes(batch->tile_loads, ev, ARRAY_SIZE(ev));
   unsigned n_clears_fc = extract_event_writes(subpass->subpass_clears, ev, ARRAY_SIZE(ev));
   printf("gmem-fb-read-fastclear: loads_events=%u clears_events=%u\n",
          n_loads_fc, n_clears_fc);
   check("tile_loads skips redundant barrier when first subpass fast-clears color",
         n_loads_fc == 0);
   check("subpass_clears emits 4-event A8XX fb_read barrier",
         n_clears_fc == 4 &&
         ev[0] == CCU_RESOLVE_CLEAN &&
         ev[1] == DUMMY_EVENT &&
         ev[2] == SUBPASS_SLICE_FENCE &&
         ev[3] == DUMMY_EVENT);
   if (batch->tile_loads)
      stub_ring_destroy(batch->tile_loads);
   if (subpass->subpass_clears)
      stub_ring_destroy(subpass->subpass_clears);

   /* 3. Non-fb_read batch emits zero fbfetch barriers */
   memset(batch, 0, sizeof(*batch));
   memset(subpass, 0, sizeof(*subpass));
   batch->ctx = &fd6_ctx->base;
   batch->gmem_reason = FD_GMEM_CLEARS_DEPTH_STENCIL;
   batch->restore = FD_BUFFER_COLOR;
   subpass->fast_cleared = FD_BUFFER_COLOR;
   list_inithead(&batch->subpasses);
   list_addtail(&subpass->node, &batch->subpasses);
   prepare_tile_setup<A8XX>(batch);
   check("non-fb_read batch emits no fbfetch barriers",
         extract_event_writes(batch->tile_loads, ev, ARRAY_SIZE(ev)) == 0 &&
         extract_event_writes(subpass->subpass_clears, ev, ARRAY_SIZE(ev)) == 0);
   if (batch->tile_loads)
      stub_ring_destroy(batch->tile_loads);
   if (subpass->subpass_clears)
      stub_ring_destroy(subpass->subpass_clears);

   /* 4. emit_vsc_overflow_test writes 1 + draw_pitch and 3 + prim_pitch */
   struct fd_gmem_stateobj gmem_state = {};
   gmem_state.num_vsc_pipes = 1;
   memset(batch, 0, sizeof(*batch));
   batch->ctx = &fd6_ctx->base;
   batch->gmem_state = &gmem_state;
   batch->gmem = fd_ringbuffer_new_object(NULL, 256);

   emit_vsc_overflow_test(batch);
   unsigned gmem_dwords = (unsigned)(batch->gmem->cur - batch->gmem->start);
   /* Two 9-dword CP_COND_WRITE5 packets followed by 1-dword CP_WAIT_MEM_WRITES. */
   uint32_t draw_data = gmem_dwords >= 18 ? batch->gmem->start[8] : 0;
   uint32_t prim_data = gmem_dwords >= 18 ? batch->gmem->start[17] : 0;
   printf("vsc-overflow: draw_tag=%u prim_tag=%u\n",
          draw_data & 0x3, prim_data & 0x3);
   check("VSC_DRAW_STRM overflow tag is 1 + pitch",
         draw_data == 1 + fd6_ctx->vsc_draw_strm_pitch);
   check("VSC_PRIM_STRM overflow tag is 3 + pitch",
         prim_data == 3 + fd6_ctx->vsc_prim_strm_pitch);

   stub_ring_destroy(batch->gmem);
   free(subpass);
   free(batch);
   free(fd6_ctx);
   free(screen);
}

/* 0052 (2d2b3a98 + 466b755b): A8XX buffer descriptors encode full 32-bit
 * NUM_ELEMENTS in word 2, and fd6_layout_resource rejects > 4 GiB textures.
 */
static void
case_buffer_view_and_4gib(void)
{
   uint32_t desc[FDL6_TEX_CONST_DWORDS] = {};
   const uint8_t swiz[4] = {PIPE_SWIZZLE_X, PIPE_SWIZZLE_Y, PIPE_SWIZZLE_Z, PIPE_SWIZZLE_W};
   fdl6_buffer_view_init<A8XX>(desc, PIPE_FORMAT_R8_UINT, swiz,
                               0x100000000ULL, 0x50000000u, 1,
                               FDL_SSBO_EMULATION_DISABLED);
   bool word2_match = desc[2] == 0x50000000u;
   printf("buffer-view-a8xx: word2=%#x word2_match=%d\n", desc[2], word2_match);
   check("A8XX buffer descriptor word 2 holds full 32-bit NUM_ELEMENTS", word2_match);

   const struct fd_dev_id id = {.chip_id = 0xffff44050000ULL};
   struct fd_screen *screen = (struct fd_screen *)calloc(1, sizeof(*screen));
   screen->dev_id = &id;
   screen->info = fd_dev_info_raw(&id);
   fd6_resource_screen_init<A8XX>(&screen->base);

   struct fd_resource *rsc = (struct fd_resource *)calloc(1, sizeof(*rsc));
   rsc->b.b.screen = &screen->base;
   rsc->b.b.target = PIPE_TEXTURE_2D_ARRAY;
   rsc->b.b.format = PIPE_FORMAT_R32G32B32A32_FLOAT;
   rsc->b.b.width0 = 8192;
   rsc->b.b.height0 = 8192;
   rsc->b.b.depth0 = 1;
   rsc->b.b.array_size = 5; /* 5 GiB > UINT32_MAX, low 32 bits = 1 GiB != 0 */
   rsc->b.b.last_level = 0;
   rsc->b.b.bind = PIPE_BIND_SAMPLER_VIEW;

   uint32_t sz = screen->layout_resource(rsc, FD_LAYOUT_LINEAR);
   printf("texture-4gib-guard: layout.size=%llu returned_size=%u\n",
          (unsigned long long)rsc->layout.size, sz);
   check("fd6_layout_resource rejects >4 GiB layout with 0 instead of truncating",
         rsc->layout.size > UINT32_MAX && sz == 0);

   free(rsc);
   free(screen);
}

int
main(int argc, char **argv)
{
   if (argc != 2) {
      fprintf(stderr, "usage: %s <case>\n", argv[0]);
      return 2;
   }
   if (!strcmp(argv[1], "rasterizer-quirk")) {
      case_rasterizer_quirk();
   } else if (!strcmp(argv[1], "linear-import-sysmem")) {
      case_linear_import_sysmem();
   } else if (!strcmp(argv[1], "fence-write-a8xx")) {
      case_fence_write_a8xx();
   } else if (!strcmp(argv[1], "gmem-fb-read-and-vsc")) {
      case_gmem_fb_read_and_vsc();
   } else if (!strcmp(argv[1], "buffer-view-and-4gib")) {
      case_buffer_view_and_4gib();
   } else {
      fprintf(stderr, "unknown case %s\n", argv[1]);
      return 2;
   }
   printf("%s failures=%u\n", argv[1], failures);
   return failures ? 1 : 0;
}

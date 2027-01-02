/* SPDX-License-Identifier: MIT */

/* Host regression cases for rebase-26/0041-0048 and 0053-0055. Each case runs
 * in its own process, named by argv[1], because the unpatched compiler ends
 * the process in some of them.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "compiler/glsl_types.h"
#include "ir3.h"
#include "ir3_compiler.h"
#include "ir3_context.h"
#include "ir3_nir.h"
#include "ir3_shader.h"

/* Satisfy references from the full K90 patch stack (0012, 0024) when linked
 * standalone against libfreedreno_ir3 without libfreedreno_drm or air.
 */
struct fd_bo;
void fd_bo_del(struct fd_bo *bo);
void
fd_bo_del(struct fd_bo *bo)
{
   (void)bo;
}

void rwa_copy_rect_guard(const void *src, long stride, unsigned rows, unsigned len);
void
rwa_copy_rect_guard(const void *src, long stride, unsigned rows, unsigned len)
{
   (void)src;
   (void)stride;
   (void)rows;
   (void)len;
}

static unsigned failures;

static void
check(const char *name, bool pass)
{
   printf("%s: %s\n", pass ? "PASS" : "FAIL", name);
   failures += !pass;
}

static struct ir3_compiler *
a830(void)
{
   const struct fd_dev_id id = {.chip_id = 0xffff44050000};
   return ir3_compiler_create(NULL, &id, fd_dev_info_raw(&id),
                              &(struct ir3_compiler_options){.disable_cache = true});
}

static struct ir3_shader *
finish_shader(struct ir3_compiler *compiler, nir_builder *b)
{
   if (b->shader->info.stage == MESA_SHADER_COMPUTE)
      NIR_PASS(_, b->shader, nir_lower_compute_system_values, NULL);
   nir_shader_gather_info(b->shader, nir_shader_get_entrypoint(b->shader));
   nir_validate_shader(b->shader, "ir3-a830-fixes input");
   struct ir3_shader_options options = {0};
   ir3_finalize_nir(compiler, &options.nir_options, b->shader);
   struct ir3_shader *shader = ir3_shader_from_nir(compiler, b->shader, &options);
   ir3_nir_post_finalize(shader);
   return shader;
}

/* What create_variant() sets up, for a variant whose ir3 the case reads afterwards. */
static struct ir3_shader_variant *
new_variant(struct ir3_compiler *compiler, struct ir3_shader *shader)
{
   nir_shader *nir = shader->nir;
   struct ir3_shader_variant *v = rzalloc(NULL, struct ir3_shader_variant);
   v->compiler = compiler;
   v->shader = shader;
   v->shader_id = shader->id;
   v->type = nir->info.stage;
   v->mergedregs = compiler->mergedregs;
   v->name = ralloc_strdup(v, nir->info.name);
   v->const_state = rzalloc(v, struct ir3_const_state);
   v->const_state->consts_ubo.idx = -1;
   v->const_state->driver_params_ubo.idx = -1;
   v->const_state->primitive_map_ubo.idx = -1;
   v->const_state->primitive_param_ubo.idx = -1;
   v->const_state->num_app_ubos = MAX2(1, nir->info.num_ubos);
   if (mesa_shader_stage_is_compute(v->type)) {
      v->cs.force_linear_dispatch = shader->cs.force_linear_dispatch;
      for (unsigned i = 0; i < 3; i++)
         v->local_size[i] = nir->info.workgroup_size[i];
      v->local_size_variable = nir->info.workgroup_size_variable;
   }
   return v;
}

static struct ir3_shader_variant *
compile(struct ir3_compiler *compiler, struct ir3_shader *shader)
{
   struct ir3_shader_variant *v = new_variant(compiler, shader);
   int ret = ir3_compile_shader_nir(compiler, shader, v);
   check("shader compiles", ret == 0);
   if (ret) {
      ralloc_free(v);
      return NULL;
   }
   void *binary = ir3_shader_assemble(v);
   check("shader assembles", binary != NULL);
   if (binary)
      ir3_shader_disasm(v, binary, stdout);
   return v;
}

static unsigned
count_opc(struct ir3_shader_variant *v, opc_t opc)
{
   unsigned n = 0;
   foreach_block (block, &v->ir->block_list) {
      foreach_instr (instr, &block->instr_list)
         n += instr->opc == opc;
   }
   return n;
}

static nir_builder
compute_builder(struct ir3_compiler *compiler, const char *name)
{
   nir_builder b = nir_builder_init_simple_shader(
      MESA_SHADER_COMPUTE, ir3_get_compiler_options(compiler), "%s", name);
   b.shader->info.workgroup_size[0] = 64;
   b.shader->info.workgroup_size[1] = 1;
   b.shader->info.workgroup_size[2] = 1;
   b.shader->info.num_ssbos = 1;
   return b;
}

static void
store_result(nir_builder *b, nir_def *value)
{
   nir_def *offset = nir_imul_imm(b, nir_load_local_invocation_index(b),
                                  value->num_components * 4);
   nir_store_ssbo(b, value, nir_imm_int(b, 0), offset,
                  .write_mask = BITFIELD_MASK(value->num_components), .align_mul = 4);
}

/* 0041: (last) belongs to general registers only. */
static void
case_last_use(struct ir3_compiler *compiler)
{
   nir_builder b = nir_builder_init_simple_shader(
      MESA_SHADER_FRAGMENT, ir3_get_compiler_options(compiler), "last_use");
   nir_def *in = nir_load_input(&b, 2, 32, nir_imm_int(&b, 0), .base = 0,
      .dest_type = nir_type_float32,
      .io_semantics = {.location = VARYING_SLOT_VAR0, .num_slots = 1});
   b.shader->num_inputs = 1;
   /* kill reads p0; a dynamically indexed local array goes through a0.x. */
   nir_terminate_if(&b, nir_flt(&b, nir_channel(&b, in, 0), nir_imm_float(&b, 0.25)));
   nir_variable *arr = nir_local_variable_create(
      b.impl, glsl_array_type(glsl_float_type(), 4, 0), "arr");
   for (unsigned i = 0; i < 4; i++) {
      nir_deref_instr *elem = nir_build_deref_array_imm(&b, nir_build_deref_var(&b, arr), i);
      nir_store_deref(&b, elem, nir_fadd_imm(&b, nir_channel(&b, in, 0), (float)i), 1);
   }
   nir_def *index = nir_iand_imm(&b, nir_f2u32(&b, nir_channel(&b, in, 1)), 3);
   nir_deref_instr *dyn = nir_build_deref_array(&b, nir_build_deref_var(&b, arr), index);
   nir_def *c = nir_load_deref(&b, dyn);
   nir_store_output(&b, nir_fadd(&b, nir_channel(&b, in, 0), c), nir_imm_int(&b, 0),
      .base = 0, .write_mask = 1, .src_type = nir_type_float32,
      .io_semantics = {.location = FRAG_RESULT_DATA0, .num_slots = 1});
   b.shader->num_outputs = 1;

   struct ir3_shader *shader = finish_shader(compiler, &b);
   struct ir3_shader_variant *v = compile(compiler, shader);
   if (v) {
      unsigned special = 0, special_last = 0;
      foreach_block (block, &v->ir->block_list) {
         foreach_instr (instr, &block->instr_list) {
            foreach_src (src, instr) {
               if (src->flags & (IR3_REG_IMMED | IR3_REG_CONST) || is_reg_gpr(src))
                  continue;
               special++;
               special_last += !!(src->flags & IR3_REG_LAST_USE);
            }
         }
      }
      printf("last-use: special sources=%u with (last)=%u\n", special, special_last);
      check("the shader reads a predicate or address register", special > 0);
      check("no predicate or address source carries (last)", special_last == 0);
      ralloc_free(v);
   }
   ir3_shader_destroy(shader);
}

/* 0042: a compile the backend cannot handle fails the variant and leaves the process. */
static void
case_fail_compile(struct ir3_compiler *compiler)
{
   nir_builder b = compute_builder(compiler, "unhandled");
   store_result(&b, nir_load_ray_launch_id(&b));
   struct ir3_shader *shader = finish_shader(compiler, &b);
   struct ir3_shader_key key = {0};
   struct ir3_shader_variant *v =
      ir3_shader_get_variant(shader, &key, false, false, NULL, NULL);
   check("an unhandled intrinsic gives no variant", v == NULL);
   v = ir3_shader_get_variant(shader, &key, false, false, NULL, NULL);
   check("asking again gives no variant either", v == NULL);
   ir3_shader_destroy(shader);
   printf("fail-compile: process still running\n");
}

/* 0042: a shader whose loop never ends fails cleanly instead of hitting UNREACHABLE. */
static void
case_fail_infinite_loop(struct ir3_compiler *compiler)
{
   nir_builder b = compute_builder(compiler, "infinite_loop");
   nir_loop *loop = nir_push_loop(&b);
   {
      store_result(&b, nir_imm_int(&b, 1));
   }
   nir_pop_loop(&b, loop);
   struct ir3_shader *shader = finish_shader(compiler, &b);
   struct ir3_shader_key key = {0};
   struct ir3_shader_variant *v =
      ir3_shader_get_variant(shader, &key, false, false, NULL, NULL);
   check("an infinite-loop shader gives no variant", v == NULL);
   ir3_shader_destroy(shader);
   printf("fail-infinite-loop: process still running\n");
}

/* 0042: a fixed workgroup with barrier that cannot fit returns 0 instead of exit(1);
 * a variable workgroup lets the caller bound the size instead of failing.
 */
static void
case_fail_max_waves(struct ir3_compiler *compiler)
{
   struct ir3_shader_variant v = {0};
   v.compiler = compiler;
   v.type = MESA_SHADER_COMPUTE;
   v.name = "barrier_too_deep";
   v.has_barrier = true;
   v.branchstack = compiler->branchstack_size;
   v.local_size[0] = 1024;
   v.local_size[1] = 1;
   v.local_size[2] = 1;

   v.local_size_variable = false;
   unsigned fixed_waves = ir3_get_reg_independent_max_waves(&v, false);
   printf("fail-max-waves: fixed=%u\n", fixed_waves);
   check("fixed workgroup exceeding branchstack waves returns 0", fixed_waves == 0);

   v.local_size_variable = true;
   unsigned var_waves = ir3_get_reg_independent_max_waves(&v, false);
   printf("fail-max-waves: variable=%u\n", var_waves);
   check("variable workgroup still reports available waves", var_waves > 0);
}

static nir_def *
txd_2d(nir_builder *b, nir_def *coord, nir_def *ddx, nir_def *ddy)
{
   nir_tex_instr *tex = nir_tex_instr_create(b->shader, 3);
   tex->op = nir_texop_txd;
   tex->sampler_dim = GLSL_SAMPLER_DIM_2D;
   tex->dest_type = nir_type_float32;
   tex->coord_components = 2;
   tex->texture_index = 0;
   tex->sampler_index = 0;
   tex->src[0] = nir_tex_src_for_ssa(nir_tex_src_coord, coord);
   tex->src[1] = nir_tex_src_for_ssa(nir_tex_src_ddx, ddx);
   tex->src[2] = nir_tex_src_for_ssa(nir_tex_src_ddy, ddy);
   nir_def_init(&tex->instr, &tex->def, 4, 32);
   nir_builder_instr_insert(b, &tex->instr);
   BITSET_SET(b->shader->info.textures_used, 0);
   BITSET_SET(b->shader->info.samplers_used, 0);
   b->shader->info.num_textures = 1;
   return &tex->def;
}

/* 0043: in a compute shader each thread's explicit gradient is its own. */
static void
case_samgq(struct ir3_compiler *compiler)
{
   nir_builder b = compute_builder(compiler, "compute_txd");
   nir_def *id = nir_u2f32(&b, nir_load_local_invocation_index(&b));
   nir_def *coord = nir_vec2(&b, nir_fmul_imm(&b, id, 1.0 / 64), nir_imm_float(&b, 0.5));
   nir_def *ddx = nir_vec2(&b, nir_fmul_imm(&b, id, 1.0 / 256), nir_imm_float(&b, 0));
   nir_def *ddy = nir_vec2(&b, nir_imm_float(&b, 0), nir_fmul_imm(&b, id, 1.0 / 512));
   store_result(&b, txd_2d(&b, coord, ddx, ddy));
   struct ir3_shader *shader = finish_shader(compiler, &b);
   struct ir3_shader_variant *v = compile(compiler, shader);
   if (v) {
      unsigned samgq = count_opc(v, OPC_SAMGQ);
      unsigned samgp = count_opc(v, OPC_SAMGP0) + count_opc(v, OPC_SAMGP1) +
                       count_opc(v, OPC_SAMGP2) + count_opc(v, OPC_SAMGP3);
      printf("samgq: samgq=%u samgp0-3=%u\n", samgq, samgp);
      check("no samgq is left in the compute shader", samgq == 0);
      check("the gradients are taken per thread by samgp0-3", samgp == 4);
      ralloc_free(v);
   }
   ir3_shader_destroy(shader);
}

/* 0044: a constant range that starts more than 1 KiB into a 64-bit base. */
static void
case_ubo64(struct ir3_compiler *compiler)
{
   nir_builder b = compute_builder(compiler, "global_const_2k");
   b.shader->info.num_ubos = 1;
   nir_def *words = nir_load_ubo(&b, 2, 32, nir_imm_int(&b, 0), nir_imm_int(&b, 0),
                                 .align_mul = 8, .range = 8);
   nir_def *base = nir_pack_64_2x32(&b, words);
   nir_def *value = nir_load_global_offset(&b, 4, 32, base, nir_imm_int(&b, 2048),
      .access = ACCESS_NON_WRITEABLE | ACCESS_CAN_SPECULATE | ACCESS_CAN_REORDER,
      .align_mul = 16);
   store_result(&b, value);
   struct ir3_shader *shader = finish_shader(compiler, &b);
   struct ir3_shader_variant *v = compile(compiler, shader);
   if (v) {
      unsigned ldgk = count_opc(v, OPC_LDG_K);
      printf("ubo64: ldg.k=%u\n", ldgk);
      check("the range is copied to constants by ldg.k", ldgk >= 1);
      ralloc_free(v);
   }
   ir3_shader_destroy(shader);
}

static unsigned
count_64bit_phis(nir_shader *s)
{
   unsigned n = 0;
   nir_foreach_function_impl (impl, s) {
      nir_foreach_block (block, impl) {
         nir_foreach_phi (phi, block)
            n += phi->def.bit_size == 64;
      }
   }
   return n;
}

/* 0045: an address that a loop advances stays a pair of 32-bit phis. */
static void
case_phi64(struct ir3_compiler *compiler)
{
   nir_builder b = compute_builder(compiler, "loop_pointer");
   b.shader->info.num_ubos = 1;
   nir_def *params = nir_load_ubo(&b, 3, 32, nir_imm_int(&b, 0), nir_imm_int(&b, 0),
                                  .align_mul = 16, .range = 12);
   nir_variable *ptr = nir_local_variable_create(b.impl, glsl_uint64_t_type(), "ptr");
   nir_variable *i = nir_local_variable_create(b.impl, glsl_uint_type(), "i");
   /* Constant initial 64-bit address above 4 GiB triggers opt_split_alu_of_phi
    * on pack_64_2x32_split in nir_opt_if() unless nir_opt_if_avoid_64bit_phis
    * is set.
    */
   nir_store_var(&b, ptr, nir_imm_int64(&b, 0x100000000ULL), 1);
   nir_store_var(&b, i, nir_imm_int(&b, 0), 1);
   nir_loop *loop = nir_push_loop(&b);
   {
      nir_def *iv = nir_load_var(&b, i);
      nir_break_if(&b, nir_uge(&b, iv, nir_channel(&b, params, 2)));
      nir_def *p = nir_load_var(&b, ptr);
      nir_def *x = nir_load_global(&b, 1, 32, p, .align_mul = 4);
      nir_store_global(&b, nir_iadd_imm(&b, x, 1), p, .write_mask = 1, .align_mul = 4);
      nir_store_var(&b, ptr, nir_iadd_imm(&b, p, 16), 1);
      nir_store_var(&b, i, nir_iadd_imm(&b, iv, 1), 1);
   }
   nir_pop_loop(&b, loop);
   NIR_PASS(_, b.shader, nir_lower_vars_to_ssa);
   struct ir3_shader *shader = finish_shader(compiler, &b);

   struct ir3_shader_variant *v = new_variant(compiler, shader);
   struct ir3_context *ctx = ir3_context_init(compiler, shader, v);
   check("the backend's NIR is built", ctx != NULL);
   if (ctx) {
      unsigned phis = count_64bit_phis(ctx->s);
      printf("phi64: 64-bit phis handed to the backend=%u\n", phis);
      if (phis)
         nir_print_shader(ctx->s, stdout);
      check("no 64-bit phi reaches the backend", phis == 0);
      ir3_context_free(ctx);
   }
   ralloc_free(v);
   v = compile(compiler, shader);
   ralloc_free(v);
   ir3_shader_destroy(shader);
}

/* 0046: the lane of a compute thread comes from the hardware. */
static void
case_fiber(struct ir3_compiler *compiler)
{
   nir_builder b = compute_builder(compiler, "subgroup_invocation");
   store_result(&b, nir_load_subgroup_invocation(&b));
   struct ir3_shader *shader = finish_shader(compiler, &b);
   struct ir3_shader_variant *v = compile(compiler, shader);
   if (v) {
      unsigned fiber = count_opc(v, OPC_GETFIBERID);
      printf("fiber: getfiberid=%u\n", fiber);
      check("the lane is read with getfiberid", fiber >= 1);
      ralloc_free(v);
   }
   ir3_shader_destroy(shader);
}

/* 0047: the instruction behind a backward branch is where waiting fibers resume. */
static void
case_loop_exit_jp(struct ir3_compiler *compiler)
{
   nir_builder b = compute_builder(compiler, "scan_at_end_of_if");
   nir_def *id = nir_load_local_invocation_index(&b);
   nir_def *r;
   nir_push_if(&b, nir_ult_imm(&b, id, 40));
   nir_def *scan = nir_inclusive_scan(&b, id, .reduction_op = nir_op_iadd);
   nir_push_else(&b, NULL);
   nir_def *zero = nir_imm_int(&b, 0);
   nir_pop_if(&b, NULL);
   r = nir_if_phi(&b, scan, zero);
   store_result(&b, r);
   struct ir3_shader *shader = finish_shader(compiler, &b);
   struct ir3_shader_variant *v = compile(compiler, shader);
   if (v) {
      unsigned backward = 0, missing = 0;
      struct ir3_instruction *prev = NULL;
      foreach_block (block, &v->ir->block_list) {
         foreach_instr (instr, &block->instr_list) {
            if (prev) {
               struct ir3_block *target = prev->cat0.target;
               struct ir3_instruction *first =
                  list_is_empty(&target->instr_list) ? NULL :
                  list_first_entry(&target->instr_list, struct ir3_instruction, node);
               if (first && first->ip <= prev->ip) {
                  backward++;
                  if (!(instr->flags & IR3_INSTR_JP)) {
                     missing++;
                     printf("no (jp) behind the backward branch at ip %u\n", prev->ip);
                  }
               }
            }
            prev = is_flow(instr) && instr->cat0.target ? instr : NULL;
         }
      }
      printf("loop-exit-jp: backward branches=%u without (jp) behind=%u\n", backward, missing);
      check("the scan loop branches backwards", backward >= 1);
      check("every backward branch is followed by (jp)", missing == 0);
      ralloc_free(v);
   }
   ir3_shader_destroy(shader);
}

/* 0053 (1af2863): A830 dual-wave dispatch requires wave-pair reconvergence on
 * vertex shaders so wave-uniform subgroup branches receive (jp) markers.
 */
static void
case_vs_reconvergence(struct ir3_compiler *compiler)
{
   nir_builder b = nir_builder_init_simple_shader(
      MESA_SHADER_VERTEX, ir3_get_compiler_options(compiler), "vs_dual_wave_jp");
   nir_def *vid = nir_load_vertex_id_zero_base(&b);
   nir_def *first_vid = nir_read_first_invocation(&b, vid);
   nir_def *pos;
   nir_push_if(&b, nir_ult_imm(&b, first_vid, 16));
   nir_def *p0 = nir_vec4(&b, nir_u2f32(&b, vid), nir_imm_float(&b, 1.0f),
                          nir_imm_float(&b, 0.0f), nir_imm_float(&b, 1.0f));
   nir_push_else(&b, NULL);
   nir_def *p1 = nir_vec4(&b, nir_u2f32(&b, vid), nir_imm_float(&b, -1.0f),
                          nir_imm_float(&b, 0.0f), nir_imm_float(&b, 1.0f));
   nir_pop_if(&b, NULL);
   pos = nir_if_phi(&b, p0, p1);
   nir_store_output(&b, pos, nir_imm_int(&b, 0),
      .base = 0, .write_mask = 0xf, .src_type = nir_type_float32,
      .io_semantics = {.location = VARYING_SLOT_POS, .num_slots = 1});
   b.shader->num_outputs = 1;

   struct ir3_shader *shader = finish_shader(compiler, &b);
   struct ir3_shader_variant *v = compile(compiler, shader);
   if (v) {
      unsigned wave_rp = 0, jp_count = 0;
      foreach_block (block, &v->ir->block_list) {
         wave_rp += block->wave_reconvergence_point;
         foreach_instr (instr, &block->instr_list)
            jp_count += !!(instr->flags & IR3_INSTR_JP);
      }
      printf("vs-reconvergence: wave_rp=%u jp=%u branchstack=%u\n",
             wave_rp, jp_count, v->branchstack);
      check("VS computes wave_reconvergence_point under dual-wave dispatch",
            wave_rp >= 1);
      check("VS emits (jp) across wave-uniform branch", jp_count >= 1);
      ralloc_free(v);
   }
   ir3_shader_destroy(shader);
}

/* 0053 (906e07e): A830 splits 2-component 32-bit readonly isam.v into two
 * scalar reads (carrying imm_offset == 255 + 1 into coords) while leaving
 * 4-component isam.v intact.
 */
static void
case_isam_v_split(struct ir3_compiler *compiler)
{
   nir_builder b = compute_builder(compiler, "isam_v_split_a830");
   nir_def *base_off = nir_imul_imm(&b, nir_load_local_invocation_index(&b), 16);
   nir_def *v2_a = nir_load_ssbo(&b, 2, 32, nir_imm_int(&b, 0), base_off,
      .access = ACCESS_NON_WRITEABLE | ACCESS_CAN_REORDER, .align_mul = 8);
   nir_def *v2_b = nir_load_ssbo(&b, 2, 32, nir_imm_int(&b, 0),
      nir_iadd_imm(&b, base_off, 255 * 4),
      .access = ACCESS_NON_WRITEABLE | ACCESS_CAN_REORDER, .align_mul = 4);
   nir_def *v4 = nir_load_ssbo(&b, 4, 32, nir_imm_int(&b, 0),
      nir_iadd_imm(&b, base_off, 32),
      .access = ACCESS_NON_WRITEABLE | ACCESS_CAN_REORDER, .align_mul = 16);
   nir_def *sum2 = nir_iadd(&b, v2_a, v2_b);
   store_result(&b, nir_vec4(&b,
      nir_iadd(&b, nir_channel(&b, sum2, 0), nir_channel(&b, v4, 0)),
      nir_iadd(&b, nir_channel(&b, sum2, 1), nir_channel(&b, v4, 1)),
      nir_channel(&b, v4, 2), nir_channel(&b, v4, 3)));

   struct ir3_shader *shader = finish_shader(compiler, &b);
   struct ir3_shader_variant *v = compile(compiler, shader);
   if (v) {
      unsigned isam_x = 0, isam_xy = 0, isam_xyzw = 0, bad_imm = 0;
      foreach_block (block, &v->ir->block_list) {
         foreach_instr (instr, &block->instr_list) {
            if (instr->opc != OPC_ISAM || !(instr->flags & IR3_INSTR_V))
               continue;
            unsigned mask = instr->dsts[0]->wrmask;
            if (mask == 0x1)
               isam_x++;
            else if (mask == 0x3)
               isam_xy++;
            else if (mask == 0xf)
               isam_xyzw++;
            if ((instr->flags & IR3_INSTR_IMM_OFFSET) &&
                instr->srcs_count > 2 &&
                (instr->srcs[2]->flags & IR3_REG_IMMED) &&
                instr->srcs[2]->uim_val > 255)
               bad_imm++;
         }
      }
      printf("isam-v-split: isam_xy=%u isam_x=%u isam_xyzw=%u bad_imm=%u\n",
             isam_xy, isam_x, isam_xyzw, bad_imm);
      check("no 2-component 32-bit isam.v remains on A830", isam_xy == 0);
      check("two vec2 loads become four scalar isam.v loads", isam_x == 4);
      check("vec4 isam.v remains vectorized", isam_xyzw == 1);
      check("8-bit immediate offset never exceeds 255", bad_imm == 0);
      ralloc_free(v);
   }
   ir3_shader_destroy(shader);
}

/* 0054 (9b0a38ca): 1-bit boolean shfl and movs results must be masked with 1
 * so inactive lanes cannot leak non-0/1 bits into ior-lowered selects.
 */
static void
case_bool_subgroup_norm(struct ir3_compiler *compiler)
{
   nir_builder b = compute_builder(compiler, "bool_shfl_movs");
   nir_def *id = nir_load_local_invocation_index(&b);
   nir_def *val = nir_uge_imm(&b, nir_load_ssbo(&b, 1, 32, nir_imm_int(&b, 0),
                                                nir_imul_imm(&b, id, 4), .align_mul = 4), 10);
   nir_def *guard = nir_ieq_imm(&b, id, 0);
   nir_def *shuf = nir_shuffle_up(&b, val, nir_imm_int(&b, 1));
   nir_def *bcast = nir_read_invocation(&b, val, nir_imm_int(&b, 3));
   nir_def *sel1 = nir_bcsel(&b, guard, nir_imm_true(&b), shuf);
   nir_def *sel2 = nir_bcsel(&b, guard, nir_imm_true(&b), bcast);
   store_result(&b, nir_vec2(&b, nir_b2i32(&b, sel1), nir_b2i32(&b, sel2)));

   struct ir3_shader *shader = finish_shader(compiler, &b);
   struct ir3_shader_variant *v = compile(compiler, shader);
   if (v) {
      unsigned bool_and_one = 0;
      foreach_block (block, &v->ir->block_list) {
         foreach_instr (instr, &block->instr_list) {
            if (instr->opc == OPC_AND_B && instr->srcs_count == 2 &&
                (instr->dsts[0]->flags & IR3_REG_HALF) &&
                ((instr->srcs[1]->flags & IR3_REG_IMMED) && instr->srcs[1]->uim_val == 1))
               bool_and_one++;
         }
      }
      printf("bool-subgroup-norm: bool_and_one=%u\n", bool_and_one);
      check("both 1-bit shfl and movs outputs are masked with h(1)",
            bool_and_one >= 2);
      ralloc_free(v);
   }
   ir3_shader_destroy(shader);
}

/* 0054 (11acc2d9 + 3b9f4532): get_ubo_load_range accounts for load_global_offset
 * BASE and rejects UBO constant offsets whose aligned end overflows UINT32_MAX.
 */
static void
case_ubo_range_base_overflow(struct ir3_compiler *compiler)
{
   /* Part A: two load_global_offset loads with src[1]=0 and BASE=0 vs BASE=64 */
   nir_builder b = compute_builder(compiler, "global_base_64");
   b.shader->info.num_ubos = 1;
   nir_def *base = nir_load_ubo(&b, 1, 64, nir_imm_int(&b, 0), nir_imm_int(&b, 0),
                                .align_mul = 8, .range = 8);
   nir_def *v0 = nir_load_global_offset(&b, 4, 32, base, nir_imm_int(&b, 0),
      .base = 0,
      .access = ACCESS_NON_WRITEABLE | ACCESS_CAN_SPECULATE | ACCESS_CAN_REORDER,
      .align_mul = 16);
   nir_def *v1 = nir_load_global_offset(&b, 4, 32, base, nir_imm_int(&b, 0),
      .base = 64,
      .access = ACCESS_NON_WRITEABLE | ACCESS_CAN_SPECULATE | ACCESS_CAN_REORDER,
      .align_mul = 16);
   store_result(&b, nir_iadd(&b, v0, v1));

   nir_shader_gather_info(b.shader, nir_shader_get_entrypoint(b.shader));
   struct ir3_shader dummy_shader = {.compiler = compiler, .nir = b.shader};
   struct ir3_shader_variant *v = new_variant(compiler, &dummy_shader);
   ir3_setup_const_state(b.shader, v, v->const_state);
   ir3_nir_lower_const_global_loads(b.shader, v);
   unsigned global_vec4s =
      v->const_state->allocs.consts[IR3_CONST_ALLOC_GLOBAL].size_vec4;
   printf("ubo-range-base: global_vec4s=%u\n", global_vec4s);
   check("global UBO upload covers BASE=64 load", global_vec4s >= 2);
   ralloc_free(v);
   ralloc_free(b.shader);

   /* Part B: UBO load at 0xfffffff8u + 16 overflows 32-bit range end */
   nir_builder b2 = compute_builder(compiler, "ubo_end_overflow");
   b2.shader->info.num_ubos = 2;
   nir_def *oob = nir_load_ubo(&b2, 4, 32, nir_imm_int(&b2, 1),
                               nir_imm_int(&b2, 0xfffffff8u),
                               .align_mul = 8, .align_offset = 0,
                               .range_base = 0xfffffff8u, .range = 16);
   store_result(&b2, oob);
   struct ir3_shader *shader2 = finish_shader(compiler, &b2);
   struct ir3_shader_variant *v2 = compile(compiler, shader2);
   if (v2) {
      unsigned overflow_uploaded = 0;
      for (uint32_t i = 0; i < v2->const_state->ubo_state.num_enabled; i++) {
         const struct ir3_ubo_range *r = &v2->const_state->ubo_state.range[i];
         if (r->ubo.block == 1 || r->end < r->start)
            overflow_uploaded++;
      }
      printf("ubo-range-overflow: overflow_uploaded=%u\n", overflow_uploaded);
      check("32-bit overflowing UBO range is not uploaded", overflow_uploaded == 0);
      ralloc_free(v2);
   }
   ir3_shader_destroy(shader2);
}

/* 0054 (175382d0 + 71b1ea63): ir3_cf checks each SSA use against the original
 * opcode and refuses folding when uses convert to different destination sizes.
 */
static void
case_cf_conv_fold(struct ir3_compiler *compiler)
{
   unsigned bad_signedness = 0, bad_u8_retype = 0;

   /* Test both use orders for add.u -> {cov.s16s32, cov.u16u32}. */
   for (unsigned order = 0; order < 2; order++) {
      struct ir3_shader_variant *v = rzalloc(NULL, struct ir3_shader_variant);
      v->compiler = compiler;
      v->mergedregs = true;
      struct ir3 *ir = ir3_create(compiler, v);
      struct ir3_block *block = ir3_block_create(ir);
      list_addtail(&block->node, &ir->block_list);

      struct ir3_builder build = ir3_builder_at(ir3_after_block(block));
      struct ir3_instruction *a = create_immed_typed(&build, 0x4000, TYPE_U16);
      struct ir3_instruction *b = create_immed_typed(&build, 0x4000, TYPE_U16);
      struct ir3_instruction *add = ir3_ADD_U(&build, a, 0, b, 0);
      ir3_set_dst_type(add, true);
      add->srcs[0]->flags |= IR3_REG_HALF;
      add->srcs[1]->flags |= IR3_REG_HALF;

      type_t t0 = order == 0 ? TYPE_S16 : TYPE_U16;
      type_t d0 = order == 0 ? TYPE_S32 : TYPE_U32;
      type_t t1 = order == 0 ? TYPE_U16 : TYPE_S16;
      type_t d1 = order == 0 ? TYPE_U32 : TYPE_S32;
      struct ir3_instruction *c0 = ir3_COV(&build, add, t0, d0);
      struct ir3_instruction *c1 = ir3_COV(&build, add, t1, d1);
      struct ir3_instruction *end = ir3_END(&build);
      ir3_src_create(end, INVALID_REG, IR3_REG_SSA)->def = c0->dsts[0];
      ir3_src_create(end, INVALID_REG, IR3_REG_SSA)->def = c1->dsts[0];

      ir3_cf(ir, v);
      if (add->opc != OPC_ADD_U || !(add->dsts[0]->flags & IR3_REG_HALF))
         bad_signedness++;
      ir3_destroy(ir);
      ralloc_free(v);
   }

   /* Test xor.b (u16) -> {cov.u16u8, cov.u16u32}. */
   {
      struct ir3_shader_variant *v = rzalloc(NULL, struct ir3_shader_variant);
      v->compiler = compiler;
      v->mergedregs = true;
      struct ir3 *ir = ir3_create(compiler, v);
      struct ir3_block *block = ir3_block_create(ir);
      list_addtail(&block->node, &ir->block_list);

      struct ir3_builder build = ir3_builder_at(ir3_after_block(block));
      struct ir3_instruction *a = create_immed_typed(&build, 0x1234, TYPE_U16);
      struct ir3_instruction *b = create_immed_typed(&build, 0x00ff, TYPE_U16);
      struct ir3_instruction *x = ir3_XOR_B(&build, a, 0, b, 0);
      ir3_set_dst_type(x, true);
      x->srcs[0]->flags |= IR3_REG_HALF;
      x->srcs[1]->flags |= IR3_REG_HALF;

      struct ir3_instruction *c_u8 = ir3_COV(&build, x, TYPE_U16, TYPE_U8);
      ir3_set_dst_type(c_u8, true);
      struct ir3_instruction *c_u32 = ir3_COV(&build, x, TYPE_U16, TYPE_U32);
      struct ir3_instruction *end = ir3_END(&build);
      ir3_src_create(end, INVALID_REG, IR3_REG_SSA)->def = c_u8->dsts[0];
      ir3_src_create(end, INVALID_REG, IR3_REG_SSA)->def = c_u32->dsts[0];

      ir3_cf(ir, v);
      if (c_u32->cat1.src_type != TYPE_U16)
         bad_u8_retype++;
      ir3_destroy(ir);
      ralloc_free(v);
   }

   printf("cf-conv-fold: bad_signedness=%u bad_u8_retype=%u\n",
          bad_signedness, bad_u8_retype);
   check("conflicting signed/unsigned widening uses do not fold",
         bad_signedness == 0);
   check("u16->u8 and u16->u32 uses do not drop upper 8 bits",
         bad_u8_retype == 0);
}

/* 0054 (d1ceff6d): 8-bit icsel_eqz must be lowered to 16-bit so dirty upper
 * bits in 16-bit half registers cannot corrupt the zero test.
 */
static void
case_icsel_eqz_8bit(struct ir3_compiler *compiler)
{
   nir_builder b = compute_builder(compiler, "icsel_eqz_u8");
   nir_def *off = nir_imul_imm(&b, nir_load_local_invocation_index(&b), 4);
   nir_def *w = nir_load_ssbo(&b, 1, 32, nir_imm_int(&b, 0), off, .align_mul = 4);
   nir_def *u8 = nir_iadd(&b, nir_u2u8(&b, w), nir_imm_intN_t(&b, 1, 8));
   nir_def *sel8 = nir_icsel_eqz(&b, u8,
                                 nir_imm_intN_t(&b, 11, 8),
                                 nir_imm_intN_t(&b, 22, 8));
   store_result(&b, nir_u2u32(&b, sel8));

   struct ir3_shader *shader = finish_shader(compiler, &b);
   struct ir3_shader_variant *v = new_variant(compiler, shader);
   struct ir3_context *ctx = ir3_context_init(compiler, shader, v);
   check("backend NIR built for icsel_eqz_u8", ctx != NULL);
   if (ctx) {
      unsigned icsel_8bit = 0;
      nir_foreach_function_impl (impl, ctx->s) {
         nir_foreach_block (block, impl) {
            nir_foreach_instr (instr, block) {
               if (instr->type != nir_instr_type_alu)
                  continue;
               nir_alu_instr *alu = nir_instr_as_alu(instr);
               if (alu->op == nir_op_icsel_eqz &&
                   nir_src_bit_size(alu->src[0].src) == 8)
                  icsel_8bit++;
            }
         }
      }
      printf("icsel-eqz-8bit: unlowered=%u\n", icsel_8bit);
      check("no 8-bit icsel_eqz reaches ir3 backend", icsel_8bit == 0);
      ir3_context_free(ctx);
   }
   ralloc_free(v);
   v = compile(compiler, shader);
   ralloc_free(v);
   ir3_shader_destroy(shader);
}

/* 0054 (c0eb605a): a fragment shader where bary.f depends on an SSBO atomic
 * ordered after demote/kill schedules without deadlocking on gen >= 6.
 */
static void
case_kill_baryf_dep(struct ir3_compiler *compiler)
{
   nir_builder b = nir_builder_init_simple_shader(
      MESA_SHADER_FRAGMENT, ir3_get_compiler_options(compiler), "kill_baryf_dep");
   b.shader->info.num_ssbos = 1;
   b.shader->info.fs.uses_discard = true;

   nir_def *fc = nir_load_frag_coord(&b);
   nir_demote_if(&b, nir_flt_imm(&b, nir_channel(&b, fc, 0), 1.0f));
   nir_def *atom = nir_ssbo_atomic(&b, 32, nir_imm_int(&b, 0), nir_imm_int(&b, 0),
                                   nir_imm_int(&b, 1), .atomic_op = nir_atomic_op_iadd);
   nir_def *off = nir_vec2(&b, nir_fmul_imm(&b, nir_u2f32(&b, atom), 0.01f),
                           nir_imm_float(&b, 0.0f));
   nir_def *bary = nir_load_barycentric_at_offset(&b, 32, off,
                                                  .interp_mode = INTERP_MODE_SMOOTH);
   nir_def *inp = nir_load_interpolated_input(&b, 4, 32, bary, nir_imm_int(&b, 0),
      .base = 0, .dest_type = nir_type_float32,
      .io_semantics = {.location = VARYING_SLOT_VAR0, .num_slots = 1});
   b.shader->num_inputs = 1;
   nir_store_output(&b, inp, nir_imm_int(&b, 0),
      .base = 0, .write_mask = 0xf, .src_type = nir_type_float32,
      .io_semantics = {.location = FRAG_RESULT_DATA0, .num_slots = 1});
   b.shader->num_outputs = 1;

   struct ir3_shader *shader = finish_shader(compiler, &b);
   struct ir3_shader_variant *v = compile(compiler, shader);
   check("demote -> atomic -> bary.f fragment shader scheduled", v != NULL);
   if (v) {
      printf("kill-baryf-dep: scheduled=1\n");
      ralloc_free(v);
   }
   ir3_shader_destroy(shader);
}

/* 0054 (d0af0d6e + d520ae90): reject shaders exceeding 64 KiB/fiber pvtmem
 * with -ENOMEM, and enable lower_fquantize2f16 on gen >= 8.
 */
static void
case_pvtmem_and_fquantize(struct ir3_compiler *compiler)
{
   bool lower_fq = compiler->nir_options.lower_fquantize2f16;
   printf("pvtmem-and-fquantize: lower_fquantize2f16=%d\n", lower_fq);
   check("A830 enables lower_fquantize2f16", lower_fq);

   nir_builder bq = compute_builder(compiler, "fquantize_a830");
   nir_def *id = nir_load_local_invocation_index(&bq);
   nir_def *x = nir_load_ssbo(&bq, 1, 32, nir_imm_int(&bq, 0),
                              nir_imul_imm(&bq, id, 4), .align_mul = 4);
   store_result(&bq, nir_fquantize2f16(&bq, x));
   struct ir3_shader *sq = finish_shader(compiler, &bq);
   struct ir3_shader_variant *vq = compile(compiler, sq);
   if (vq)
      ralloc_free(vq);
   ir3_shader_destroy(sq);

   /* 4200 * 16 = 67200 bytes > 64 KiB per fiber */
   nir_builder bp = compute_builder(compiler, "oversized_pvtmem");
   nir_def *pid = nir_load_local_invocation_index(&bp);
   nir_def *bound = nir_load_ssbo(&bp, 1, 32, nir_imm_int(&bp, 0),
                                  nir_imm_int(&bp, 0), .align_mul = 4);
   nir_variable *arr = nir_local_variable_create(
      bp.impl, glsl_array_type(glsl_vec4_type(), 4200, 16), "big");
   nir_variable *iv = nir_local_variable_create(bp.impl, glsl_uint_type(), "i");
   nir_store_var(&bp, iv, nir_imm_int(&bp, 0), 1);
   nir_loop *loop = nir_push_loop(&bp);
   loop->control = nir_loop_control_dont_unroll;
   {
      nir_def *cur = nir_load_var(&bp, iv);
      nir_break_if(&bp, nir_uge(&bp, cur, bound));
      nir_deref_instr *w = nir_build_deref_array(&bp, nir_build_deref_var(&bp, arr), cur);
      nir_def *fv = nir_u2f32(&bp, cur);
      nir_store_deref(&bp, w, nir_vec4(&bp, fv, fv, fv, fv), 0xf);
      nir_store_var(&bp, iv, nir_iadd_imm(&bp, cur, 1), 1);
   }
   nir_pop_loop(&bp, loop);
   nir_def *ridx = nir_umod_imm(&bp, nir_iadd(&bp, pid, bound), 4200);
   nir_def *got = nir_load_deref(&bp, nir_build_deref_array(&bp, nir_build_deref_var(&bp, arr), ridx));
   store_result(&bp, got);

   struct ir3_shader *sp = finish_shader(compiler, &bp);
   struct ir3_shader_variant *vp = new_variant(compiler, sp);
   int ret = ir3_compile_shader_nir(compiler, sp, vp);
   printf("pvtmem-and-fquantize: ret=%d pvtmem_size=%u\n", ret, vp->pvtmem_size);
   check("oversized pvtmem fails with -ENOMEM", ret == -ENOMEM);
   ralloc_free(vp);
   ir3_shader_destroy(sp);
}

/* 0055 (a4a7807c): removing a fallthrough jump after a barrier must preserve
 * pending (sy) before the loop body consumes an earlier isam.v result.
 */
static void
case_opt_jump_sync(struct ir3_compiler *compiler)
{
   nir_builder b = compute_builder(compiler, "opt_jump_keep_sy");
   nir_def *id = nir_load_local_invocation_index(&b);
   nir_def *loaded = nir_load_ssbo(&b, 1, 32, nir_imm_int(&b, 0),
      nir_imul_imm(&b, id, 4),
      .access = ACCESS_NON_WRITEABLE | ACCESS_CAN_REORDER, .align_mul = 4);
   nir_def *n = nir_load_ssbo(&b, 1, 32, nir_imm_int(&b, 0), nir_imm_int(&b, 0),
      .align_mul = 4);
   nir_barrier(&b, .execution_scope = SCOPE_WORKGROUP,
               .memory_scope = SCOPE_WORKGROUP,
               .memory_semantics = NIR_MEMORY_ACQ_REL,
               .memory_modes = nir_var_mem_shared);

   nir_variable *acc = nir_local_variable_create(b.impl, glsl_uint_type(), "acc");
   nir_variable *iv = nir_local_variable_create(b.impl, glsl_uint_type(), "i");
   nir_store_var(&b, acc, nir_imm_int(&b, 0), 1);
   nir_store_var(&b, iv, nir_imm_int(&b, 0), 1);
   nir_loop *loop = nir_push_loop(&b);
   loop->control = nir_loop_control_dont_unroll;
   {
      nir_def *cur_i = nir_load_var(&b, iv);
      nir_break_if(&b, nir_uge(&b, cur_i, n));
      nir_store_var(&b, acc, nir_iadd(&b, nir_load_var(&b, acc), loaded), 1);
      nir_store_var(&b, iv, nir_iadd_imm(&b, cur_i, 1), 1);
   }
   nir_pop_loop(&b, loop);
   store_result(&b, nir_load_var(&b, acc));

   struct ir3_shader *shader = finish_shader(compiler, &b);
   struct ir3_shader_variant *v = compile(compiler, shader);
   if (v) {
      bool seen_bar = false, sync_after_bar = false;
      foreach_block (block, &v->ir->block_list) {
         foreach_instr (instr, &block->instr_list) {
            if (!seen_bar) {
               if (instr->opc == OPC_BAR)
                  seen_bar = true;
               continue;
            }
            if ((instr->flags & (IR3_INSTR_SY | IR3_INSTR_SS)) ==
                (IR3_INSTR_SY | IR3_INSTR_SS)) {
               sync_after_bar = true;
               break;
            }
            if (is_alu(instr))
               break;
         }
         if (seen_bar && sync_after_bar)
            break;
      }
      printf("opt-jump-sync: seen_bar=%d sync_after_bar=%d\n",
             seen_bar, sync_after_bar);
      check("(sy)(ss) is preserved after barrier when fallthrough jump is removed",
            seen_bar && sync_after_bar);
      ralloc_free(v);
   }
   ir3_shader_destroy(shader);
}

#ifdef IR3_A830_FIXES_QUIRK
/* 0048: only the A830 keeps PC from discarding degenerate triangles itself. */
static void
case_degenerate_quirk(struct ir3_compiler *compiler)
{
   (void)compiler;
   static const struct {
      uint64_t chip_id;
      bool quirk;
   } parts[] = {
      {0xffff44050000, true}, {0x44050001, true}, {0x44030a20, false}, {0x43050a01, false},
   };
   for (unsigned i = 0; i < ARRAY_SIZE(parts); i++) {
      const struct fd_dev_id id = {.chip_id = parts[i].chip_id};
      const struct fd_dev_info *info = fd_dev_info_raw(&id);
      char name[64];
      snprintf(name, sizeof(name), "chip %#llx quirk=%d",
               (unsigned long long)parts[i].chip_id, parts[i].quirk);
      check(name, info && info->props.indexed_draw_degenerate_prims_quirk == parts[i].quirk);
   }
}
#endif

static const struct {
   const char *name;
   void (*run)(struct ir3_compiler *compiler);
} cases[] = {
   {"last-use", case_last_use},
   {"fail-compile", case_fail_compile},
   {"fail-infinite-loop", case_fail_infinite_loop},
   {"fail-max-waves", case_fail_max_waves},
   {"samgq", case_samgq},
   {"ubo64", case_ubo64},
   {"phi64", case_phi64},
   {"fiber", case_fiber},
   {"loop-exit-jp", case_loop_exit_jp},
   {"vs-reconvergence", case_vs_reconvergence},
   {"isam-v-split", case_isam_v_split},
   {"bool-subgroup-norm", case_bool_subgroup_norm},
   {"ubo-range-base-overflow", case_ubo_range_base_overflow},
   {"cf-conv-fold", case_cf_conv_fold},
   {"icsel-eqz-8bit", case_icsel_eqz_8bit},
   {"kill-baryf-dep", case_kill_baryf_dep},
   {"pvtmem-and-fquantize", case_pvtmem_and_fquantize},
   {"opt-jump-sync", case_opt_jump_sync},
#ifdef IR3_A830_FIXES_QUIRK
   {"degenerate-quirk", case_degenerate_quirk},
#endif
};

int
main(int argc, char **argv)
{
   setvbuf(stdout, NULL, _IONBF, 0);
   if (argc != 2) {
      fprintf(stderr, "usage: %s <case>\n", argv[0]);
      return 2;
   }
   for (unsigned i = 0; i < ARRAY_SIZE(cases); i++) {
      if (strcmp(argv[1], cases[i].name))
         continue;
      glsl_type_singleton_init_or_ref();
      struct ir3_compiler *compiler = a830();
      cases[i].run(compiler);
      ir3_compiler_destroy(compiler);
      glsl_type_singleton_decref();
      printf("%s failures=%u\n", argv[1], failures);
      return failures ? 1 : 0;
   }
   fprintf(stderr, "unknown case %s\n", argv[1]);
   return 2;
}

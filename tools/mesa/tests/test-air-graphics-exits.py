#!/usr/bin/env python3
"""Check that branch-local AIR outputs reach the IR3 exit with matching types."""
from air_replay import run_shader_test

METAL = r"""
#include <metal_stdlib>
using namespace metal;

struct Varyings {
   float4 position [[position]];
   bool enabled [[flat]];
   uchar atlas [[flat]];
};

vertex Varyings select_corner(uint id [[vertex_id]], constant float4 *points [[buffer(0)]]) {
   float4 p = points[id >> 2];
   switch (id & 3) {
   case 0: p.xy = p.zw / p.xy; break;
   case 1: p.xy = min(p.xy, p.zw); break;
   case 2: p.xy = max(p.xy, p.zw); break;
   case 3: p.xy = p.yx * p.wz; break;
   default: __builtin_unreachable();
   }
   return {p, (id & 4) != 0, uchar(id >> 3)};
}

fragment float4 paint(Varyings in [[stage_in]]) {
   return in.enabled && in.atlas == 255 ? float4(1, 0, 0, 1) : float4(0, 1, 0, 1);
}
"""

HARNESS = r"""
#include <stdio.h>
#include <stdlib.h>
#include "nir.h"
#include "nir_air.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed at %d: %s\n", __LINE__, #x); exit(1); } } while (0)

static unsigned slots(const struct glsl_type *type, bool bindless) {
   return glsl_count_attribute_slots(type, false);
}

static void check_stage(nir_shader *shader) {
   bool vertex = shader->info.stage == MESA_SHADER_VERTEX;
   nir_function_impl *impl = nir_shader_get_entrypoint(shader);
   unsigned stores = 0, narrow = 0, booleans = 0;
   nir_foreach_block(block, impl) {
      CHECK(!nir_block_ends_in_return_or_halt(block));
      nir_foreach_instr(instr, block) {
         if (instr->type == nir_instr_type_alu) {
            nir_alu_instr *op = nir_instr_as_alu(instr);
            if (op->op == nir_op_u2u8 && op->src[0].src.ssa->bit_size == 32) narrow++;
         }
         if (instr->type != nir_instr_type_intrinsic) continue;
         nir_intrinsic_instr *in = nir_instr_as_intrinsic(instr);
         if (in->intrinsic != nir_intrinsic_store_deref && in->intrinsic != nir_intrinsic_load_deref) continue;
         nir_variable *var = nir_intrinsic_get_var(in, 0);
         if (!var || !(var->data.mode & (nir_var_shader_in | nir_var_shader_out))) continue;
         bool store = in->intrinsic == nir_intrinsic_store_deref;
         unsigned bits = store ? in->src[1].ssa->bit_size : in->def.bit_size;
         if (glsl_type_is_boolean(var->type)) booleans++;
         CHECK(bits == (glsl_type_is_boolean(var->type) ? 1 : 32));
         if (store) {
            CHECK(block->cf_node.parent->type == nir_cf_node_function);
            stores++;
         }
      }
   }
   CHECK(stores == (vertex ? 3 : 1));
   CHECK(booleans == 1 && (vertex || narrow));
   nir_lower_system_values(shader);
   nir_lower_io(shader, nir_var_shader_in | nir_var_shader_out, slots,
                nir_lower_io_use_interpolated_input_intrinsics);
}

int main(int argc, char **argv) {
   glsl_type_singleton_init_or_ref();
   void *ctx = ralloc_context(NULL);
   FILE *f = fopen(argv[1], "rb");
   CHECK(f && !fseek(f, 0, SEEK_END));
   long len = ftell(f);
   CHECK(len > 0 && len < 1024 * 1024 && !fseek(f, 0, SEEK_SET));
   uint8_t *buf = ralloc_size(ctx, len);
   CHECK(fread(buf, len, 1, f) == 1);
   fclose(f);
   struct air_metallib lib = {0};
   const char *error = NULL;
   CHECK(air_metallib_parse(ctx, buf, len, &lib, &error) && lib.num_functions == 2);
   unsigned stages = 0;
   for (unsigned i = 0; i < lib.num_functions; i++) {
      const struct air_metallib_function *fn = &lib.functions[i];
      struct air_shader_info info = {0};
      static const nir_shader_compiler_options opts = {0};
      nir_shader *n = air_to_nir(ctx, fn->bitcode, fn->bitcode_size, fn->name, NULL, &opts, &info, &error);
      CHECK(n);
      stages |= 1u << info.stage;
      check_stage(n);
   }
   CHECK(stages == (BITFIELD_BIT(MESA_SHADER_VERTEX) | BITFIELD_BIT(MESA_SHADER_FRAGMENT)));
   ralloc_free(ctx);
   glsl_type_singleton_decref();
   puts("AIR: exhaustive switch, common exit and bool/byte varyings passed");
}
"""

if __name__ == "__main__":
    run_shader_test(METAL, HARNESS)

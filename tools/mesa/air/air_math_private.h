/*
 * Copyright © 2026 Darwin on annibale contributors
 * SPDX-License-Identifier: MIT
 */

#ifndef AIR_MATH_PRIVATE_H
#define AIR_MATH_PRIVATE_H

/* MSL specification (2026-06-04), sections 6.6 and 8.4: cos(pi*x),
 * with <=1 ULP for half and <=4 ULP for float.
 * Reduce before multiplying by pi: half's largest finite inputs are exact
 * even integers, but multiplying them by pi would overflow. Widen half's
 * intermediate operations and use sin around each half-integer so the zero
 * and the nearby small results do not depend on an approximation of pi/2.
 * https://developer.apple.com/metal/Metal-Shading-Language-Specification.pdf
 */
static nir_def *
air_cospi(nir_builder *b, nir_def *x)
{
   unsigned bits = x->bit_size;
   nir_def *a = nir_fabs(b, nir_f2f32(b, x));
   nir_def *period = nir_ffloor(b, nir_fmul_imm(b, a, 0.5));
   nir_def *r = nir_fsub(b, a, nir_fmul_imm(b, period, 2.0));
   r = nir_bcsel(b, nir_fge_imm(b, r, 1.0), nir_fsub(b, nir_imm_float(b, 2.0), r), r);
   nir_def *angle = nir_fsub(b, nir_imm_float(b, 0.5), r);
   /* The degree-13 sine series has remainder below 6.7e-10 on this interval.
    * Keep each float32 operation: IR3's generic sin reduction subtracts pi
    * after a rounded multiplication and loses small half-integer results. */
   uint32_t math = b->fp_math_ctrl;
   b->fp_math_ctrl = nir_fp_no_fast_math;
   nir_def *y = nir_fmul_imm(b, angle, M_PI);
   nir_def *z = nir_fmul(b, y, y);
   nir_def *p = nir_imm_float(b, 1.0 / 6227020800.0);
   static const double coefficients[] = {
      -1.0 / 39916800.0, 1.0 / 362880.0, -1.0 / 5040.0, 1.0 / 120.0, -1.0 / 6.0,
   };
   for (unsigned i = 0; i < ARRAY_SIZE(coefficients); i++)
      p = nir_fadd_imm(b, nir_fmul(b, p, z), coefficients[i]);
   nir_def *value = nir_fadd(b, y, nir_fmul(b, nir_fmul(b, y, z), p));
   b->fp_math_ctrl = math;
   value = nir_bcsel(b, nir_feq_imm(b, angle, 0.0), nir_imm_float(b, 0.0), value);
   /* Integer classification preserves the nonfinite result under fast math. */
   value = nir_bcsel(b, nir_ult_imm(b, a, 0x7f800000), value,
                    nir_imm_int(b, 0x7fc00000));
   return nir_f2fN(b, value, bits);
}

static inline nir_def *
air_splat_intN(nir_builder *b, uint64_t val, unsigned num_components, unsigned bit_size)
{
   nir_def *s = nir_imm_intN_t(b, val, bit_size);
   return num_components == 1 ? s : nir_replicate(b, s, num_components);
}

/* Bitwise sign transfer preserves -0.0 and NaN payloads under fast math. */
static inline nir_def *
air_copysign(nir_builder *b, nir_def *x, nir_def *y)
{
   unsigned bits = x->bit_size;
   uint64_t sign_bit = 1ull << (bits - 1);
   nir_def *mag_mask = air_splat_intN(b, sign_bit - 1, x->num_components, bits);
   nir_def *sign_mask = air_splat_intN(b, sign_bit, x->num_components, bits);
   return nir_ior(b, nir_iand(b, x, mag_mask), nir_iand(b, y, sign_mask));
}

/* MSL fdim(x, y): x - y when x > y, +0.0 when x <= y, and NaN if either
 * operand is NaN. Keep no-fast-math on the ordered comparison and select so
 * algebraic passes do not rewrite this into fmax(x - y, 0.0).
 */
static inline nir_def *
air_fdim(nir_builder *b, nir_def *x, nir_def *y)
{
   uint32_t math = b->fp_math_ctrl;
   b->fp_math_ctrl = nir_fp_no_fast_math;
   nir_def *zero = nir_imm_zero(b, x->num_components, x->bit_size);
   nir_def *res = nir_bcsel(b, nir_fge(b, y, x), zero, nir_fsub(b, x, y));
   b->fp_math_ctrl = math;
   return res;
}

/* MSL hadd(x, y) = (x + y) >> 1 and rhadd(x, y) = (x + y + 1) >> 1 without
 * intermediate overflow across 8/16/32/64-bit signed and unsigned integers.
 */
static inline nir_def *
air_hadd(nir_builder *b, nir_def *x, nir_def *y, bool is_signed, bool round_up)
{
   nir_def *xory = nir_ixor(b, x, y);
   nir_def *half_diff = is_signed ? nir_ishr_imm(b, xory, 1) : nir_ushr_imm(b, xory, 1);
   return round_up ? nir_isub(b, nir_ior(b, x, y), half_diff)
                   : nir_iadd(b, nir_iand(b, x, y), half_diff);
}

/* MSL mad_sat(x, y, z) = clamp(x * y + z, MIN, MAX) computed with full
 * double-width intermediate precision (including 128-bit for 64-bit inputs).
 */
static inline nir_def *
air_mad_sat(nir_builder *b, nir_def *x, nir_def *y, nir_def *z, bool is_signed)
{
   unsigned bits = x->bit_size;
   unsigned ncomp = x->num_components;
   if (bits < 32) {
      nir_def *wx = is_signed ? nir_i2i32(b, x) : nir_u2u32(b, x);
      nir_def *wy = is_signed ? nir_i2i32(b, y) : nir_u2u32(b, y);
      nir_def *wz = is_signed ? nir_i2i32(b, z) : nir_u2u32(b, z);
      nir_def *sum = nir_iadd(b, nir_imul(b, wx, wy), wz);
      if (!is_signed) {
         uint32_t umax = (1u << bits) - 1u;
         return nir_u2uN(b, nir_umin(b, sum, air_splat_intN(b, umax, ncomp, 32)), bits);
      }
      int32_t smin = -(1 << (bits - 1));
      int32_t smax = (1 << (bits - 1)) - 1;
      nir_def *clamped = nir_imin(b,
                                  nir_imax(b, sum, air_splat_intN(b, (uint32_t)smin, ncomp, 32)),
                                  air_splat_intN(b, (uint32_t)smax, ncomp, 32));
      return nir_i2iN(b, clamped, bits);
   }

   nir_def *p_lo = nir_imul(b, x, y);
   nir_def *s_lo = nir_iadd(b, p_lo, z);
   nir_def *carry = nir_ult(b, s_lo, p_lo);
   if (!is_signed) {
      nir_def *p_hi = nir_umul_high(b, x, y);
      nir_def *overflow = nir_ior(b, nir_ine_imm(b, p_hi, 0), carry);
      uint64_t umax = bits == 64 ? ~0ull : 0xffffffffull;
      return nir_bcsel(b, overflow, air_splat_intN(b, umax, ncomp, bits), s_lo);
   }

   nir_def *p_hi = nir_imul_high(b, x, y);
   nir_def *z_hi = nir_ishr_imm(b, z, bits - 1);
   nir_def *s_hi = nir_iadd(b, nir_iadd(b, p_hi, z_hi), nir_b2iN(b, carry, bits));
   nir_def *sign_lo = nir_ishr_imm(b, s_lo, bits - 1);
   uint64_t smin = 1ull << (bits - 1);
   uint64_t smax = smin - 1ull;
   nir_def *clamped = nir_bcsel(b, nir_ilt(b, s_hi, sign_lo),
                                air_splat_intN(b, smin, ncomp, bits), s_lo);
   return nir_bcsel(b, nir_ilt(b, sign_lo, s_hi),
                    air_splat_intN(b, smax, ncomp, bits), clamped);
}

static inline nir_def *
air_asinh(nir_builder *b, nir_def *xin)
{
   unsigned bits = xin->bit_size;
   nir_def *x = bits == 16 ? nir_f2f32(b, xin) : xin;
   unsigned wbs = x->bit_size;
   nir_def *ax = nir_fabs(b, x);
   nir_def *mid = nir_fmul_imm(b,
      nir_flog2(b, nir_fadd(b, ax, nir_fsqrt(b, nir_fadd_imm(b, nir_fmul(b, ax, ax), 1.0)))),
      M_LN2);
   nir_def *large = nir_fmul_imm(b, nir_fadd_imm(b, nir_flog2(b, ax), 1.0), M_LN2);
   uint32_t math = b->fp_math_ctrl;
   b->fp_math_ctrl = nir_fp_no_fast_math;
   nir_def *is_large = nir_fge_imm(b, ax, 0x1p64);
   nir_def *regular = nir_fge_imm(b, ax, 0x1p-12);
   b->fp_math_ctrl = math;
   nir_def *mag = nir_bcsel(b, is_large, large, mid);
   nir_def *res = nir_bcsel(b, regular, air_copysign(b, mag, x), x);
   return bits == 16 ? nir_f2f16(b, res) : nir_f2fN(b, res, wbs);
}

static inline nir_def *
air_acosh(nir_builder *b, nir_def *xin)
{
   unsigned bits = xin->bit_size;
   nir_def *x = bits == 16 ? nir_f2f32(b, xin) : xin;
   unsigned wbs = x->bit_size;
   nir_def *t = nir_fadd_imm(b, x, -1.0);
   nir_def *u = nir_fadd(b, t, nir_fsqrt(b, nir_fmul(b, t, nir_fadd_imm(b, x, 1.0))));
   nir_def *xp1 = nir_fadd_imm(b, u, 1.0);
   nir_def *large = nir_fmul_imm(b, nir_fadd_imm(b, nir_flog2(b, x), 1.0), M_LN2);
   uint32_t math = b->fp_math_ctrl;
   b->fp_math_ctrl = nir_fp_no_fast_math;
   nir_def *log1p_u = nir_bcsel(b, nir_feq_imm(b, xp1, 1.0), u,
      nir_fmul(b, nir_fmul_imm(b, nir_flog2(b, xp1), M_LN2),
               nir_fdiv(b, u, nir_fadd_imm(b, xp1, -1.0))));
   nir_def *is_large = nir_fge_imm(b, x, 0x1p24);
   nir_def *valid = nir_fge_imm(b, x, 1.0);
   b->fp_math_ctrl = math;
   nir_def *nan_def = air_splat_intN(b, wbs == 64 ? 0x7ff8000000000000ull : 0x7fc00000ull,
                                     x->num_components, wbs);
   nir_def *res = nir_bcsel(b, valid, nir_bcsel(b, is_large, large, log1p_u), nan_def);
   return bits == 16 ? nir_f2f16(b, res) : res;
}

static inline nir_def *
air_atanh(nir_builder *b, nir_def *xin)
{
   unsigned bits = xin->bit_size;
   nir_def *x = bits == 16 ? nir_f2f32(b, xin) : xin;
   unsigned wbs = x->bit_size;
   nir_def *ax = nir_fabs(b, x);
   nir_def *one = nir_imm_floatN_t(b, 1.0, wbs);
   nir_def *ratio = nir_fdiv(b, nir_fadd(b, one, ax), nir_fsub(b, one, ax));
   nir_def *mag = nir_fmul_imm(b, nir_flog2(b, ratio), 0.5 * M_LN2);
   uint32_t math = b->fp_math_ctrl;
   b->fp_math_ctrl = nir_fp_no_fast_math;
   nir_def *regular = nir_fge_imm(b, ax, 0x1p-12);
   nir_def *out_of_domain = nir_fgt_imm(b, ax, 1.0);
   b->fp_math_ctrl = math;
   nir_def *nan_def = air_splat_intN(b, wbs == 64 ? 0x7ff8000000000000ull : 0x7fc00000ull,
                                     x->num_components, wbs);
   nir_def *res = nir_bcsel(b, out_of_domain, nan_def,
                            nir_bcsel(b, regular, air_copysign(b, mag, x), x));
   return bits == 16 ? nir_f2f16(b, res) : res;
}

#endif

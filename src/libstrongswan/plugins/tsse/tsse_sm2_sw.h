/*
 * Pure-C 256-bit GM/T 0003-2012 SM2 Elliptic Curve Reference Implementation
 *
 * Used for:
 * 1. Apples-to-apples CPU-SM2 vs M88STAR5 HW-SM2 benchmarking (use_hw_sm2 = no).
 * 2. Graceful software fallback when no M88STAR5 VF is attached.
 * 3. Fast Jacobian point addition for hardware-parallel algebraic SM2 Key
 *    Exchange Phase 2: u = [tA]PB + [tA * x2_ mod n]RB.
 */

#ifndef TSSE_SM2_SW_H_
#define TSSE_SM2_SW_H_

#include <stdbool.h>
#include <stdint.h>

#define TSSE_SM2_SW_COORD_LEN 32

bool tsse_sm2_sw_gen_pub(const uint8_t d[TSSE_SM2_SW_COORD_LEN],
						 uint8_t pub_x[TSSE_SM2_SW_COORD_LEN],
						 uint8_t pub_y[TSSE_SM2_SW_COORD_LEN]);

bool tsse_sm2_sw_point_mul(const uint8_t d[TSSE_SM2_SW_COORD_LEN],
						   const uint8_t px[TSSE_SM2_SW_COORD_LEN],
						   const uint8_t py[TSSE_SM2_SW_COORD_LEN],
						   uint8_t out_x[TSSE_SM2_SW_COORD_LEN],
						   uint8_t out_y[TSSE_SM2_SW_COORD_LEN]);

bool tsse_sm2_sw_point_add(const uint8_t ax[TSSE_SM2_SW_COORD_LEN],
						   const uint8_t ay[TSSE_SM2_SW_COORD_LEN],
						   const uint8_t bx[TSSE_SM2_SW_COORD_LEN],
						   const uint8_t by[TSSE_SM2_SW_COORD_LEN],
						   uint8_t out_x[TSSE_SM2_SW_COORD_LEN],
						   uint8_t out_y[TSSE_SM2_SW_COORD_LEN]);

bool tsse_sm2_sw_sign(const uint8_t d[TSSE_SM2_SW_COORD_LEN],
					  const uint8_t k[TSSE_SM2_SW_COORD_LEN],
					  const uint8_t e[TSSE_SM2_SW_COORD_LEN],
					  uint8_t r[TSSE_SM2_SW_COORD_LEN],
					  uint8_t s[TSSE_SM2_SW_COORD_LEN]);

bool tsse_sm2_sw_verify(const uint8_t pub_x[TSSE_SM2_SW_COORD_LEN],
						const uint8_t pub_y[TSSE_SM2_SW_COORD_LEN],
						const uint8_t e[TSSE_SM2_SW_COORD_LEN],
						const uint8_t r[TSSE_SM2_SW_COORD_LEN],
						const uint8_t s[TSSE_SM2_SW_COORD_LEN]);

#endif /* TSSE_SM2_SW_H_ */

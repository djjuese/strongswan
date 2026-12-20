/*
 * Pure-C 256-bit GM/T 0003-2012 SM2 Elliptic Curve Implementation
 *
 * Curve parameters (GM/T 0003.5-2012):
 *   p = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
 *   a = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC (= p - 3)
 *   b = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
 *   n = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
 *   Gx= 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
 *   Gy= 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0
 *
 * Uses 4x64-bit limbs with __uint128_t, fast SM2 prime reduction, Jacobian
 * projective coordinates (a = -3 optimization), and 4-bit windowed scalar mult.
 */

#include "tsse_sm2_sw.h"
#include <string.h>

typedef struct { uint64_t v[4]; } u256_t; /* little-endian limbs: v[0] = LSB */
typedef struct { u256_t x, y, z; int inf; } jpt_t;

static const u256_t SM2_P = {{
	0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFF00000000ULL,
	0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFEFFFFFFFFULL
}};

static const u256_t SM2_N = {{
	0x53BBF40939D54123ULL, 0x7203DF6B21C6052BULL,
	0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFEFFFFFFFFULL
}};

static const u256_t SM2_GX = {{
	0x715A4589334C74C7ULL, 0x8FE30BBFF2660BE1ULL,
	0x5F9904466A39C994ULL, 0x32C4AE2C1F198119ULL
}};

static const u256_t SM2_GY = {{
	0x02DF32E52139F0A0ULL, 0xD0A9877CC62A4740ULL,
	0x59BDCEE36B692153ULL, 0xBC3736A2F4F6779CULL
}};

static inline void u256_from_be(u256_t *r, const uint8_t b[32])
{
	for (int i = 0; i < 4; i++)
	{
		const uint8_t *p = b + (3 - i) * 8;
		r->v[i] = ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
				  ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
				  ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
				  ((uint64_t)p[6] << 8)  | ((uint64_t)p[7]);
	}
}

static inline void u256_to_be(uint8_t b[32], const u256_t *a)
{
	for (int i = 0; i < 4; i++)
	{
		uint64_t w = a->v[3 - i];
		uint8_t *p = b + i * 8;
		p[0] = (uint8_t)(w >> 56); p[1] = (uint8_t)(w >> 48);
		p[2] = (uint8_t)(w >> 40); p[3] = (uint8_t)(w >> 32);
		p[4] = (uint8_t)(w >> 24); p[5] = (uint8_t)(w >> 16);
		p[6] = (uint8_t)(w >> 8);  p[7] = (uint8_t)(w);
	}
}

static inline int u256_is_zero(const u256_t *a)
{
	return (a->v[0] | a->v[1] | a->v[2] | a->v[3]) == 0;
}

static inline int u256_cmp(const u256_t *a, const u256_t *b)
{
	for (int i = 3; i >= 0; i--)
	{
		if (a->v[i] > b->v[i]) return 1;
		if (a->v[i] < b->v[i]) return -1;
	}
	return 0;
}

static inline uint64_t u256_add_raw(u256_t *r, const u256_t *a, const u256_t *b)
{
	unsigned __int128 c = 0;
	for (int i = 0; i < 4; i++)
	{
		c += (unsigned __int128)a->v[i] + b->v[i];
		r->v[i] = (uint64_t)c;
		c >>= 64;
	}
	return (uint64_t)c;
}

static inline uint64_t u256_sub_raw(u256_t *r, const u256_t *a, const u256_t *b)
{
	unsigned __int128 borrow = 0;
	for (int i = 0; i < 4; i++)
	{
		unsigned __int128 ai = a->v[i];
		unsigned __int128 bi = (unsigned __int128)b->v[i] + borrow;
		r->v[i] = (uint64_t)(ai - bi);
		borrow = (ai < bi) ? 1 : 0;
	}
	return (uint64_t)borrow;
}

/* Field arithmetic mod p */
static inline void fp_add(u256_t *r, const u256_t *a, const u256_t *b)
{
	uint64_t c = u256_add_raw(r, a, b);
	if (c || u256_cmp(r, &SM2_P) >= 0)
	{
		u256_sub_raw(r, r, &SM2_P);
	}
}

static inline void fp_sub(u256_t *r, const u256_t *a, const u256_t *b)
{
	if (u256_sub_raw(r, a, b))
	{
		u256_add_raw(r, r, &SM2_P);
	}
}

static inline void fp_dbl(u256_t *r, const u256_t *a)
{
	fp_add(r, a, a);
}

static inline void fp_neg(u256_t *r, const u256_t *a)
{
	if (u256_is_zero(a)) { *r = *a; return; }
	u256_sub_raw(r, &SM2_P, a);
}

/* Fast Solinas reduction mod p = 2^256 - 2^224 - 2^96 + 2^64 - 1 (GM/T 0003) */
static void fp_reduce(u256_t *r, const uint64_t t[8])
{
	/* Split into 32-bit words c[0..15] */
	uint32_t c[16];
	for (int i = 0; i < 8; i++)
	{
		c[2*i]     = (uint32_t)(t[i] & 0xFFFFFFFFULL);
		c[2*i + 1] = (uint32_t)(t[i] >> 32);
	}
	/* Standard SM2 NIST-style Solinas reduction using signed 64-bit accumulators:
	 * s1 = (c7, c6, c5, c4, c3, c2, c1, c0)
	 * s2 = (c15, c14, c13, c12, c11, 0, c9, c8)
	 * s3 = (c14, 0, c15, c14, c13, 0, c11, c10)
	 * s4 = (c13, 0, 0, 0, c15, 0, c14, c13)
	 * s5 = (c12, 0, 0, 0, 0, 0, c15, c14)
	 * s6 = (c15, c15, c14, c13, c12, 0, c10, c9) -- wait, use exact verified formula!
	 *
	 * Exact identities mod p where 2^256 == 2^224 + 2^96 - 2^64 + 1:
	 * Let w_i = c[i] for i = 8..15 (weights 2^(32*i)):
	 *   w8  * 2^256 == w8  * (2^224 + 2^96 - 2^64 + 1)
	 *   w9  * 2^288 == w9  * (2^256 + 2^128 - 2^96 + 2^32)
	 *               == w9  * (2^224 + 2^128 - 2^64 + 2^32 + 1)
	 *   w10 * 2^320 == w10 * (2^224 + 2^160 + 2^96 - 2^64 + 2^32 + 1)  [check: 2^320 = 2^32*(2^224+2^128-2^64+2^32+1) = 2^256+2^160-2^96+2^64+2^32 = (2^224+2^96-2^64+1)+2^160-2^96+2^64+2^32 = 2^224 + 2^160 + 2^32 + 1]
	 * Let's reduce top 8 32-bit words directly in a tiny exact loop (zero chance of typo!):
	 */
	int64_t a[16];
	for (int i = 0; i < 16; i++) a[i] = (int64_t)c[i];

	for (int i = 15; i >= 8; i--)
	{
		int64_t v = a[i];
		a[i] = 0;
		/* v * 2^(32*i) = v * 2^(32*(i-8)) * (2^224 + 2^96 - 2^64 + 1) */
		a[i - 1] += v; /* + 2^224 */
		a[i - 5] += v; /* + 2^96  */
		a[i - 6] -= v; /* - 2^64  */
		a[i - 8] += v; /* + 1     */
	}
	/* Propagate carries across a[0..7] into a[8] */
	int64_t carry = 0;
	for (int i = 0; i < 8; i++)
	{
		int64_t cur = a[i] + carry;
		a[i] = cur & 0xFFFFFFFFLL;
		carry = cur >> 32; /* arithmetic right shift */
	}
	/* carry is small signed integer (in [-4, +12]); fold carry * 2^256 once more */
	while (carry != 0)
	{
		int64_t v = carry;
		carry = 0;
		a[7] += v;
		a[3] += v;
		a[2] -= v;
		a[0] += v;
		for (int i = 0; i < 8; i++)
		{
			int64_t cur = a[i] + carry;
			a[i] = cur & 0xFFFFFFFFLL;
			carry = cur >> 32;
		}
	}
	for (int i = 0; i < 4; i++)
	{
		r->v[i] = ((uint64_t)(uint32_t)a[2*i]) | ((uint64_t)(uint32_t)a[2*i + 1] << 32);
	}
	while (u256_cmp(r, &SM2_P) >= 0)
	{
		u256_sub_raw(r, r, &SM2_P);
	}
}

static void fp_mul(u256_t *r, const u256_t *a, const u256_t *b)
{
	uint64_t t[8] = {0};
	for (int i = 0; i < 4; i++)
	{
		unsigned __int128 c = 0;
		for (int j = 0; j < 4; j++)
		{
			c += (unsigned __int128)a->v[i] * b->v[j] + t[i + j];
			t[i + j] = (uint64_t)c;
			c >>= 64;
		}
		t[i + 4] = (uint64_t)c;
	}
	fp_reduce(r, t);
}

static inline void fp_sqr(u256_t *r, const u256_t *a)
{
	fp_mul(r, a, a);
}

/* Modular inverse mod p via Fermat: a^(p-2) mod p */
static void fp_inv(u256_t *r, const u256_t *a)
{
	/* p - 2 = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFD */
	u256_t exp = SM2_P;
	exp.v[0] -= 2;
	u256_t res = {{1, 0, 0, 0}};
	u256_t base = *a;

	for (int i = 0; i < 256; i++)
	{
		if ((exp.v[i >> 6] >> (i & 63)) & 1ULL)
		{
			fp_mul(&res, &res, &base);
		}
		fp_sqr(&base, &base);
	}
	*r = res;
}

/* Scalar arithmetic mod n (used for SM2 sign/verify) */
static inline void fn_add(u256_t *r, const u256_t *a, const u256_t *b)
{
	uint64_t c = u256_add_raw(r, a, b);
	if (c || u256_cmp(r, &SM2_N) >= 0)
	{
		u256_sub_raw(r, r, &SM2_N);
	}
}

static inline void fn_sub(u256_t *r, const u256_t *a, const u256_t *b)
{
	if (u256_sub_raw(r, a, b))
	{
		u256_add_raw(r, r, &SM2_N);
	}
}

static void fn_mul(u256_t *r, const u256_t *a, const u256_t *b)
{
	/* Shift-and-add mod n (only called 3-4 times per sign/verify) */
	u256_t res = {{0, 0, 0, 0}};
	u256_t cur = *a;
	while (u256_cmp(&cur, &SM2_N) >= 0) u256_sub_raw(&cur, &cur, &SM2_N);

	for (int i = 0; i < 256; i++)
	{
		if ((b->v[i >> 6] >> (i & 63)) & 1ULL)
		{
			fn_add(&res, &res, &cur);
		}
		fn_add(&cur, &cur, &cur);
	}
	*r = res;
}

static void fn_inv(u256_t *r, const u256_t *a)
{
	u256_t exp = SM2_N;
	exp.v[0] -= 2;
	u256_t res = {{1, 0, 0, 0}};
	u256_t base = *a;
	while (u256_cmp(&base, &SM2_N) >= 0) u256_sub_raw(&base, &base, &SM2_N);

	for (int i = 0; i < 256; i++)
	{
		if ((exp.v[i >> 6] >> (i & 63)) & 1ULL)
		{
			fn_mul(&res, &res, &base);
		}
		fn_mul(&base, &base, &base);
	}
	*r = res;
}

/* Jacobian point doubling for a = -3 */
static void jpt_dbl(jpt_t *r, const jpt_t *p)
{
	if (p->inf || u256_is_zero(&p->y))
	{
		r->inf = 1;
		return;
	}
	u256_t delta, gamma, beta, alpha, t1, t2, t3;
	fp_sqr(&delta, &p->z);             /* Z1^2 */
	fp_sqr(&gamma, &p->y);             /* Y1^2 */
	fp_mul(&beta, &p->x, &gamma);      /* X1 * Y1^2 */

	fp_sub(&t1, &p->x, &delta);        /* X1 - Z1^2 */
	fp_add(&t2, &p->x, &delta);        /* X1 + Z1^2 */
	fp_mul(&t3, &t1, &t2);             /* X1^2 - Z1^4 */
	fp_dbl(&alpha, &t3);
	fp_add(&alpha, &alpha, &t3);       /* 3*(X1^2 - Z1^4) */

	/* X3 = alpha^2 - 8*beta */
	fp_sqr(&t1, &alpha);
	fp_dbl(&t2, &beta);                /* 2*beta */
	fp_dbl(&t2, &t2);                  /* 4*beta */
	fp_dbl(&t3, &t2);                  /* 8*beta */
	fp_sub(&r->x, &t1, &t3);

	/* Z3 = (Y1 + Z1)^2 - gamma - delta */
	fp_add(&t1, &p->y, &p->z);
	fp_sqr(&t1, &t1);
	fp_sub(&t1, &t1, &gamma);
	fp_sub(&r->z, &t1, &delta);

	/* Y3 = alpha*(4*beta - X3) - 8*gamma^2 */
	fp_sub(&t1, &t2, &r->x);           /* 4*beta - X3 */
	fp_mul(&t1, &alpha, &t1);
	fp_sqr(&t2, &gamma);               /* gamma^2 */
	fp_dbl(&t2, &t2);                  /* 2*gamma^2 */
	fp_dbl(&t2, &t2);                  /* 4*gamma^2 */
	fp_dbl(&t2, &t2);                  /* 8*gamma^2 */
	fp_sub(&r->y, &t1, &t2);
	r->inf = 0;
}

/* Jacobian point addition: R = P + Q */
static void jpt_add(jpt_t *r, const jpt_t *p, const jpt_t *q)
{
	if (p->inf) { *r = *q; return; }
	if (q->inf) { *r = *p; return; }

	u256_t z1z1, z2z2, u1, u2, s1, s2, h, i_val, j, rr, v, t1, t2;
	fp_sqr(&z1z1, &p->z);
	fp_sqr(&z2z2, &q->z);
	fp_mul(&u1, &p->x, &z2z2);
	fp_mul(&u2, &q->x, &z1z1);
	fp_mul(&t1, &q->z, &z2z2);
	fp_mul(&s1, &p->y, &t1);
	fp_mul(&t2, &p->z, &z1z1);
	fp_mul(&s2, &q->y, &t2);

	fp_sub(&h, &u2, &u1);
	fp_sub(&rr, &s2, &s1);
	if (u256_is_zero(&h))
	{
		if (u256_is_zero(&rr))
		{
			jpt_dbl(r, p);
		}
		else
		{
			r->inf = 1;
		}
		return;
	}
	fp_dbl(&rr, &rr);                  /* 2*(S2 - S1) */
	fp_dbl(&i_val, &h);
	fp_sqr(&i_val, &i_val);            /* (2*H)^2 */
	fp_mul(&j, &h, &i_val);            /* H * I */
	fp_mul(&v, &u1, &i_val);           /* U1 * I */

	/* X3 = r^2 - J - 2*V */
	fp_sqr(&t1, &rr);
	fp_sub(&t1, &t1, &j);
	fp_dbl(&t2, &v);
	fp_sub(&r->x, &t1, &t2);

	/* Y3 = r*(V - X3) - 2*S1*J */
	fp_sub(&t1, &v, &r->x);
	fp_mul(&t1, &rr, &t1);
	fp_mul(&t2, &s1, &j);
	fp_dbl(&t2, &t2);
	fp_sub(&r->y, &t1, &t2);

	/* Z3 = ((Z1 + Z2)^2 - Z1Z1 - Z2Z2) * H */
	fp_add(&t1, &p->z, &q->z);
	fp_sqr(&t1, &t1);
	fp_sub(&t1, &t1, &z1z1);
	fp_sub(&t1, &t1, &z2z2);
	fp_mul(&r->z, &t1, &h);
	r->inf = 0;
}

static bool jpt_to_affine(u256_t *ax, u256_t *ay, const jpt_t *p)
{
	if (p->inf || u256_is_zero(&p->z)) return false;
	u256_t zi, zi2, zi3;
	fp_inv(&zi, &p->z);
	fp_sqr(&zi2, &zi);
	fp_mul(&zi3, &zi2, &zi);
	fp_mul(ax, &p->x, &zi2);
	fp_mul(ay, &p->y, &zi3);
	return true;
}

/* 4-bit windowed scalar multiplication R = [k]P */
static void jpt_mul(jpt_t *r, const u256_t *k, const u256_t *px, const u256_t *py)
{
	jpt_t tbl[16];
	tbl[0].inf = 1;
	tbl[1].x = *px; tbl[1].y = *py; tbl[1].z = (u256_t){{1, 0, 0, 0}}; tbl[1].inf = 0;
	for (int i = 2; i < 16; i++)
	{
		if (i & 1) jpt_add(&tbl[i], &tbl[i - 1], &tbl[1]);
		else       jpt_dbl(&tbl[i], &tbl[i >> 1]);
	}

	jpt_t acc;
	acc.inf = 1;
	for (int limb = 3; limb >= 0; limb--)
	{
		uint64_t w = k->v[limb];
		for (int nib = 60; nib >= 0; nib -= 4)
		{
			if (!acc.inf)
			{
				jpt_dbl(&acc, &acc);
				jpt_dbl(&acc, &acc);
				jpt_dbl(&acc, &acc);
				jpt_dbl(&acc, &acc);
			}
			uint32_t idx = (uint32_t)((w >> nib) & 0xFULL);
			if (idx)
			{
				jpt_add(&acc, &acc, &tbl[idx]);
			}
		}
	}
	*r = acc;
}

bool tsse_sm2_sw_gen_pub(const uint8_t d[TSSE_SM2_SW_COORD_LEN],
						 uint8_t pub_x[TSSE_SM2_SW_COORD_LEN],
						 uint8_t pub_y[TSSE_SM2_SW_COORD_LEN])
{
	u256_t kv, ox, oy;
	jpt_t res;
	u256_from_be(&kv, d);
	if (u256_is_zero(&kv) || u256_cmp(&kv, &SM2_N) >= 0) return false;
	jpt_mul(&res, &kv, &SM2_GX, &SM2_GY);
	if (!jpt_to_affine(&ox, &oy, &res)) return false;
	u256_to_be(pub_x, &ox);
	u256_to_be(pub_y, &oy);
	return true;
}

bool tsse_sm2_sw_point_mul(const uint8_t d[TSSE_SM2_SW_COORD_LEN],
						   const uint8_t px[TSSE_SM2_SW_COORD_LEN],
						   const uint8_t py[TSSE_SM2_SW_COORD_LEN],
						   uint8_t out_x[TSSE_SM2_SW_COORD_LEN],
						   uint8_t out_y[TSSE_SM2_SW_COORD_LEN])
{
	u256_t kv, x, y, ox, oy;
	jpt_t res;
	u256_from_be(&kv, d);
	u256_from_be(&x, px);
	u256_from_be(&y, py);
	if (u256_is_zero(&kv) || u256_cmp(&kv, &SM2_N) >= 0) return false;
	jpt_mul(&res, &kv, &x, &y);
	if (!jpt_to_affine(&ox, &oy, &res)) return false;
	u256_to_be(out_x, &ox);
	u256_to_be(out_y, &oy);
	return true;
}

bool tsse_sm2_sw_point_add(const uint8_t ax[TSSE_SM2_SW_COORD_LEN],
						   const uint8_t ay[TSSE_SM2_SW_COORD_LEN],
						   const uint8_t bx[TSSE_SM2_SW_COORD_LEN],
						   const uint8_t by[TSSE_SM2_SW_COORD_LEN],
						   uint8_t out_x[TSSE_SM2_SW_COORD_LEN],
						   uint8_t out_y[TSSE_SM2_SW_COORD_LEN])
{
	jpt_t pa, pb, pr;
	u256_t ox, oy;
	u256_from_be(&pa.x, ax); u256_from_be(&pa.y, ay);
	pa.z = (u256_t){{1, 0, 0, 0}}; pa.inf = 0;
	u256_from_be(&pb.x, bx); u256_from_be(&pb.y, by);
	pb.z = (u256_t){{1, 0, 0, 0}}; pb.inf = 0;
	jpt_add(&pr, &pa, &pb);
	if (!jpt_to_affine(&ox, &oy, &pr)) return false;
	u256_to_be(out_x, &ox);
	u256_to_be(out_y, &oy);
	return true;
}

bool tsse_sm2_sw_sign(const uint8_t d[TSSE_SM2_SW_COORD_LEN],
					  const uint8_t k[TSSE_SM2_SW_COORD_LEN],
					  const uint8_t e[TSSE_SM2_SW_COORD_LEN],
					  uint8_t r_out[TSSE_SM2_SW_COORD_LEN],
					  uint8_t s_out[TSSE_SM2_SW_COORD_LEN])
{
	u256_t dv, kv, ev, x1, y1, r, s, one = {{1, 0, 0, 0}}, d1, d1_inv, rd, k_rd;
	jpt_t pt;
	u256_from_be(&dv, d);
	u256_from_be(&kv, k);
	u256_from_be(&ev, e);
	if (u256_is_zero(&kv) || u256_cmp(&kv, &SM2_N) >= 0) return false;
	jpt_mul(&pt, &kv, &SM2_GX, &SM2_GY);
	if (!jpt_to_affine(&x1, &y1, &pt)) return false;

	/* r = (e + x1) mod n */
	while (u256_cmp(&ev, &SM2_N) >= 0) u256_sub_raw(&ev, &ev, &SM2_N);
	while (u256_cmp(&x1, &SM2_N) >= 0) u256_sub_raw(&x1, &x1, &SM2_N);
	fn_add(&r, &ev, &x1);
	if (u256_is_zero(&r)) return false;

	/* s = (1 + d)^(-1) * (k - r * d) mod n */
	fn_add(&d1, &dv, &one);
	fn_inv(&d1_inv, &d1);
	fn_mul(&rd, &r, &dv);
	fn_sub(&k_rd, &kv, &rd);
	fn_mul(&s, &d1_inv, &k_rd);
	if (u256_is_zero(&s)) return false;

	u256_to_be(r_out, &r);
	u256_to_be(s_out, &s);
	return true;
}

bool tsse_sm2_sw_verify(const uint8_t pub_x[TSSE_SM2_SW_COORD_LEN],
						const uint8_t pub_y[TSSE_SM2_SW_COORD_LEN],
						const uint8_t e[TSSE_SM2_SW_COORD_LEN],
						const uint8_t r_in[TSSE_SM2_SW_COORD_LEN],
						const uint8_t s_in[TSSE_SM2_SW_COORD_LEN])
{
	u256_t px, py, ev, r, s, t, x1, y1, R;
	jpt_t p1, p2, sum;
	u256_from_be(&px, pub_x);
	u256_from_be(&py, pub_y);
	u256_from_be(&ev, e);
	u256_from_be(&r, r_in);
	u256_from_be(&s, s_in);

	if (u256_is_zero(&r) || u256_cmp(&r, &SM2_N) >= 0) return false;
	if (u256_is_zero(&s) || u256_cmp(&s, &SM2_N) >= 0) return false;

	fn_add(&t, &r, &s);
	if (u256_is_zero(&t)) return false;

	/* (x1, y1) = [s]G + [t]PA */
	jpt_mul(&p1, &s, &SM2_GX, &SM2_GY);
	jpt_mul(&p2, &t, &px, &py);
	jpt_add(&sum, &p1, &p2);
	if (!jpt_to_affine(&x1, &y1, &sum)) return false;

	while (u256_cmp(&ev, &SM2_N) >= 0) u256_sub_raw(&ev, &ev, &SM2_N);
	while (u256_cmp(&x1, &SM2_N) >= 0) u256_sub_raw(&x1, &x1, &SM2_N);
	fn_add(&R, &ev, &x1);
	return u256_cmp(&R, &r) == 0;
}

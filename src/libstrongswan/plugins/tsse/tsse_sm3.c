/*
 * Native GM/T 0004-2012 SM3 Cryptographic Hash Algorithm for strongSwan
 * Zero OpenSSL dependency; optimized for low-latency IKEv2 control-plane PRF/HMAC.
 */

#include "tsse_sm3.h"
#include "tsse_engine.h"
#include "tsse_sym.h"

#include <stdlib.h>
#include <string.h>

typedef struct private_tsse_sm3_t private_tsse_sm3_t;

struct private_tsse_sm3_t {
	tsse_sm3_t public;
	uint32_t state[8];
	uint64_t count;
	uint8_t buf[64];
	size_t buf_len;
	uint8_t *hw_msg;
	size_t hw_len;
	size_t hw_cap;
};

static inline uint32_t rotl32(uint32_t x, unsigned int n)
{
	return (x << n) | (x >> ((32 - n) & 31));
}

static inline uint32_t load_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
		   ((uint32_t)p[2] << 8)  | ((uint32_t)p[3]);
}

static inline void store_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)(v);
}

static inline uint32_t p0(uint32_t x)
{
	return x ^ rotl32(x, 9) ^ rotl32(x, 17);
}

static inline uint32_t p1(uint32_t x)
{
	return x ^ rotl32(x, 15) ^ rotl32(x, 23);
}

static void sm3_compress(uint32_t state[8], const uint8_t block[64])
{
	uint32_t w[68];
	uint32_t a, b, c, d, e, f, g, h;
	uint32_t ss1, ss2, tt1, tt2, t;
	int j;

	for (j = 0; j < 16; j++)
	{
		w[j] = load_be32(block + j * 4);
	}
	a = state[0]; b = state[1]; c = state[2]; d = state[3];
	e = state[4]; f = state[5]; g = state[6]; h = state[7];

	/* Expand W[j+16] in parallel with round j. The round needs only
	 * W[j] and W[j+4], so the schedule stays comfortably ahead. */
#if defined(__GNUC__) && __GNUC__ >= 8
#pragma GCC unroll 64
#endif
	for (j = 0; j < 64; j++)
	{
		uint32_t ff, gg;
		if (j < 52)
		{
			w[j + 16] = p1(w[j] ^ w[j + 7] ^ rotl32(w[j + 13], 15)) ^
						rotl32(w[j + 3], 7) ^ w[j + 10];
		}
		if (j < 16)
		{
			t = rotl32(0x79cc4519U, j);
			ff = a ^ b ^ c;
			gg = e ^ f ^ g;
		}
		else
		{
			t = rotl32(0x7a879d8aU, j & 31);
			ff = (a & b) | (a & c) | (b & c);
			gg = (e & f) | ((~e) & g);
		}
		ss1 = rotl32(rotl32(a, 12) + e + t, 7);
		ss2 = ss1 ^ rotl32(a, 12);
		tt1 = ff + d + ss2 + (w[j] ^ w[j + 4]);
		tt2 = gg + h + ss1 + w[j];
		d = c;
		c = rotl32(b, 9);
		b = a;
		a = tt1;
		h = g;
		g = rotl32(f, 19);
		f = e;
		e = p0(tt2);
	}

	state[0] ^= a; state[1] ^= b; state[2] ^= c; state[3] ^= d;
	state[4] ^= e; state[5] ^= f; state[6] ^= g; state[7] ^= h;
}

static void sm3_hw_reset(private_tsse_sm3_t *this)
{
	this->hw_len = 0;
}

static bool sm3_hw_append(private_tsse_sm3_t *this, const uint8_t *data, size_t len)
{
	size_t need;

	if (!tsse_engine_sym_enabled() || !len)
	{
		return true;
	}
	need = this->hw_len + len;
	if (need > this->hw_cap)
	{
		size_t cap = this->hw_cap ? this->hw_cap : 256;
		uint8_t *next;
		while (cap < need)
		{
			cap *= 2;
		}
		next = realloc(this->hw_msg, cap);
		if (!next)
		{
			return false;
		}
		this->hw_msg = next;
		this->hw_cap = cap;
	}
	memcpy(this->hw_msg + this->hw_len, data, len);
	this->hw_len += len;
	return true;
}

static void sm3_init_ctx(private_tsse_sm3_t *this)
{
	this->state[0] = 0x7380166fU;
	this->state[1] = 0x4914b2b9U;
	this->state[2] = 0x172442d7U;
	this->state[3] = 0xda8a0600U;
	this->state[4] = 0xa96f30bcU;
	this->state[5] = 0x163138aaU;
	this->state[6] = 0xe38dee4dU;
	this->state[7] = 0xb0fb0e4eU;
	this->count = 0;
	this->buf_len = 0;
	sm3_hw_reset(this);
}

static void sm3_update(private_tsse_sm3_t *this, const uint8_t *data, size_t len)
{
	sm3_hw_append(this, data, len);
	this->count += len;
	if (this->buf_len > 0)
	{
		size_t need = 64 - this->buf_len;
		if (len < need)
		{
			memcpy(this->buf + this->buf_len, data, len);
			this->buf_len += len;
			return;
		}
		memcpy(this->buf + this->buf_len, data, need);
		sm3_compress(this->state, this->buf);
		data += need;
		len -= need;
		this->buf_len = 0;
	}
	while (len >= 64)
	{
		sm3_compress(this->state, data);
		data += 64;
		len -= 64;
	}
	if (len > 0)
	{
		memcpy(this->buf, data, len);
		this->buf_len = len;
	}
}

static void sm3_final(private_tsse_sm3_t *this, uint8_t out[HASH_SIZE_SM3])
{
	uint64_t bit_len;

	if (tsse_engine_sym_enabled() && this->hw_len > 0 &&
		tsse_hw_sm3(this->hw_msg, this->hw_len, out))
	{
		sm3_init_ctx(this);
		return;
	}

	bit_len = this->count * 8;
	this->buf[this->buf_len++] = 0x80;
	if (this->buf_len > 56)
	{
		memset(this->buf + this->buf_len, 0, 64 - this->buf_len);
		sm3_compress(this->state, this->buf);
		this->buf_len = 0;
	}
	memset(this->buf + this->buf_len, 0, 56 - this->buf_len);
	store_be32(this->buf + 56, (uint32_t)(bit_len >> 32));
	store_be32(this->buf + 60, (uint32_t)(bit_len));
	sm3_compress(this->state, this->buf);

	for (int i = 0; i < 8; i++)
	{
		store_be32(out + i * 4, this->state[i]);
	}
	sm3_init_ctx(this);
}

METHOD(hasher_t, reset, bool,
	private_tsse_sm3_t *this)
{
	sm3_init_ctx(this);
	return TRUE;
}

METHOD(hasher_t, get_hash_size, size_t,
	private_tsse_sm3_t *this)
{
	return HASH_SIZE_SM3;
}

METHOD(hasher_t, get_hash, bool,
	private_tsse_sm3_t *this, chunk_t chunk, uint8_t *hash)
{
	if (chunk.len > 0 && chunk.ptr)
	{
		sm3_update(this, chunk.ptr, chunk.len);
	}
	if (hash)
	{
		sm3_final(this, hash);
	}
	return TRUE;
}

METHOD(hasher_t, allocate_hash, bool,
	private_tsse_sm3_t *this, chunk_t chunk, chunk_t *hash)
{
	if (hash)
	{
		*hash = chunk_alloc(HASH_SIZE_SM3);
		return get_hash(this, chunk, hash->ptr);
	}
	return get_hash(this, chunk, NULL);
}

METHOD(hasher_t, destroy, void,
	private_tsse_sm3_t *this)
{
	free(this->hw_msg);
	memwipe(this, sizeof(*this));
	free(this);
}

tsse_sm3_t *tsse_sm3_create(hash_algorithm_t algo)
{
	private_tsse_sm3_t *this;

	if (algo != HASH_SM3)
	{
		return NULL;
	}

	INIT(this,
		.public = {
			.hasher = {
				.get_hash = _get_hash,
				.allocate_hash = _allocate_hash,
				.get_hash_size = _get_hash_size,
				.reset = _reset,
				.destroy = _destroy,
			},
		},
	);
	sm3_init_ctx(this);
	return &this->public;
}

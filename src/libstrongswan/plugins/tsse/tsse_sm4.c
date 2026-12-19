/*
 * Native GM/T 0002-2012 SM4 Block Cipher, SM4-CBC Crypter, and SM4-GCM-16 AEAD
 * Zero OpenSSL dependency.
 */

#include "tsse_sm4.h"

#include <crypto/iv/iv_gen_seq.h>
#include <string.h>

static const uint8_t SM4_SBOX[256] = {
	0xd6,0x90,0xe9,0xfe,0xcc,0xe1,0x3d,0xb7,0x16,0xb6,0x14,0xc2,0x28,0xfb,0x2c,0x05,
	0x2b,0x67,0x9a,0x76,0x2a,0xbe,0x04,0xc3,0xaa,0x44,0x13,0x26,0x49,0x86,0x06,0x99,
	0x9c,0x42,0x50,0xf4,0x91,0xef,0x98,0x7a,0x33,0x54,0x0b,0x43,0xed,0xcf,0xac,0x62,
	0xe4,0xb3,0x1c,0xa9,0xc9,0x08,0xe8,0x95,0x80,0xdf,0x94,0xfa,0x75,0x8f,0x3f,0xa6,
	0x47,0x07,0xa7,0xfc,0xf3,0x73,0x17,0xba,0x83,0x59,0x3c,0x19,0xe6,0x85,0x4f,0xa8,
	0x68,0x6b,0x81,0xb2,0x71,0x64,0xda,0x8b,0xf8,0xeb,0x0f,0x4b,0x70,0x56,0x9d,0x35,
	0x1e,0x24,0x0e,0x5e,0x63,0x58,0xd1,0xa2,0x25,0x22,0x7c,0x3b,0x01,0x21,0x78,0x87,
	0xd4,0x00,0x46,0x57,0x9f,0xd3,0x27,0x52,0x4c,0x36,0x02,0xe7,0xa0,0xc4,0xc8,0x9e,
	0xea,0xbf,0x8a,0xd2,0x40,0xc7,0x38,0xb5,0xa3,0xf7,0xf2,0xce,0xf9,0x61,0x15,0xa1,
	0xe0,0xae,0x5d,0xa4,0x9b,0x34,0x1a,0x55,0xad,0x93,0x32,0x30,0xf5,0x8c,0xb1,0xe3,
	0x1d,0xf6,0xe2,0x2e,0x82,0x66,0xca,0x60,0xc0,0x29,0x23,0xab,0x0d,0x53,0x4e,0x6f,
	0xd5,0xdb,0x37,0x45,0xde,0xfd,0x8e,0x2f,0x03,0xff,0x6a,0x72,0x6d,0x6c,0x5b,0x51,
	0x8d,0x1b,0xaf,0x92,0xbb,0xdd,0xbc,0x7f,0x11,0xd9,0x5c,0x41,0x1f,0x10,0x5a,0xd8,
	0x0a,0xc1,0x31,0x88,0xa5,0xcd,0x7b,0xbd,0x2d,0x74,0xd0,0x12,0xb8,0xe5,0xb4,0xb0,
	0x89,0x69,0x97,0x4a,0x0c,0x96,0x77,0x7e,0x65,0xb9,0xf1,0x09,0xc5,0x6e,0xc6,0x84,
	0x18,0xf0,0x7d,0xec,0x3a,0xdc,0x4d,0x20,0x79,0xee,0x5f,0x3e,0xd7,0xcb,0x39,0x48
};

static const uint32_t SM4_FK[4] = {
	0xa3b1bac6U, 0x56aa3350U, 0x677d9197U, 0xb27022dcU
};

static const uint32_t SM4_CK[32] = {
	0x00070e15U, 0x1c232a31U, 0x383f464dU, 0x545b6269U,
	0x70777e85U, 0x8c939aa1U, 0xa8afb6bdU, 0xc4cbd2d9U,
	0xe0e7eef5U, 0xfc030a11U, 0x181f262dU, 0x343b4249U,
	0x50575e65U, 0x6c737a81U, 0x888f969dU, 0xa4abb2b9U,
	0xc0c7ced5U, 0xdce3eaf1U, 0xf8ff060dU, 0x141b2229U,
	0x30373e45U, 0x4c535a61U, 0x686f767dU, 0x848b9299U,
	0xa0a7aeb5U, 0xbcc3cad1U, 0xd8dfe6edU, 0xf4fb0209U,
	0x10171e25U, 0x2c333a41U, 0x484f565dU, 0x646b7279U
};

static inline uint32_t rotl32(uint32_t x, unsigned int n)
{
	return (x << n) | (x >> (32 - n));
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

static inline uint32_t sm4_tau(uint32_t a)
{
	return ((uint32_t)SM4_SBOX[(a >> 24) & 0xff] << 24) |
		   ((uint32_t)SM4_SBOX[(a >> 16) & 0xff] << 16) |
		   ((uint32_t)SM4_SBOX[(a >>  8) & 0xff] <<  8) |
		   ((uint32_t)SM4_SBOX[(a      ) & 0xff]);
}

static inline uint32_t sm4_t_enc(uint32_t a)
{
	uint32_t b = sm4_tau(a);
	return b ^ rotl32(b, 2) ^ rotl32(b, 10) ^ rotl32(b, 18) ^ rotl32(b, 24);
}

static inline uint32_t sm4_t_key(uint32_t a)
{
	uint32_t b = sm4_tau(a);
	return b ^ rotl32(b, 13) ^ rotl32(b, 23);
}

static void sm4_set_key(uint32_t rk[32], const uint8_t key[16])
{
	uint32_t k[36];
	k[0] = load_be32(key + 0)  ^ SM4_FK[0];
	k[1] = load_be32(key + 4)  ^ SM4_FK[1];
	k[2] = load_be32(key + 8)  ^ SM4_FK[2];
	k[3] = load_be32(key + 12) ^ SM4_FK[3];
	for (int i = 0; i < 32; i++)
	{
		k[i + 4] = k[i] ^ sm4_t_key(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ SM4_CK[i]);
		rk[i] = k[i + 4];
	}
}

static void sm4_crypt_block(const uint32_t rk[32], const uint8_t in[16],
							uint8_t out[16], bool decrypt)
{
	uint32_t x[36];
	x[0] = load_be32(in + 0);
	x[1] = load_be32(in + 4);
	x[2] = load_be32(in + 8);
	x[3] = load_be32(in + 12);
	for (int i = 0; i < 32; i++)
	{
		uint32_t rki = decrypt ? rk[31 - i] : rk[i];
		x[i + 4] = x[i] ^ sm4_t_enc(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ rki);
	}
	store_be32(out + 0,  x[35]);
	store_be32(out + 4,  x[34]);
	store_be32(out + 8,  x[33]);
	store_be32(out + 12, x[32]);
}

/* ==================== SM4-CBC Crypter ==================== */

typedef struct {
	crypter_t public;
	uint32_t rk[32];
} private_sm4_cbc_t;

METHOD(crypter_t, cbc_encrypt, bool,
	private_sm4_cbc_t *this, chunk_t data, chunk_t iv, chunk_t *encrypted)
{
	uint8_t prev[16], block[16];
	uint8_t *out;

	if (iv.len != 16 || (data.len % 16) != 0)
	{
		return FALSE;
	}
	if (encrypted)
	{
		*encrypted = chunk_alloc(data.len);
		out = encrypted->ptr;
	}
	else
	{
		out = data.ptr;
	}
	memcpy(prev, iv.ptr, 16);
	for (size_t off = 0; off < data.len; off += 16)
	{
		for (int i = 0; i < 16; i++)
		{
			block[i] = data.ptr[off + i] ^ prev[i];
		}
		sm4_crypt_block(this->rk, block, out + off, false);
		memcpy(prev, out + off, 16);
	}
	return TRUE;
}

METHOD(crypter_t, cbc_decrypt, bool,
	private_sm4_cbc_t *this, chunk_t data, chunk_t iv, chunk_t *decrypted)
{
	uint8_t prev[16], ct[16], pt[16];
	uint8_t *out;

	if (iv.len != 16 || (data.len % 16) != 0)
	{
		return FALSE;
	}
	if (decrypted)
	{
		*decrypted = chunk_alloc(data.len);
		out = decrypted->ptr;
	}
	else
	{
		out = data.ptr;
	}
	memcpy(prev, iv.ptr, 16);
	for (size_t off = 0; off < data.len; off += 16)
	{
		memcpy(ct, data.ptr + off, 16);
		sm4_crypt_block(this->rk, ct, pt, true);
		for (int i = 0; i < 16; i++)
		{
			out[off + i] = pt[i] ^ prev[i];
		}
		memcpy(prev, ct, 16);
	}
	return TRUE;
}

METHOD(crypter_t, cbc_get_block_size, size_t, private_sm4_cbc_t *this) { return 16; }
METHOD(crypter_t, cbc_get_iv_size, size_t, private_sm4_cbc_t *this) { return 16; }
METHOD(crypter_t, cbc_get_key_size, size_t, private_sm4_cbc_t *this) { return 16; }

METHOD(crypter_t, cbc_set_key, bool, private_sm4_cbc_t *this, chunk_t key)
{
	if (key.len != 16)
	{
		return FALSE;
	}
	sm4_set_key(this->rk, key.ptr);
	return TRUE;
}

METHOD(crypter_t, cbc_destroy, void, private_sm4_cbc_t *this)
{
	memwipe(this->rk, sizeof(this->rk));
	free(this);
}

crypter_t *tsse_sm4_cbc_create(encryption_algorithm_t algo, size_t key_size)
{
	private_sm4_cbc_t *this;
	if (algo != ENCR_SM4_CBC || (key_size != 0 && key_size != 16))
	{
		return NULL;
	}
	INIT(this,
		.public = {
			.encrypt = _cbc_encrypt,
			.decrypt = _cbc_decrypt,
			.get_block_size = _cbc_get_block_size,
			.get_iv_size = _cbc_get_iv_size,
			.get_key_size = _cbc_get_key_size,
			.set_key = _cbc_set_key,
			.destroy = _cbc_destroy,
		},
	);
	return &this->public;
}

/* ==================== SM4-GCM-16 AEAD (RFC 5282 / GM/T) ==================== */

#define SM4_GCM_SALT_LEN 4
#define SM4_GCM_IV_LEN   8
#define SM4_GCM_ICV_LEN  16

typedef struct {
	aead_t public;
	uint32_t rk[32];
	uint8_t h[16];
	uint8_t salt[SM4_GCM_SALT_LEN];
	iv_gen_t *iv_gen;
} private_sm4_gcm_t;

static void gf128_mul(uint8_t x[16], const uint8_t y[16])
{
	uint8_t z[16] = {0};
	uint8_t v[16];
	memcpy(v, y, 16);

	for (int i = 0; i < 128; i++)
	{
		if ((x[i >> 3] >> (7 - (i & 7))) & 1)
		{
			for (int j = 0; j < 16; j++)
			{
				z[j] ^= v[j];
			}
		}
		uint8_t lsb = v[15] & 1;
		for (int j = 15; j > 0; j--)
		{
			v[j] = (uint8_t)((v[j] >> 1) | (v[j - 1] << 7));
		}
		v[0] >>= 1;
		if (lsb)
		{
			v[0] ^= 0xe1;
		}
	}
	memcpy(x, z, 16);
}

static void ghash_update(uint8_t tag[16], const uint8_t h[16],
						 const uint8_t *data, size_t len)
{
	while (len >= 16)
	{
		for (int i = 0; i < 16; i++)
		{
			tag[i] ^= data[i];
		}
		gf128_mul(tag, h);
		data += 16;
		len -= 16;
	}
	if (len > 0)
	{
		for (size_t i = 0; i < len; i++)
		{
			tag[i] ^= data[i];
		}
		gf128_mul(tag, h);
	}
}

static void sm4_gcm_ctr(const uint32_t rk[32], uint8_t j0[16],
						const uint8_t *in, uint8_t *out, size_t len)
{
	uint8_t ctr[16], ks[16];
	uint32_t c = load_be32(j0 + 12);
	memcpy(ctr, j0, 12);

	while (len > 0)
	{
		c++;
		store_be32(ctr + 12, c);
		sm4_crypt_block(rk, ctr, ks, false);
		size_t n = len < 16 ? len : 16;
		for (size_t i = 0; i < n; i++)
		{
			out[i] = in[i] ^ ks[i];
		}
		in += n;
		out += n;
		len -= n;
	}
}

static void sm4_gcm_compute_tag(private_sm4_gcm_t *this, const uint8_t j0[16],
								chunk_t assoc, const uint8_t *ct, size_t ct_len,
								uint8_t tag[16])
{
	uint8_t len_block[16];
	uint8_t ej0[16];
	uint64_t a_bits = (uint64_t)assoc.len * 8;
	uint64_t c_bits = (uint64_t)ct_len * 8;

	memset(tag, 0, 16);
	if (assoc.len > 0)
	{
		ghash_update(tag, this->h, assoc.ptr, assoc.len);
	}
	if (ct_len > 0)
	{
		ghash_update(tag, this->h, ct, ct_len);
	}
	store_be32(len_block + 0,  (uint32_t)(a_bits >> 32));
	store_be32(len_block + 4,  (uint32_t)(a_bits));
	store_be32(len_block + 8,  (uint32_t)(c_bits >> 32));
	store_be32(len_block + 12, (uint32_t)(c_bits));
	ghash_update(tag, this->h, len_block, 16);

	sm4_crypt_block(this->rk, j0, ej0, false);
	for (int i = 0; i < 16; i++)
	{
		tag[i] ^= ej0[i];
	}
}

METHOD(aead_t, gcm_encrypt, bool,
	private_sm4_gcm_t *this, chunk_t plain, chunk_t assoc, chunk_t iv,
	chunk_t *encrypted)
{
	uint8_t j0[16];
	uint8_t *out;

	if (iv.len != SM4_GCM_IV_LEN)
	{
		return FALSE;
	}
	memcpy(j0, this->salt, SM4_GCM_SALT_LEN);
	memcpy(j0 + SM4_GCM_SALT_LEN, iv.ptr, SM4_GCM_IV_LEN);
	store_be32(j0 + 12, 1);

	if (encrypted)
	{
		*encrypted = chunk_alloc(plain.len + SM4_GCM_ICV_LEN);
		out = encrypted->ptr;
	}
	else
	{
		out = plain.ptr;
	}

	sm4_gcm_ctr(this->rk, j0, plain.ptr, out, plain.len);
	sm4_gcm_compute_tag(this, j0, assoc, out, plain.len, out + plain.len);
	return TRUE;
}

METHOD(aead_t, gcm_decrypt, bool,
	private_sm4_gcm_t *this, chunk_t encrypted, chunk_t assoc, chunk_t iv,
	chunk_t *plain)
{
	uint8_t j0[16], expected[16];
	size_t ct_len;
	uint8_t *out;

	if (iv.len != SM4_GCM_IV_LEN || encrypted.len < SM4_GCM_ICV_LEN)
	{
		return FALSE;
	}
	ct_len = encrypted.len - SM4_GCM_ICV_LEN;
	memcpy(j0, this->salt, SM4_GCM_SALT_LEN);
	memcpy(j0 + SM4_GCM_SALT_LEN, iv.ptr, SM4_GCM_IV_LEN);
	store_be32(j0 + 12, 1);

	sm4_gcm_compute_tag(this, j0, assoc, encrypted.ptr, ct_len, expected);
	if (!memeq_const(expected, encrypted.ptr + ct_len, SM4_GCM_ICV_LEN))
	{
		return FALSE;
	}

	if (plain)
	{
		*plain = chunk_alloc(ct_len);
		out = plain->ptr;
	}
	else
	{
		out = encrypted.ptr;
	}
	sm4_gcm_ctr(this->rk, j0, encrypted.ptr, out, ct_len);
	return TRUE;
}

METHOD(aead_t, gcm_get_block_size, size_t, private_sm4_gcm_t *this) { return 1; }
METHOD(aead_t, gcm_get_icv_size, size_t, private_sm4_gcm_t *this) { return SM4_GCM_ICV_LEN; }
METHOD(aead_t, gcm_get_iv_size, size_t, private_sm4_gcm_t *this) { return SM4_GCM_IV_LEN; }
METHOD(aead_t, gcm_get_iv_gen, iv_gen_t*, private_sm4_gcm_t *this) { return this->iv_gen; }
METHOD(aead_t, gcm_get_key_size, size_t, private_sm4_gcm_t *this) { return 16 + SM4_GCM_SALT_LEN; }

METHOD(aead_t, gcm_set_key, bool, private_sm4_gcm_t *this, chunk_t key)
{
	uint8_t zero[16] = {0};
	if (key.len != 16 + SM4_GCM_SALT_LEN)
	{
		return FALSE;
	}
	sm4_set_key(this->rk, key.ptr);
	memcpy(this->salt, key.ptr + 16, SM4_GCM_SALT_LEN);
	sm4_crypt_block(this->rk, zero, this->h, false);
	return TRUE;
}

METHOD(aead_t, gcm_destroy, void, private_sm4_gcm_t *this)
{
	this->iv_gen->destroy(this->iv_gen);
	memwipe(this->rk, sizeof(this->rk));
	memwipe(this->h, sizeof(this->h));
	memwipe(this->salt, sizeof(this->salt));
	free(this);
}

aead_t *tsse_sm4_gcm_create(encryption_algorithm_t algo, size_t key_size,
							size_t salt_size)
{
	private_sm4_gcm_t *this;
	if (algo != ENCR_SM4_GCM_ICV16 ||
		(key_size != 0 && key_size != 16) ||
		(salt_size != 0 && salt_size != SM4_GCM_SALT_LEN))
	{
		return NULL;
	}
	INIT(this,
		.public = {
			.encrypt = _gcm_encrypt,
			.decrypt = _gcm_decrypt,
			.get_block_size = _gcm_get_block_size,
			.get_icv_size = _gcm_get_icv_size,
			.get_iv_size = _gcm_get_iv_size,
			.get_iv_gen = _gcm_get_iv_gen,
			.get_key_size = _gcm_get_key_size,
			.set_key = _gcm_set_key,
			.destroy = _gcm_destroy,
		},
		.iv_gen = iv_gen_seq_create(),
	);
	return &this->public;
}

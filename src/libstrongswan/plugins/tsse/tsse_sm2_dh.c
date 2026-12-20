/*
 * Hardware-accelerated SM2 Elliptic Curve Diffie-Hellman (KE_SM2)
 * Uses M88STAR5 cpaCyEcsm2GeneratorMultiply ([d]G) and
 * cpaCyEcsm2PointMultiply ([d]Q_peer) asynchronously via tsse_engine.
 */

#include "tsse_sm2_dh.h"
#include "tsse_engine.h"

#include <library.h>
#include <utils/debug.h>
#include <string.h>

typedef struct private_tsse_sm2_dh_t private_tsse_sm2_dh_t;

struct private_tsse_sm2_dh_t {
	tsse_sm2_dh_t public;
	uint8_t priv[TSSE_SM2_COORD_LEN];
	uint8_t pub[TSSE_SM2_PUB_LEN];
	uint8_t peer_pub[TSSE_SM2_PUB_LEN];
	uint8_t shared[TSSE_SM2_COORD_LEN];
	bool has_pub;
	bool has_peer;
	bool computed;
};

METHOD(key_exchange_t, get_public_key, bool,
	private_tsse_sm2_dh_t *this, chunk_t *value)
{
	if (!this->has_pub)
	{
		const tsse_engine_config_t *cfg = tsse_engine_get_config();

		/* In IKE_SA_INIT the responder already knows the peer point.
		 * The initiator still generates its public key independently. */
		if (this->has_peer && !this->computed && cfg->parallel_dh &&
			!cfg->simulate_sm2_cert_auth && tsse_engine_hw_active())
		{
			if (!tsse_sm2_respond(this->priv, this->peer_pub,
								  this->pub, this->shared))
			{
				memwipe(this->shared, sizeof(this->shared));
				return FALSE;
			}
			this->computed = TRUE;
		}
		else if (!tsse_sm2_gen_pub(this->priv, this->pub,
							  this->pub + TSSE_SM2_COORD_LEN))
		{
			DBG1(DBG_LIB, "tsse: SM2 generator multiply failed");
			return FALSE;
		}
		/* Optional GM/T 0023-2023 SM2 certificate auth workload benchmark:
		 * execute 1 real SM2 Sign (HW or SW) alongside ephemeral keygen. */
		if (tsse_engine_get_config()->simulate_sm2_cert_auth)
		{
			static const uint8_t d[32] = {
				0x40,0xe5,0x5c,0x02,0x8d,0xc1,0xf0,0x5c,0xf9,0x19,0xf1,0x46,0xb2,0xe5,0x31,0xc7,
				0x94,0x12,0x2e,0xeb,0x10,0x6f,0x15,0x5f,0x38,0x9e,0x08,0x24,0x91,0x6e,0xf4,0xd2
			};
			static const uint8_t k[32] = {
				0xa8,0x8c,0xdc,0xd3,0x5d,0xe4,0xa8,0x0c,0x60,0xc0,0xca,0x06,0x15,0x67,0x63,0x06,
				0x23,0x01,0xb3,0xf6,0x29,0x1f,0x8a,0x74,0xa0,0x47,0xe3,0x69,0x22,0xd7,0xbc,0xca
			};
			static const uint8_t e[32] = {
				0x23,0x2a,0xe8,0xa7,0x10,0x1c,0x03,0xa5,0xa2,0xfd,0x45,0x97,0xf3,0xe0,0x73,0x34,
				0xd0,0xc8,0xda,0x7e,0x6b,0x52,0xa8,0x71,0x63,0x3c,0xcb,0x6d,0x32,0x6e,0x97,0x56
			};
			uint8_t r[32], s[32];
			if (!tsse_sm2_sign(d, k, e, r, s))
			{
				return FALSE;
			}
		}
		this->has_pub = TRUE;
	}
	*value = chunk_clone(chunk_from_thing(this->pub));
	return TRUE;
}

METHOD(key_exchange_t, set_public_key, bool,
	private_tsse_sm2_dh_t *this, chunk_t value)
{
	if (value.len != TSSE_SM2_PUB_LEN)
	{
		DBG1(DBG_LIB, "tsse: invalid SM2 peer pubkey len %zu (expected 64)",
			 value.len);
		return FALSE;
	}
	memwipe(this->shared, sizeof(this->shared));
	memcpy(this->peer_pub, value.ptr, TSSE_SM2_PUB_LEN);
	this->has_peer = TRUE;
	this->computed = FALSE;
	return TRUE;
}

METHOD(key_exchange_t, get_shared_secret, bool,
	private_tsse_sm2_dh_t *this, chunk_t *secret)
{
	uint8_t out_y[TSSE_SM2_COORD_LEN];

	if (!this->has_peer)
	{
		return FALSE;
	}
	if (!this->computed)
	{
		if (!tsse_sm2_point_mul(this->priv, this->peer_pub,
								this->peer_pub + TSSE_SM2_COORD_LEN,
								this->shared, out_y))
		{
			DBG1(DBG_LIB, "tsse: SM2 point multiply failed");
			return FALSE;
		}
		if (tsse_engine_get_config()->simulate_sm2_cert_auth)
		{
			/* Execute 1 real SM2 Verify (HW or SW) modeling peer cert+AUTH check */
			static const uint8_t d[32] = {
				0x40,0xe5,0x5c,0x02,0x8d,0xc1,0xf0,0x5c,0xf9,0x19,0xf1,0x46,0xb2,0xe5,0x31,0xc7,
				0x94,0x12,0x2e,0xeb,0x10,0x6f,0x15,0x5f,0x38,0x9e,0x08,0x24,0x91,0x6e,0xf4,0xd2
			};
			static const uint8_t k[32] = {
				0xa8,0x8c,0xdc,0xd3,0x5d,0xe4,0xa8,0x0c,0x60,0xc0,0xca,0x06,0x15,0x67,0x63,0x06,
				0x23,0x01,0xb3,0xf6,0x29,0x1f,0x8a,0x74,0xa0,0x47,0xe3,0x69,0x22,0xd7,0xbc,0xca
			};
			static const uint8_t e[32] = {
				0x23,0x2a,0xe8,0xa7,0x10,0x1c,0x03,0xa5,0xa2,0xfd,0x45,0x97,0xf3,0xe0,0x73,0x34,
				0xd0,0xc8,0xda,0x7e,0x6b,0x52,0xa8,0x71,0x63,0x3c,0xcb,0x6d,0x32,0x6e,0x97,0x56
			};
			static uint8_t px[32], py[32], rr[32], ss[32];
			static volatile int cert_vec_ready = 0;
			if (!__atomic_load_n(&cert_vec_ready, __ATOMIC_ACQUIRE))
			{
				uint8_t tpx[32], tpy[32], tr[32], ts[32];
				if (tsse_sm2_gen_pub(d, tpx, tpy) &&
					tsse_sm2_sign(d, k, e, tr, ts))
				{
					memcpy(px, tpx, 32); memcpy(py, tpy, 32);
					memcpy(rr, tr, 32);  memcpy(ss, ts, 32);
					__atomic_store_n(&cert_vec_ready, 1, __ATOMIC_RELEASE);
				}
			}
			if (!tsse_sm2_verify(px, py, e, rr, ss))
			{
				return FALSE;
			}
		}
		memwipe(out_y, sizeof(out_y));
		this->computed = TRUE;
	}
	*secret = chunk_clone(chunk_from_thing(this->shared));
	return TRUE;
}

METHOD(key_exchange_t, get_method, key_exchange_method_t,
	private_tsse_sm2_dh_t *this)
{
	return KE_SM2;
}

METHOD(key_exchange_t, destroy, void,
	private_tsse_sm2_dh_t *this)
{
	memwipe(this->priv, sizeof(this->priv));
	memwipe(this->shared, sizeof(this->shared));
	free(this);
}

/* Use rejection sampling so ephemeral keys cover the whole scalar range. */
static bool valid_scalar(const uint8_t *scalar)
{
	static const uint8_t order[32] = {
		0xff,0xff,0xff,0xfe,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
		0x72,0x03,0xdf,0x6b,0x21,0xc6,0x05,0x2b,0x53,0xbb,0xf4,0x09,0x39,0xd5,0x41,0x23
	};
	static const uint8_t zero[32] = { 0 };
	return !memeq_const(scalar, zero, sizeof(zero)) &&
		   memcmp(scalar, order, sizeof(order)) < 0;
}

tsse_sm2_dh_t *tsse_sm2_dh_create(key_exchange_method_t method)
{
	private_tsse_sm2_dh_t *this;
	rng_t *rng;

	if (method != KE_SM2 || !tsse_engine_available())
	{
		return NULL;
	}

	rng = lib->crypto->create_rng(lib->crypto, RNG_STRONG);
	if (!rng)
	{
		return NULL;
	}

	INIT(this,
		.public = {
			.ke = {
				.get_shared_secret = _get_shared_secret,
				.set_public_key = _set_public_key,
				.get_public_key = _get_public_key,
				.get_method = _get_method,
				.destroy = _destroy,
			},
		},
	);

	for (int attempt = 0; attempt < 16; attempt++)
	{
		if (!rng->get_bytes(rng, sizeof(this->priv), this->priv))
		{
			break;
		}
		if (valid_scalar(this->priv))
		{
			rng->destroy(rng);
			return &this->public;
		}
	}
	rng->destroy(rng);
	destroy(this);
	return NULL;
}

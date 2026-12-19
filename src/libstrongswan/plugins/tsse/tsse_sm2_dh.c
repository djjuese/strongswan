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
		if (!tsse_sm2_gen_pub(this->priv, this->pub,
							  this->pub + TSSE_SM2_COORD_LEN))
		{
			DBG1(DBG_LIB, "tsse: HW SM2 generator multiply failed");
			return FALSE;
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
			DBG1(DBG_LIB, "tsse: HW SM2 point multiply failed");
			return FALSE;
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

	if (!rng->get_bytes(rng, TSSE_SM2_COORD_LEN, this->priv))
	{
		rng->destroy(rng);
		free(this);
		return NULL;
	}
	rng->destroy(rng);

	/* Ensure 1 <= priv < n_sm2 (0xFFFFFFFEFFFFFFFF...7203DF6B21C6052B53BBF40939D54123) */
	this->priv[0] &= 0x7F;
	this->priv[TSSE_SM2_COORD_LEN - 1] |= 0x01;

	return &this->public;
}

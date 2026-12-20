/*
 * Montage-Tech M88STAR5 Native Async TSSE GM Crypto Plugin for strongSwan
 *
 * Bypasses OpenSSL completely (zero synchronous OpenSSL / sched_yield spin):
 * - KE_SM2 (1031): M88STAR5 HW async SM2-ECDH via libtsse/libusdm + sem_wait
 * - HASH_SM3 (1032): GM/T 0004-2012 SM3 (powers PRF_HMAC_SM3 & AUTH_HMAC_SM3)
 * - ENCR_SM4_CBC (1031) & ENCR_SM4_GCM_ICV16 (1032): GM/T 0002-2012 SM4 IKE
 */

#include "tsse_plugin.h"
#include "tsse_engine.h"
#include "tsse_sm2_dh.h"
#include "tsse_sm3.h"
#include "tsse_sm4.h"
#include "tsse_sym.h"

#include <library.h>
#include <utils/debug.h>
#include <string.h>

typedef struct private_tsse_plugin_t private_tsse_plugin_t;

struct private_tsse_plugin_t {
	tsse_plugin_t public;
};

static void tsse_hw_self_test(void)
{
	/* Standard GM/T 0003-2012 SM2 hardware sign + verify self-test */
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
	uint8_t px[32], py[32], r[32], s[32];

	if (!tsse_engine_available())
	{
		return;
	}
	bool ok_kg = tsse_sm2_gen_pub(d, px, py);
	bool ok_sg = ok_kg && tsse_sm2_sign(d, k, e, r, s);
	bool ok_vf = ok_sg && tsse_sm2_verify(px, py, e, r, s);
	DBG1(DBG_LIB, "tsse: SM2 (%s) self-test kg=%s sign=%s verify=%s",
		 tsse_engine_hw_active() ? "M88STAR5-HW" : "CPU-SW",
		 ok_kg ? "PASS" : "FAIL", ok_sg ? "PASS" : "FAIL", ok_vf ? "PASS" : "FAIL");
}

METHOD(plugin_t, get_name, char*,
	private_tsse_plugin_t *this)
{
	return "tsse";
}

METHOD(plugin_t, get_features, int,
	private_tsse_plugin_t *this, plugin_feature_t *features[])
{
	static plugin_feature_t f[] = {
		/* M88STAR5 HW async SM2 Elliptic Curve Diffie-Hellman */
		PLUGIN_REGISTER(KE, tsse_sm2_dh_create),
			PLUGIN_PROVIDE(KE, KE_SM2),
				PLUGIN_DEPENDS(RNG, RNG_STRONG),
		/* GM/T 0004-2012 SM3 Hasher (powers PRF_HMAC_SM3 & AUTH_HMAC_SM3) */
		PLUGIN_REGISTER(HASHER, tsse_sm3_create),
			PLUGIN_PROVIDE(HASHER, HASH_SM3),
		/* GM/T 0002-2012 SM4-CBC & SM4-GCM-16 for IKEv2 control-plane encryption */
		PLUGIN_REGISTER(CRYPTER, tsse_sm4_cbc_create),
			PLUGIN_PROVIDE(CRYPTER, ENCR_SM4_CBC, 16),
		PLUGIN_REGISTER(AEAD, tsse_sm4_gcm_create),
			PLUGIN_PROVIDE(AEAD, ENCR_SM4_GCM_ICV16, 16),
	};
	*features = f;
	return countof(f);
}

METHOD(plugin_t, destroy, void,
	private_tsse_plugin_t *this)
{
	uint64_t sm3 = 0, sm4 = 0, fallback = 0;

	tsse_hw_sym_get_stats(&sm3, &sm4, &fallback);
	if (sm3 || sm4 || fallback)
	{
		DBG1(DBG_LIB, "tsse: hw_sym sm3=%llu sm4=%llu fallback=%llu",
			 (unsigned long long)sm3, (unsigned long long)sm4,
			 (unsigned long long)fallback);
	}
	tsse_engine_deinit();
	free(this);
}

PLUGIN_DEFINE(tsse)
{
	private_tsse_plugin_t *this;

	/* Only charon daemon acquires M88STAR5 hardware VF instances via tssemgr;
	 * short-lived CLI utilities (swanctl/pki) skip HW init to avoid VF churn. */
	if (lib->ns && streq(lib->ns, "charon"))
	{
		if (!tsse_engine_init())
		{
			DBG1(DBG_LIB, "tsse: M88STAR5 HW engine unavailable, registering SW SM3/SM4 only");
		}
		else
		{
			tsse_hw_self_test();
		}
	}

	INIT(this,
		.public = {
			.plugin = {
				.get_name = _get_name,
				.get_features = _get_features,
				.destroy = _destroy,
			},
		},
	);
	return &this->public.plugin;
}

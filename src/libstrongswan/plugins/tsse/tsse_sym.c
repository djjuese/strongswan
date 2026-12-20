/*
 * Blocking M88STAR5 SM3 / SM4-CBC / SM4-GCM offload for IKEv2.
 * Sessions and DMA scratch buffers are cached per thread to avoid
 * repeating CPA session setup on every IKE packet.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "tsse_sym.h"
#include "tsse_engine.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <library.h>
#include <utils/debug.h>

#include "cpa.h"
#include "cpa_cy_sym.h"
#include "qae_mem.h"

#define TSSE_SYM_TIMEOUT_NS  5000000000ULL
#define TSSE_SYM_AAD_MAX     240
#define TSSE_SYM_ALIGN       64
#define TSSE_SYM_BUF_MIN     2048

typedef struct {
	_Alignas(64) atomic_int done;
	CpaStatus status;
	CpaBoolean verify;
} tsse_sym_wait_t;

typedef struct {
	uint32_t inst;
	CpaInstanceHandle handle;
	CpaCySymSessionCtx sm3;
	CpaCySymSessionCtx gcm;
	CpaCySymSessionCtx cbc;
	uint8_t gcm_key[16];
	uint8_t cbc_key[16];
	uint32_t gcm_aad;
	bool gcm_enc;
	bool cbc_enc;
	bool gcm_valid;
	bool cbc_valid;
	Cpa32U meta;
	uint8_t *src;
	uint8_t *dst;
	uint8_t *digest;
	uint8_t *iv;
	uint8_t *aad;
	uint8_t *tag;
	size_t buf_cap;
	CpaBufferList src_list;
	CpaBufferList dst_list;
	CpaFlatBuffer src_flat;
	CpaFlatBuffer dst_flat;
} tsse_sym_tls_t;

static atomic_uint_fast64_t g_sm3_ops;
static atomic_uint_fast64_t g_sm4_ops;
static atomic_uint_fast64_t g_fallback;
static atomic_uint g_rr;
static __thread tsse_sym_tls_t t_sym;

static void tsse_sym_cb(void *tag, CpaStatus status, const CpaCySymOp op,
						void *op_data, CpaBufferList *dst, CpaBoolean verify)
{
	tsse_sym_wait_t *w = tag;
	(void)op; (void)op_data; (void)dst;
	w->status = status;
	w->verify = verify;
	atomic_store_explicit(&w->done, 1, memory_order_release);
}

static uint8_t *tsse_dma_alloc(size_t len)
{
	return qaeMemAllocNUMA(len ? len : 1, 0, TSSE_SYM_ALIGN);
}

static void tsse_dma_free(void *p)
{
	if (p)
	{
		qaeMemFreeNUMA(&p);
	}
}

static uint32_t tsse_pick_inst(void)
{
	uint32_t n = tsse_engine_instance_count();
	if (!n)
	{
		return 0;
	}
	return atomic_fetch_add_explicit(&g_rr, 1, memory_order_relaxed) % n;
}

static void tsse_free_session(CpaInstanceHandle handle, CpaCySymSessionCtx *session)
{
	if (*session)
	{
		cpaCySymRemoveSession(handle, *session);
		qaeMemFreeNUMA((void **)session);
		*session = NULL;
	}
}

static bool tsse_init_session(CpaInstanceHandle handle,
							  CpaCySymSessionSetupData *setup,
							  CpaCySymSessionCtx *session)
{
	Cpa32U size = 0;

	if (cpaCySymSessionCtxGetSize(handle, setup, &size) != CPA_STATUS_SUCCESS)
	{
		return false;
	}
	*session = qaeMemAllocNUMA(size, 0, TSSE_SYM_ALIGN);
	if (!*session)
	{
		return false;
	}
	if (cpaCySymInitSession(handle, tsse_sym_cb, setup, *session) != CPA_STATUS_SUCCESS)
	{
		qaeMemFreeNUMA((void **)session);
		*session = NULL;
		return false;
	}
	return true;
}

static bool tsse_tls_bind(tsse_sym_tls_t *tls)
{
	uint32_t inst;
	CpaInstanceHandle handle;

	if (tls->handle)
	{
		return true;
	}
	inst = tsse_pick_inst();
	handle = tsse_engine_instance_handle(inst);
	if (!handle)
	{
		return false;
	}
	tls->inst = inst;
	tls->handle = handle;
	if (!tls->meta &&
		cpaCyBufferListGetMetaSize(handle, 1, &tls->meta) != CPA_STATUS_SUCCESS)
	{
		return false;
	}
	if (!tls->src_list.pPrivateMetaData && tls->meta)
	{
		tls->src_list.pPrivateMetaData = tsse_dma_alloc(tls->meta);
		tls->dst_list.pPrivateMetaData = tsse_dma_alloc(tls->meta);
		if (!tls->src_list.pPrivateMetaData || !tls->dst_list.pPrivateMetaData)
		{
			return false;
		}
	}
	if (!tls->digest)
	{
		tls->digest = tsse_dma_alloc(32);
		tls->iv = tsse_dma_alloc(16);
		tls->aad = tsse_dma_alloc(TSSE_SYM_AAD_MAX);
		tls->tag = tsse_dma_alloc(16);
		if (!tls->digest || !tls->iv || !tls->aad || !tls->tag)
		{
			return false;
		}
	}
	return true;
}

static bool tsse_tls_reserve(tsse_sym_tls_t *tls, size_t len)
{
	size_t need = len < TSSE_SYM_BUF_MIN ? TSSE_SYM_BUF_MIN : len;

	if (tls->buf_cap >= need)
	{
		return true;
	}
	tsse_dma_free(tls->src);
	tsse_dma_free(tls->dst);
	tls->src = tsse_dma_alloc(need);
	tls->dst = tsse_dma_alloc(need);
	if (!tls->src || !tls->dst)
	{
		tls->buf_cap = 0;
		return false;
	}
	tls->buf_cap = need;
	return true;
}

static void tsse_fill_lists(tsse_sym_tls_t *tls, uint32_t len)
{
	tls->src_flat.pData = tls->src;
	tls->src_flat.dataLenInBytes = len;
	tls->dst_flat.pData = tls->dst;
	tls->dst_flat.dataLenInBytes = len;
	tls->src_list.numBuffers = 1;
	tls->src_list.pBuffers = &tls->src_flat;
	tls->dst_list.numBuffers = 1;
	tls->dst_list.pBuffers = &tls->dst_flat;
}

static bool tsse_wait_op(uint32_t inst, tsse_sym_wait_t *w)
{
	struct timespec ts;
	uint64_t deadline;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	deadline = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec +
			   TSSE_SYM_TIMEOUT_NS;
	for (uint32_t iter = 1; !atomic_load_explicit(&w->done, memory_order_acquire); iter++)
	{
		tsse_engine_poll_instance(inst);
		if (!(iter & 255))
		{
			clock_gettime(CLOCK_MONOTONIC, &ts);
			if ((uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec >= deadline)
			{
				DBG1(DBG_LIB, "tsse: symmetric op timed out");
				return false;
			}
		}
	}
	return w->status == CPA_STATUS_SUCCESS;
}

static bool tsse_submit_wait(tsse_sym_tls_t *tls, CpaCySymOpData *op, tsse_sym_wait_t *w)
{
	CpaStatus st;

	atomic_store_explicit(&w->done, 0, memory_order_relaxed);
	w->status = CPA_STATUS_FAIL;
	w->verify = CPA_FALSE;
	for (int retry = 0; retry < 2000; retry++)
	{
		st = cpaCySymPerformOp(tls->handle, w, op, &tls->src_list, &tls->dst_list, &w->verify);
		if (st == CPA_STATUS_SUCCESS)
		{
			return tsse_wait_op(tls->inst, w);
		}
		if (st != CPA_STATUS_RETRY)
		{
			return false;
		}
		tsse_engine_poll_instance(tls->inst);
		if (retry >= 32)
		{
			usleep(5);
		}
	}
	return false;
}

static bool tsse_ensure_sm3(tsse_sym_tls_t *tls)
{
	CpaCySymSessionSetupData setup = {0};

	if (tls->sm3)
	{
		return true;
	}
	setup.sessionPriority = CPA_CY_PRIORITY_NORMAL;
	setup.symOperation = CPA_CY_SYM_OP_HASH;
	setup.hashSetupData.hashAlgorithm = CPA_CY_SYM_HASH_SM3;
	setup.hashSetupData.hashMode = CPA_CY_SYM_HASH_MODE_PLAIN;
	setup.hashSetupData.digestResultLenInBytes = 32;
	setup.digestIsAppended = CPA_FALSE;
	setup.verifyDigest = CPA_FALSE;
	setup.partialsNotRequired = CPA_TRUE;
	return tsse_init_session(tls->handle, &setup, &tls->sm3);
}

static bool tsse_ensure_gcm(tsse_sym_tls_t *tls, bool encrypt,
							const uint8_t key[16], uint32_t aad_len)
{
	CpaCySymSessionSetupData setup = {0};

	if (tls->gcm_valid && tls->gcm_enc == encrypt && tls->gcm_aad == aad_len &&
		!memcmp(tls->gcm_key, key, 16))
	{
		return true;
	}
	tsse_free_session(tls->handle, &tls->gcm);
	tls->gcm_valid = false;
	setup.sessionPriority = CPA_CY_PRIORITY_NORMAL;
	setup.symOperation = CPA_CY_SYM_OP_ALGORITHM_CHAINING;
	setup.cipherSetupData.cipherAlgorithm = CPA_CY_SYM_CIPHER_SM4_GCM;
	setup.cipherSetupData.cipherKeyLenInBytes = 16;
	setup.cipherSetupData.pCipherKey = (Cpa8U *)key;
	setup.hashSetupData.hashAlgorithm = CPA_CY_SYM_HASH_SM4_GCM;
	setup.hashSetupData.hashMode = CPA_CY_SYM_HASH_MODE_AUTH;
	setup.hashSetupData.digestResultLenInBytes = 16;
	setup.hashSetupData.authModeSetupData.aadLenInBytes = aad_len;
	setup.digestIsAppended = CPA_FALSE;
	setup.partialsNotRequired = CPA_TRUE;
	if (encrypt)
	{
		setup.algChainOrder = CPA_CY_SYM_ALG_CHAIN_ORDER_CIPHER_THEN_HASH;
		setup.cipherSetupData.cipherDirection = CPA_CY_SYM_CIPHER_DIRECTION_ENCRYPT;
	}
	else
	{
		setup.algChainOrder = CPA_CY_SYM_ALG_CHAIN_ORDER_HASH_THEN_CIPHER;
		setup.cipherSetupData.cipherDirection = CPA_CY_SYM_CIPHER_DIRECTION_DECRYPT;
	}
	if (!tsse_init_session(tls->handle, &setup, &tls->gcm))
	{
		return false;
	}
	memcpy(tls->gcm_key, key, 16);
	tls->gcm_aad = aad_len;
	tls->gcm_enc = encrypt;
	tls->gcm_valid = true;
	return true;
}

static bool tsse_ensure_cbc(tsse_sym_tls_t *tls, bool encrypt, const uint8_t key[16])
{
	CpaCySymSessionSetupData setup = {0};

	if (tls->cbc_valid && tls->cbc_enc == encrypt && !memcmp(tls->cbc_key, key, 16))
	{
		return true;
	}
	tsse_free_session(tls->handle, &tls->cbc);
	tls->cbc_valid = false;
	setup.sessionPriority = CPA_CY_PRIORITY_NORMAL;
	setup.symOperation = CPA_CY_SYM_OP_CIPHER;
	setup.cipherSetupData.cipherAlgorithm = CPA_CY_SYM_CIPHER_SM4_CBC;
	setup.cipherSetupData.cipherKeyLenInBytes = 16;
	setup.cipherSetupData.pCipherKey = (Cpa8U *)key;
	setup.cipherSetupData.cipherDirection = encrypt ?
		CPA_CY_SYM_CIPHER_DIRECTION_ENCRYPT : CPA_CY_SYM_CIPHER_DIRECTION_DECRYPT;
	setup.partialsNotRequired = CPA_TRUE;
	if (!tsse_init_session(tls->handle, &setup, &tls->cbc))
	{
		return false;
	}
	memcpy(tls->cbc_key, key, 16);
	tls->cbc_enc = encrypt;
	tls->cbc_valid = true;
	return true;
}

bool tsse_hw_sm3(const uint8_t *data, size_t len, uint8_t out[32])
{
	CpaCySymOpData op = {0};
	tsse_sym_wait_t wait = {0};
	bool ok = false;

	if (!tsse_engine_sym_enabled() || !out || len > 65535)
	{
		atomic_fetch_add_explicit(&g_fallback, 1, memory_order_relaxed);
		return false;
	}
	if (!tsse_tls_bind(&t_sym) || !tsse_tls_reserve(&t_sym, len) || !tsse_ensure_sm3(&t_sym))
	{
		goto done;
	}
	if (len && data)
	{
		memcpy(t_sym.src, data, len);
	}
	tsse_fill_lists(&t_sym, (uint32_t)len);
	op.sessionCtx = t_sym.sm3;
	op.packetType = CPA_CY_SYM_PACKET_TYPE_FULL;
	op.hashStartSrcOffsetInBytes = 0;
	op.messageLenToHashInBytes = (Cpa32U)len;
	op.pDigestResult = t_sym.digest;
	if (tsse_submit_wait(&t_sym, &op, &wait))
	{
		memcpy(out, t_sym.digest, 32);
		atomic_fetch_add_explicit(&g_sm3_ops, 1, memory_order_relaxed);
		ok = true;
	}

done:
	if (!ok)
	{
		atomic_fetch_add_explicit(&g_fallback, 1, memory_order_relaxed);
	}
	return ok;
}

bool tsse_hw_sm4_cbc(bool encrypt, const uint8_t key[16], const uint8_t iv[16],
					 const uint8_t *in, uint8_t *out, size_t len)
{
	CpaCySymOpData op = {0};
	tsse_sym_wait_t wait = {0};
	bool ok = false;

	if (!tsse_engine_sym_enabled() || !key || !iv || !in || !out ||
		len == 0 || (len % 16) != 0 || len > 65535)
	{
		return false;
	}
	if (!tsse_tls_bind(&t_sym) || !tsse_tls_reserve(&t_sym, len) ||
		!tsse_ensure_cbc(&t_sym, encrypt, key))
	{
		goto done;
	}
	memcpy(t_sym.src, in, len);
	memcpy(t_sym.iv, iv, 16);
	tsse_fill_lists(&t_sym, (uint32_t)len);
	op.sessionCtx = t_sym.cbc;
	op.packetType = CPA_CY_SYM_PACKET_TYPE_FULL;
	op.pIv = t_sym.iv;
	op.ivLenInBytes = 16;
	op.cryptoStartSrcOffsetInBytes = 0;
	op.messageLenToCipherInBytes = (Cpa32U)len;
	if (tsse_submit_wait(&t_sym, &op, &wait))
	{
		memcpy(out, t_sym.dst, len);
		atomic_fetch_add_explicit(&g_sm4_ops, 1, memory_order_relaxed);
		ok = true;
	}

done:
	if (!ok)
	{
		atomic_fetch_add_explicit(&g_fallback, 1, memory_order_relaxed);
	}
	return ok;
}

bool tsse_hw_sm4_gcm(bool encrypt, const uint8_t key[16], const uint8_t iv[12],
					 const uint8_t *aad, size_t aad_len,
					 const uint8_t *in, size_t in_len,
					 uint8_t *out, uint8_t tag[16])
{
	CpaCySymOpData op = {0};
	tsse_sym_wait_t wait = {0};
	bool ok = false;

	if (!tsse_engine_sym_enabled() || !key || !iv || !out || !tag ||
		in_len > 65535 || aad_len > TSSE_SYM_AAD_MAX)
	{
		return false;
	}
	if (!tsse_tls_bind(&t_sym) || !tsse_tls_reserve(&t_sym, in_len) ||
		!tsse_ensure_gcm(&t_sym, encrypt, key, (uint32_t)aad_len))
	{
		goto done;
	}
	if (in_len && in)
	{
		memcpy(t_sym.src, in, in_len);
	}
	if (aad_len && aad)
	{
		memcpy(t_sym.aad, aad, aad_len);
	}
	memcpy(t_sym.iv, iv, 12);
	memcpy(t_sym.tag, tag, 16);
	tsse_fill_lists(&t_sym, (uint32_t)in_len);
	op.sessionCtx = t_sym.gcm;
	op.packetType = CPA_CY_SYM_PACKET_TYPE_FULL;
	op.pIv = t_sym.iv;
	op.ivLenInBytes = 12;
	op.cryptoStartSrcOffsetInBytes = 0;
	op.messageLenToCipherInBytes = (Cpa32U)in_len;
	op.pAdditionalAuthData = t_sym.aad;
	op.pDigestResult = t_sym.tag;
	if (tsse_submit_wait(&t_sym, &op, &wait) &&
		(encrypt || wait.verify == CPA_TRUE))
	{
		if (in_len)
		{
			memcpy(out, t_sym.dst, in_len);
		}
		if (encrypt)
		{
			memcpy(tag, t_sym.tag, 16);
		}
		atomic_fetch_add_explicit(&g_sm4_ops, 1, memory_order_relaxed);
		ok = true;
	}

done:
	if (!ok)
	{
		atomic_fetch_add_explicit(&g_fallback, 1, memory_order_relaxed);
	}
	return ok;
}

void tsse_hw_sym_get_stats(uint64_t *sm3, uint64_t *sm4, uint64_t *fallback)
{
	if (sm3) *sm3 = atomic_load_explicit(&g_sm3_ops, memory_order_relaxed);
	if (sm4) *sm4 = atomic_load_explicit(&g_sm4_ops, memory_order_relaxed);
	if (fallback) *fallback = atomic_load_explicit(&g_fallback, memory_order_relaxed);
}

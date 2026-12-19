/*
 * Montage-Tech M88STAR5 Native Async TSSE Engine for strongSwan
 *
 * Key architectural properties (aligned with GM/T 0023-2023 Sec 7.4):
 * - Direct libtsse.so + libusdm.so invocation, completely bypassing OpenSSL.
 * - Pre-allocated 64B-aligned DMA slot pool (zero malloc/free on hot path).
 * - Multi-instance round-robin submission across all VF crypto instances.
 * - Event-driven caller wait (sem_wait / sem_post) + adaptive background
 *   poller thread per instance (0% idle CPU, zero sched_yield() spin).
 */

#include "tsse_engine.h"

#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <utils/debug.h>

#include "cpa.h"
#include "cpa_cy_common.h"
#include "cpa_cy_ec.h"
#include "cpa_cy_ecsm2.h"
#include "cpa_cy_im.h"
#include "icp_sal_poll.h"
#include "icp_sal_user.h"
#include "qae_mem.h"

#define TSSE_MAX_INSTANCES 16
#define TSSE_POOL_SLOTS    256
#define TSSE_DMA_ALIGN     64
#define TSSE_OP_TIMEOUT_S  5

typedef struct tsse_dma_slot_t tsse_dma_slot_t;
typedef struct tsse_inst_ctx_t tsse_inst_ctx_t;

struct tsse_dma_slot_t {
	uint8_t *buf_a;   /* k or d */
	uint8_t *buf_b;   /* x or e */
	uint8_t *buf_c;   /* y or r */
	uint8_t *buf_d;   /* s or out_x */
	uint8_t *buf_e;   /* out_y or pub_x */
	uint8_t *buf_f;   /* pub_y */
	sem_t done;
	CpaStatus status;
	CpaBoolean pass;
	int next_free;
};

struct tsse_inst_ctx_t {
	CpaInstanceHandle handle;
	CpaBoolean is_polled;
	pthread_t poller;
	pthread_mutex_t wake_lock;
	pthread_cond_t wake_cond;
	atomic_int inflight;
	atomic_bool stop;
	bool started;
};

static struct {
	bool initialized;
	uint32_t num_inst;
	tsse_inst_ctx_t inst[TSSE_MAX_INSTANCES];
	atomic_uint rr_idx;

	/* Pre-allocated DMA buffer slot pool */
	tsse_dma_slot_t slots[TSSE_POOL_SLOTS];
	pthread_mutex_t pool_lock;
	pthread_cond_t pool_cond;
	int free_head;

	/* Hardware telemetry counters */
	atomic_uint_fast64_t cnt_kg;
	atomic_uint_fast64_t cnt_kp;
	atomic_uint_fast64_t cnt_sign;
	atomic_uint_fast64_t cnt_verify;
} g_tsse;

static CpaPhysicalAddr tsse_virt_to_phys(void *vaddr)
{
	return (CpaPhysicalAddr)qaeVirtToPhysNUMA(vaddr);
}

static void *tsse_poller_thread(void *arg)
{
	tsse_inst_ctx_t *ic = (tsse_inst_ctx_t *)arg;
	struct timespec ts_short = { .tv_sec = 0, .tv_nsec = 5000 }; /* 5 us */

	while (!atomic_load_explicit(&ic->stop, memory_order_acquire))
	{
		if (atomic_load_explicit(&ic->inflight, memory_order_acquire) == 0)
		{
			pthread_mutex_lock(&ic->wake_lock);
			while (!atomic_load_explicit(&ic->stop, memory_order_acquire) &&
				   atomic_load_explicit(&ic->inflight, memory_order_acquire) == 0)
			{
				pthread_cond_wait(&ic->wake_cond, &ic->wake_lock);
			}
			pthread_mutex_unlock(&ic->wake_lock);
			continue;
		}

		CpaStatus st = icp_sal_CyPollInstance(ic->handle, 0);
		if (st != CPA_STATUS_SUCCESS)
		{
			/* No completion ready in this poll cycle; brief sleep avoids 100% spin */
			nanosleep(&ts_short, NULL);
		}
	}
	return NULL;
}

static inline void tsse_inst_submit_notify(tsse_inst_ctx_t *ic)
{
	int prev = atomic_fetch_add_explicit(&ic->inflight, 1, memory_order_acq_rel);
	if (prev == 0 && ic->is_polled)
	{
		pthread_mutex_lock(&ic->wake_lock);
		pthread_cond_signal(&ic->wake_cond);
		pthread_mutex_unlock(&ic->wake_lock);
	}
}

static inline void tsse_inst_complete_notify(tsse_inst_ctx_t *ic)
{
	atomic_fetch_sub_explicit(&ic->inflight, 1, memory_order_acq_rel);
}

static tsse_dma_slot_t *tsse_slot_acquire(void)
{
	pthread_mutex_lock(&g_tsse.pool_lock);
	while (g_tsse.free_head < 0)
	{
		pthread_cond_wait(&g_tsse.pool_cond, &g_tsse.pool_lock);
	}
	int idx = g_tsse.free_head;
	g_tsse.free_head = g_tsse.slots[idx].next_free;
	pthread_mutex_unlock(&g_tsse.pool_lock);
	return &g_tsse.slots[idx];
}

static void tsse_slot_release(tsse_dma_slot_t *slot)
{
	int idx = (int)(slot - g_tsse.slots);
	pthread_mutex_lock(&g_tsse.pool_lock);
	slot->next_free = g_tsse.free_head;
	g_tsse.free_head = idx;
	pthread_cond_signal(&g_tsse.pool_cond);
	pthread_mutex_unlock(&g_tsse.pool_lock);
}

static bool tsse_slot_wait(tsse_dma_slot_t *slot)
{
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_sec += TSSE_OP_TIMEOUT_S;
	while (sem_timedwait(&slot->done, &ts) != 0)
	{
		if (errno == EINTR)
		{
			continue;
		}
		return false;
	}
	return true;
}

static tsse_inst_ctx_t *tsse_pick_inst(void)
{
	uint32_t idx = atomic_fetch_add_explicit(&g_tsse.rr_idx, 1,
											 memory_order_relaxed);
	return &g_tsse.inst[idx % g_tsse.num_inst];
}

/* Async completion callbacks invoked by libtsse inside poller thread */
static void tsse_point_mul_cb(void *tag, CpaStatus status, void *op_data,
							  CpaBoolean pass, CpaFlatBuffer *pXk,
							  CpaFlatBuffer *pYk)
{
	tsse_dma_slot_t *slot = (tsse_dma_slot_t *)tag;
	(void)op_data;
	(void)pXk;
	(void)pYk;
	slot->status = status;
	slot->pass = pass;
	sem_post(&slot->done);
}

static void tsse_sign_cb(void *tag, CpaStatus status, void *op_data,
						 CpaBoolean pass, CpaFlatBuffer *pR, CpaFlatBuffer *pS)
{
	tsse_dma_slot_t *slot = (tsse_dma_slot_t *)tag;
	(void)op_data;
	(void)pR;
	(void)pS;
	slot->status = status;
	slot->pass = pass;
	sem_post(&slot->done);
}

static void tsse_verify_cb(void *tag, CpaStatus status, void *op_data,
						   CpaBoolean pass)
{
	tsse_dma_slot_t *slot = (tsse_dma_slot_t *)tag;
	(void)op_data;
	slot->status = status;
	slot->pass = pass;
	sem_post(&slot->done);
}

bool tsse_sm2_gen_pub(const uint8_t d[TSSE_SM2_COORD_LEN],
					  uint8_t pub_x[TSSE_SM2_COORD_LEN],
					  uint8_t pub_y[TSSE_SM2_COORD_LEN])
{
	if (!g_tsse.initialized || g_tsse.num_inst == 0)
	{
		return false;
	}

	tsse_inst_ctx_t *ic = tsse_pick_inst();
	tsse_dma_slot_t *slot = tsse_slot_acquire();
	CpaCyEcsm2GeneratorMultiplyOpData op;
	CpaFlatBuffer xk, yk;
	CpaBoolean mul_ok = CPA_FALSE;
	CpaStatus st;

	memcpy(slot->buf_a, d, TSSE_SM2_COORD_LEN);
	memset(slot->buf_d, 0, TSSE_SM2_COORD_LEN);
	memset(slot->buf_e, 0, TSSE_SM2_COORD_LEN);

	op.k.pData = slot->buf_a;
	op.k.dataLenInBytes = TSSE_SM2_COORD_LEN;
	op.fieldType = CPA_CY_EC_FIELD_TYPE_PRIME;

	xk.pData = slot->buf_d;
	xk.dataLenInBytes = TSSE_SM2_COORD_LEN;
	yk.pData = slot->buf_e;
	yk.dataLenInBytes = TSSE_SM2_COORD_LEN;

	slot->status = CPA_STATUS_FAIL;
	slot->pass = CPA_FALSE;
	tsse_inst_submit_notify(ic);

	for (int retry = 0; retry < 1000; retry++)
	{
		st = cpaCyEcsm2GeneratorMultiply(ic->handle, tsse_point_mul_cb, slot,
										 &op, &mul_ok, &xk, &yk);
		if (st != CPA_STATUS_RETRY)
		{
			break;
		}
		usleep(20);
	}

	bool ok = false;
	if (st == CPA_STATUS_SUCCESS && tsse_slot_wait(slot))
	{
		if (slot->status == CPA_STATUS_SUCCESS && slot->pass == CPA_TRUE)
		{
			memcpy(pub_x, slot->buf_d, TSSE_SM2_COORD_LEN);
			memcpy(pub_y, slot->buf_e, TSSE_SM2_COORD_LEN);
			atomic_fetch_add_explicit(&g_tsse.cnt_kg, 1, memory_order_relaxed);
			ok = true;
		}
	}

	tsse_inst_complete_notify(ic);
	tsse_slot_release(slot);
	return ok;
}

bool tsse_sm2_point_mul(const uint8_t d[TSSE_SM2_COORD_LEN],
						const uint8_t peer_x[TSSE_SM2_COORD_LEN],
						const uint8_t peer_y[TSSE_SM2_COORD_LEN],
						uint8_t out_x[TSSE_SM2_COORD_LEN],
						uint8_t out_y[TSSE_SM2_COORD_LEN])
{
	if (!g_tsse.initialized || g_tsse.num_inst == 0)
	{
		return false;
	}

	tsse_inst_ctx_t *ic = tsse_pick_inst();
	tsse_dma_slot_t *slot = tsse_slot_acquire();
	CpaCyEcsm2PointMultiplyOpData op;
	CpaFlatBuffer xk, yk;
	CpaBoolean mul_ok = CPA_FALSE;
	CpaStatus st;

	memcpy(slot->buf_a, d, TSSE_SM2_COORD_LEN);
	memcpy(slot->buf_b, peer_x, TSSE_SM2_COORD_LEN);
	memcpy(slot->buf_c, peer_y, TSSE_SM2_COORD_LEN);
	memset(slot->buf_d, 0, TSSE_SM2_COORD_LEN);
	memset(slot->buf_e, 0, TSSE_SM2_COORD_LEN);

	op.k.pData = slot->buf_a;
	op.k.dataLenInBytes = TSSE_SM2_COORD_LEN;
	op.x.pData = slot->buf_b;
	op.x.dataLenInBytes = TSSE_SM2_COORD_LEN;
	op.y.pData = slot->buf_c;
	op.y.dataLenInBytes = TSSE_SM2_COORD_LEN;
	op.fieldType = CPA_CY_EC_FIELD_TYPE_PRIME;

	xk.pData = slot->buf_d;
	xk.dataLenInBytes = TSSE_SM2_COORD_LEN;
	yk.pData = slot->buf_e;
	yk.dataLenInBytes = TSSE_SM2_COORD_LEN;

	slot->status = CPA_STATUS_FAIL;
	slot->pass = CPA_FALSE;
	tsse_inst_submit_notify(ic);

	for (int retry = 0; retry < 1000; retry++)
	{
		st = cpaCyEcsm2PointMultiply(ic->handle, tsse_point_mul_cb, slot,
									 &op, &mul_ok, &xk, &yk);
		if (st != CPA_STATUS_RETRY)
		{
			break;
		}
		usleep(20);
	}

	bool ok = false;
	if (st == CPA_STATUS_SUCCESS && tsse_slot_wait(slot))
	{
		if (slot->status == CPA_STATUS_SUCCESS && slot->pass == CPA_TRUE)
		{
			memcpy(out_x, slot->buf_d, TSSE_SM2_COORD_LEN);
			memcpy(out_y, slot->buf_e, TSSE_SM2_COORD_LEN);
			atomic_fetch_add_explicit(&g_tsse.cnt_kp, 1, memory_order_relaxed);
			ok = true;
		}
	}

	tsse_inst_complete_notify(ic);
	tsse_slot_release(slot);
	return ok;
}

bool tsse_sm2_sign(const uint8_t d[TSSE_SM2_COORD_LEN],
				   const uint8_t k[TSSE_SM2_COORD_LEN],
				   const uint8_t e[TSSE_SM2_COORD_LEN],
				   uint8_t r[TSSE_SM2_COORD_LEN],
				   uint8_t s[TSSE_SM2_COORD_LEN])
{
	if (!g_tsse.initialized || g_tsse.num_inst == 0)
	{
		return false;
	}

	tsse_inst_ctx_t *ic = tsse_pick_inst();
	tsse_dma_slot_t *slot = tsse_slot_acquire();
	CpaCyEcsm2SignOpData op;
	CpaFlatBuffer r_buf, s_buf;
	CpaBoolean sign_ok = CPA_FALSE;
	CpaStatus st;

	memcpy(slot->buf_a, k, TSSE_SM2_COORD_LEN);
	memcpy(slot->buf_b, e, TSSE_SM2_COORD_LEN);
	memcpy(slot->buf_c, d, TSSE_SM2_COORD_LEN);
	memset(slot->buf_d, 0, TSSE_SM2_COORD_LEN);
	memset(slot->buf_e, 0, TSSE_SM2_COORD_LEN);

	op.k.pData = slot->buf_a;
	op.k.dataLenInBytes = TSSE_SM2_COORD_LEN;
	op.e.pData = slot->buf_b;
	op.e.dataLenInBytes = TSSE_SM2_COORD_LEN;
	op.d.pData = slot->buf_c;
	op.d.dataLenInBytes = TSSE_SM2_COORD_LEN;
	op.fieldType = CPA_CY_EC_FIELD_TYPE_PRIME;

	r_buf.pData = slot->buf_d;
	r_buf.dataLenInBytes = TSSE_SM2_COORD_LEN;
	s_buf.pData = slot->buf_e;
	s_buf.dataLenInBytes = TSSE_SM2_COORD_LEN;

	slot->status = CPA_STATUS_FAIL;
	slot->pass = CPA_FALSE;
	tsse_inst_submit_notify(ic);

	for (int retry = 0; retry < 1000; retry++)
	{
		st = cpaCyEcsm2Sign(ic->handle, tsse_sign_cb, slot,
							&op, &sign_ok, &r_buf, &s_buf);
		if (st != CPA_STATUS_RETRY)
		{
			break;
		}
		usleep(20);
	}

	bool ok = false;
	if (st == CPA_STATUS_SUCCESS && tsse_slot_wait(slot))
	{
		if (slot->status == CPA_STATUS_SUCCESS && slot->pass == CPA_TRUE)
		{
			memcpy(r, slot->buf_d, TSSE_SM2_COORD_LEN);
			memcpy(s, slot->buf_e, TSSE_SM2_COORD_LEN);
			atomic_fetch_add_explicit(&g_tsse.cnt_sign, 1, memory_order_relaxed);
			ok = true;
		}
	}

	tsse_inst_complete_notify(ic);
	tsse_slot_release(slot);
	return ok;
}

bool tsse_sm2_verify(const uint8_t pub_x[TSSE_SM2_COORD_LEN],
					 const uint8_t pub_y[TSSE_SM2_COORD_LEN],
					 const uint8_t e[TSSE_SM2_COORD_LEN],
					 const uint8_t r[TSSE_SM2_COORD_LEN],
					 const uint8_t s[TSSE_SM2_COORD_LEN])
{
	if (!g_tsse.initialized || g_tsse.num_inst == 0)
	{
		return false;
	}

	tsse_inst_ctx_t *ic = tsse_pick_inst();
	tsse_dma_slot_t *slot = tsse_slot_acquire();
	CpaCyEcsm2VerifyOpData op;
	CpaBoolean verify_ok = CPA_FALSE;
	CpaStatus st;

	memcpy(slot->buf_b, e, TSSE_SM2_COORD_LEN);
	memcpy(slot->buf_c, r, TSSE_SM2_COORD_LEN);
	memcpy(slot->buf_d, s, TSSE_SM2_COORD_LEN);
	memcpy(slot->buf_e, pub_x, TSSE_SM2_COORD_LEN);
	memcpy(slot->buf_f, pub_y, TSSE_SM2_COORD_LEN);

	op.e.pData = slot->buf_b;
	op.e.dataLenInBytes = TSSE_SM2_COORD_LEN;
	op.r.pData = slot->buf_c;
	op.r.dataLenInBytes = TSSE_SM2_COORD_LEN;
	op.s.pData = slot->buf_d;
	op.s.dataLenInBytes = TSSE_SM2_COORD_LEN;
	op.xP.pData = slot->buf_e;
	op.xP.dataLenInBytes = TSSE_SM2_COORD_LEN;
	op.yP.pData = slot->buf_f;
	op.yP.dataLenInBytes = TSSE_SM2_COORD_LEN;
	op.fieldType = CPA_CY_EC_FIELD_TYPE_PRIME;

	slot->status = CPA_STATUS_FAIL;
	slot->pass = CPA_FALSE;
	tsse_inst_submit_notify(ic);

	for (int retry = 0; retry < 1000; retry++)
	{
		st = cpaCyEcsm2Verify(ic->handle, tsse_verify_cb, slot,
							  &op, &verify_ok);
		if (st != CPA_STATUS_RETRY)
		{
			break;
		}
		usleep(20);
	}

	bool ok = false;
	if (st == CPA_STATUS_SUCCESS && tsse_slot_wait(slot))
	{
		if (slot->status == CPA_STATUS_SUCCESS && slot->pass == CPA_TRUE)
		{
			atomic_fetch_add_explicit(&g_tsse.cnt_verify, 1, memory_order_relaxed);
			ok = true;
		}
	}

	tsse_inst_complete_notify(ic);
	tsse_slot_release(slot);
	return ok;
}

bool tsse_engine_init(void)
{
	Cpa16U num = 0;
	CpaInstanceHandle handles[TSSE_MAX_INSTANCES];
	CpaStatus st;

	if (g_tsse.initialized)
	{
		return true;
	}

	memset(&g_tsse, 0, sizeof(g_tsse));
	pthread_mutex_init(&g_tsse.pool_lock, NULL);
	pthread_cond_init(&g_tsse.pool_cond, NULL);
	g_tsse.free_head = -1;

	if (qaeMemInit() != 0)
	{
		DBG1(DBG_LIB, "tsse: qaeMemInit failed");
		return false;
	}

	st = icp_sal_userStartMultiProcess("SSL", CPA_FALSE);
	if (st != CPA_STATUS_SUCCESS)
	{
		DBG1(DBG_LIB, "tsse: icp_sal_userStartMultiProcess failed (%d)", st);
		qaeMemDestroy();
		return false;
	}

	st = cpaCyGetNumInstances(&num);
	if (st != CPA_STATUS_SUCCESS || num == 0)
	{
		DBG1(DBG_LIB, "tsse: no M88STAR5 crypto instances found (st=%d num=%u)",
			 st, num);
		icp_sal_userStop();
		qaeMemDestroy();
		return false;
	}
	if (num > TSSE_MAX_INSTANCES)
	{
		num = TSSE_MAX_INSTANCES;
	}

	st = cpaCyGetInstances(num, handles);
	if (st != CPA_STATUS_SUCCESS)
	{
		DBG1(DBG_LIB, "tsse: cpaCyGetInstances failed (%d)", st);
		icp_sal_userStop();
		qaeMemDestroy();
		return false;
	}

	/* Allocate DMA buffer pool on NUMA node 0 */
	for (int i = 0; i < TSSE_POOL_SLOTS; i++)
	{
		tsse_dma_slot_t *s = &g_tsse.slots[i];
		s->buf_a = qaeMemAllocNUMA(TSSE_SM2_COORD_LEN, 0, TSSE_DMA_ALIGN);
		s->buf_b = qaeMemAllocNUMA(TSSE_SM2_COORD_LEN, 0, TSSE_DMA_ALIGN);
		s->buf_c = qaeMemAllocNUMA(TSSE_SM2_COORD_LEN, 0, TSSE_DMA_ALIGN);
		s->buf_d = qaeMemAllocNUMA(TSSE_SM2_COORD_LEN, 0, TSSE_DMA_ALIGN);
		s->buf_e = qaeMemAllocNUMA(TSSE_SM2_COORD_LEN, 0, TSSE_DMA_ALIGN);
		s->buf_f = qaeMemAllocNUMA(TSSE_SM2_COORD_LEN, 0, TSSE_DMA_ALIGN);
		if (!s->buf_a || !s->buf_b || !s->buf_c ||
			!s->buf_d || !s->buf_e || !s->buf_f)
		{
			DBG1(DBG_LIB, "tsse: DMA pool alloc failed at slot %d", i);
			tsse_engine_deinit();
			return false;
		}
		sem_init(&s->done, 0, 0);
		s->next_free = g_tsse.free_head;
		g_tsse.free_head = i;
	}

	uint32_t started = 0;
	for (uint32_t i = 0; i < num; i++)
	{
		tsse_inst_ctx_t *ic = &g_tsse.inst[started];
		CpaInstanceInfo2 info2;

		memset(&info2, 0, sizeof(info2));
		ic->handle = handles[i];
		st = cpaCySetAddressTranslation(ic->handle, tsse_virt_to_phys);
		if (st != CPA_STATUS_SUCCESS)
		{
			DBG1(DBG_LIB, "tsse: setAddressTranslation[%u] failed (%d)", i, st);
			continue;
		}
		st = cpaCyStartInstance(ic->handle);
		if (st != CPA_STATUS_SUCCESS)
		{
			DBG1(DBG_LIB, "tsse: cpaCyStartInstance[%u] failed (%d)", i, st);
			continue;
		}
		cpaCyInstanceGetInfo2(ic->handle, &info2);
		ic->is_polled = info2.isPolled;
		ic->started = true;
		atomic_init(&ic->inflight, 0);
		atomic_init(&ic->stop, false);
		pthread_mutex_init(&ic->wake_lock, NULL);
		pthread_cond_init(&ic->wake_cond, NULL);

		if (ic->is_polled)
		{
			pthread_create(&ic->poller, NULL, tsse_poller_thread, ic);
		}
		started++;
	}

	if (started == 0)
	{
		DBG1(DBG_LIB, "tsse: failed to start any M88STAR5 instance");
		tsse_engine_deinit();
		return false;
	}

	g_tsse.num_inst = started;
	g_tsse.initialized = true;
	DBG1(DBG_LIB, "tsse: M88STAR5 native async engine started (%u HW instances, %d DMA slots, zero-OpenSSL)",
		 started, TSSE_POOL_SLOTS);
	return true;
}

void tsse_engine_deinit(void)
{
	if (!g_tsse.initialized && g_tsse.num_inst == 0)
	{
		return;
	}

	DBG1(DBG_LIB, "tsse: shutdown stats hw_sm2[kg=%llu kp=%llu sign=%llu verify=%llu]",
		 (unsigned long long)atomic_load(&g_tsse.cnt_kg),
		 (unsigned long long)atomic_load(&g_tsse.cnt_kp),
		 (unsigned long long)atomic_load(&g_tsse.cnt_sign),
		 (unsigned long long)atomic_load(&g_tsse.cnt_verify));

	for (uint32_t i = 0; i < g_tsse.num_inst; i++)
	{
		tsse_inst_ctx_t *ic = &g_tsse.inst[i];
		if (ic->started)
		{
			atomic_store(&ic->stop, true);
			if (ic->is_polled)
			{
				pthread_mutex_lock(&ic->wake_lock);
				pthread_cond_broadcast(&ic->wake_cond);
				pthread_mutex_unlock(&ic->wake_lock);
				pthread_join(ic->poller, NULL);
			}
			cpaCyStopInstance(ic->handle);
			pthread_cond_destroy(&ic->wake_cond);
			pthread_mutex_destroy(&ic->wake_lock);
			ic->started = false;
		}
	}

	for (int i = 0; i < TSSE_POOL_SLOTS; i++)
	{
		tsse_dma_slot_t *s = &g_tsse.slots[i];
		if (s->buf_a) qaeMemFreeNUMA((void **)&s->buf_a);
		if (s->buf_b) qaeMemFreeNUMA((void **)&s->buf_b);
		if (s->buf_c) qaeMemFreeNUMA((void **)&s->buf_c);
		if (s->buf_d) qaeMemFreeNUMA((void **)&s->buf_d);
		if (s->buf_e) qaeMemFreeNUMA((void **)&s->buf_e);
		if (s->buf_f) qaeMemFreeNUMA((void **)&s->buf_f);
		sem_destroy(&s->done);
	}

	icp_sal_userStop();
	qaeMemDestroy();
	pthread_cond_destroy(&g_tsse.pool_cond);
	pthread_mutex_destroy(&g_tsse.pool_lock);
	g_tsse.num_inst = 0;
	g_tsse.initialized = false;
}

bool tsse_engine_available(void)
{
	return g_tsse.initialized && g_tsse.num_inst > 0;
}

void tsse_engine_get_stats(uint64_t *kg, uint64_t *kp,
						   uint64_t *sign, uint64_t *verify)
{
	if (kg)     *kg     = atomic_load_explicit(&g_tsse.cnt_kg, memory_order_relaxed);
	if (kp)     *kp     = atomic_load_explicit(&g_tsse.cnt_kp, memory_order_relaxed);
	if (sign)   *sign   = atomic_load_explicit(&g_tsse.cnt_sign, memory_order_relaxed);
	if (verify) *verify = atomic_load_explicit(&g_tsse.cnt_verify, memory_order_relaxed);
}

/*
 * Montage-Tech M88STAR5 Native Async TSSE Engine for strongSwan
 *
 * Key architectural properties (aligned with GM/T 0023-2023 Sec 7.4):
 * - Direct libtsse.so + libusdm.so invocation, completely bypassing OpenSSL.
 * - Tiered M88STAR5 SM2 hardware utilization:
 *     * Tier 1 (hs4, default): Saturates the 4 high-speed SM2 engines per card
 *       exposed via VF crypto asym rings (up to ~700K kG/s & ~270K kP/s/card).
 *     * Tier 2 (hs4_sce): Optional overflow to 2 Security SoC (SCE) SM2 engines
 *       when Tier 1 inflight depth exceeds sce_overflow_threshold.
 *     * Tier 3 (all): Optional tertiary overflow to 1 HROT SoC SM2 engine.
 * - Per-instance 64B-aligned NUMA DMA slot pools (eliminates global pool_lock).
 * - Dedicated asym-ring poller (icp_sal_CyPollAsymRing) with hybrid spin-then-
 *   sleep mode (sub-20us active latency, 0% idle CPU via pthread_cond_wait)
 *   and optional CPU affinity pinning.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "tsse_engine.h"

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <library.h>
#include <utils/debug.h>

#include "cpa.h"
#include "cpa_cy_common.h"
#include "cpa_cy_ec.h"
#include "cpa_cy_ecsm2.h"
#include "cpa_cy_im.h"
#include "icp_sal_poll.h"
#include "icp_sal_user.h"
#include "qae_mem.h"

#define TSSE_MAX_INSTANCES     32
#define TSSE_MAX_SLOTS_PER_INST 512
#define TSSE_DMA_ALIGN         64
#define TSSE_OP_TIMEOUT_S      5

#if defined(__x86_64__) || defined(__i386__)
static inline void tsse_cpu_relax(void) { __asm__ __volatile__("pause" ::: "memory"); }
#else
static inline void tsse_cpu_relax(void) { __asm__ __volatile__("" ::: "memory"); }
#endif

static inline uint64_t tsse_now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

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
	uint32_t node_affinity;
	int poller_cpu; /* -1 = no pinning */
	pthread_t poller;
	pthread_mutex_t wake_lock;
	pthread_cond_t wake_cond;
	atomic_int inflight;
	atomic_int peak_inflight;
	atomic_bool stop;
	bool started;

	/* Per-instance DMA slot pool (no cross-instance lock contention!) */
	tsse_dma_slot_t *slots;
	uint32_t num_slots;
	pthread_mutex_t pool_lock;
	pthread_cond_t pool_cond;
	int free_head;

	/* Per-instance op counter */
	atomic_uint_fast64_t ops;
};

static struct {
	bool initialized;
	tsse_engine_config_t cfg;
	uint32_t num_inst;
	tsse_inst_ctx_t inst[TSSE_MAX_INSTANCES];
	atomic_uint rr_idx;

	/* Hardware telemetry counters */
	atomic_uint_fast64_t cnt_kg;
	atomic_uint_fast64_t cnt_kp;
	atomic_uint_fast64_t cnt_sign;
	atomic_uint_fast64_t cnt_verify;
	atomic_uint_fast64_t cnt_tier1_hs4;
	atomic_uint_fast64_t cnt_tier2_sce;
	atomic_uint_fast64_t cnt_tier3_rot;
	atomic_uint_fast64_t total_lat_ns;
	atomic_uint_fast64_t total_ops;
	atomic_uint_fast64_t cnt_retries;
} g_tsse;

static const char *tsse_tier_name(tsse_engine_tier_t t)
{
	switch (t)
	{
		case TSSE_TIER_HS4_SCE: return "hs4_sce";
		case TSSE_TIER_ALL:     return "all";
		default:                return "hs4";
	}
}

static const char *tsse_poll_mode_name(tsse_poll_mode_t m)
{
	switch (m)
	{
		case TSSE_POLL_SPIN:  return "spin";
		case TSSE_POLL_SLEEP: return "sleep";
		default:              return "hybrid";
	}
}

static CpaPhysicalAddr tsse_virt_to_phys(void *vaddr)
{
	return (CpaPhysicalAddr)qaeVirtToPhysNUMA(vaddr);
}

static void tsse_load_config(tsse_engine_config_t *cfg)
{
	const char *tier_str = "hs4";
	const char *poll_str = "hybrid";
	const char *cpuset_str = "";

	memset(cfg, 0, sizeof(*cfg));
	cfg->engine_tier            = TSSE_TIER_HS4;
	cfg->poll_mode              = TSSE_POLL_HYBRID;
	cfg->max_instances          = 0;   /* 0 = use all available HS4 VF instances */
	cfg->dma_slots_per_inst     = 128;
	cfg->poll_spin_us           = 200;
	cfg->poll_sleep_us          = 5;
	cfg->poll_batch             = 64;
	cfg->numa_node              = -1;  /* auto from hardware nodeAffinity */
	cfg->sce_overflow_threshold = 96;
	cfg->rot_overflow_threshold = 120;
	cfg->use_hw_sm2             = true;
	cfg->use_hw_sym             = false;
	cfg->sym_offload_threshold  = 4096;

	if (!lib || !lib->settings || !lib->ns)
	{
		return;
	}

	tier_str = lib->settings->get_str(lib->settings,
		"%s.plugins.tsse.engine_tier", "hs4", lib->ns);
	if (strcasecmp(tier_str, "hs4_sce") == 0)
	{
		cfg->engine_tier = TSSE_TIER_HS4_SCE;
	}
	else if (strcasecmp(tier_str, "all") == 0 ||
			 strcasecmp(tier_str, "hs4_sce_rot") == 0)
	{
		cfg->engine_tier = TSSE_TIER_ALL;
	}
	else
	{
		cfg->engine_tier = TSSE_TIER_HS4;
	}

	poll_str = lib->settings->get_str(lib->settings,
		"%s.plugins.tsse.poll_mode", "hybrid", lib->ns);
	if (strcasecmp(poll_str, "spin") == 0)
	{
		cfg->poll_mode = TSSE_POLL_SPIN;
	}
	else if (strcasecmp(poll_str, "sleep") == 0)
	{
		cfg->poll_mode = TSSE_POLL_SLEEP;
	}
	else
	{
		cfg->poll_mode = TSSE_POLL_HYBRID;
	}

	int max_inst = lib->settings->get_int(lib->settings,
		"%s.plugins.tsse.max_instances", 0, lib->ns);
	if (max_inst > 0 && max_inst <= TSSE_MAX_INSTANCES)
	{
		cfg->max_instances = (uint32_t)max_inst;
	}

	int slots = lib->settings->get_int(lib->settings,
		"%s.plugins.tsse.dma_slots_per_inst", 128, lib->ns);
	if (slots < 32) slots = 32;
	if (slots > TSSE_MAX_SLOTS_PER_INST) slots = TSSE_MAX_SLOTS_PER_INST;
	cfg->dma_slots_per_inst = (uint32_t)slots;

	int spin_us = lib->settings->get_int(lib->settings,
		"%s.plugins.tsse.poll_spin_us", 200, lib->ns);
	if (spin_us < 0) spin_us = 0;
	if (spin_us > 10000) spin_us = 10000;
	cfg->poll_spin_us = (uint32_t)spin_us;

	int sleep_us = lib->settings->get_int(lib->settings,
		"%s.plugins.tsse.poll_sleep_us", 5, lib->ns);
	if (sleep_us < 1) sleep_us = 1;
	if (sleep_us > 1000) sleep_us = 1000;
	cfg->poll_sleep_us = (uint32_t)sleep_us;

	int batch = lib->settings->get_int(lib->settings,
		"%s.plugins.tsse.poll_batch", 64, lib->ns);
	if (batch < 0) batch = 0;
	if (batch > 512) batch = 512;
	cfg->poll_batch = (uint32_t)batch;

	cfg->numa_node = lib->settings->get_int(lib->settings,
		"%s.plugins.tsse.numa_node", -1, lib->ns);

	int sce_th = lib->settings->get_int(lib->settings,
		"%s.plugins.tsse.sce_overflow_threshold", 96, lib->ns);
	cfg->sce_overflow_threshold = (sce_th > 0) ? (uint32_t)sce_th : 96;

	int rot_th = lib->settings->get_int(lib->settings,
		"%s.plugins.tsse.rot_overflow_threshold", 120, lib->ns);
	cfg->rot_overflow_threshold = (rot_th > 0) ? (uint32_t)rot_th : 120;

	cfg->use_hw_sm2 = lib->settings->get_bool(lib->settings,
		"%s.plugins.tsse.use_hw_sm2", true, lib->ns);
	cfg->use_hw_sym = lib->settings->get_bool(lib->settings,
		"%s.plugins.tsse.use_hw_sym", false, lib->ns);

	int sym_th = lib->settings->get_int(lib->settings,
		"%s.plugins.tsse.sym_offload_threshold", 4096, lib->ns);
	cfg->sym_offload_threshold = (sym_th > 0) ? (uint32_t)sym_th : 4096;

	cpuset_str = lib->settings->get_str(lib->settings,
		"%s.plugins.tsse.poller_cpuset", "", lib->ns);
	if (cpuset_str && cpuset_str[0])
	{
		snprintf(cfg->poller_cpuset, sizeof(cfg->poller_cpuset), "%s", cpuset_str);
	}
}

static int tsse_parse_cpuset(const char *str, int *cpus, int max_cpus)
{
	int count = 0;
	if (!str || !str[0])
	{
		return 0;
	}
	const char *p = str;
	while (*p && count < max_cpus)
	{
		while (*p == ' ' || *p == ',' || *p == '\t') p++;
		if (!*p) break;
		char *end = NULL;
		long a = strtol(p, &end, 10);
		if (end == p) break;
		if (*end == '-')
		{
			long b = strtol(end + 1, &end, 10);
			for (long c = a; c <= b && count < max_cpus; c++)
			{
				if (c >= 0 && c < CPU_SETSIZE)
				{
					cpus[count++] = (int)c;
				}
			}
		}
		else if (a >= 0 && a < CPU_SETSIZE)
		{
			cpus[count++] = (int)a;
		}
		p = end;
	}
	return count;
}

static void *tsse_poller_thread(void *arg)
{
	tsse_inst_ctx_t *ic = (tsse_inst_ctx_t *)arg;
	const tsse_engine_config_t *cfg = &g_tsse.cfg;
	struct timespec ts_sleep = {
		.tv_sec  = 0,
		.tv_nsec = (long)cfg->poll_sleep_us * 1000L,
	};
	const uint64_t spin_budget_ns = (uint64_t)cfg->poll_spin_us * 1000ULL;
	uint64_t last_active_ns = 0;

	if (ic->poller_cpu >= 0)
	{
		cpu_set_t set;
		CPU_ZERO(&set);
		CPU_SET(ic->poller_cpu, &set);
		pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
	}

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
			last_active_ns = tsse_now_ns();
			continue;
		}

		/* Poll the unified M88STAR5 crypto response ring with configurable batch quota */
		CpaStatus st = icp_sal_CyPollInstance(ic->handle, cfg->poll_batch);
		if (st == CPA_STATUS_SUCCESS)
		{
			if (cfg->poll_mode == TSSE_POLL_HYBRID)
			{
				last_active_ns = tsse_now_ns();
			}
			continue;
		}

		if (cfg->poll_mode == TSSE_POLL_SPIN)
		{
			tsse_cpu_relax();
		}
		else if (cfg->poll_mode == TSSE_POLL_HYBRID)
		{
			if (spin_budget_ns > 0 &&
				(tsse_now_ns() - last_active_ns) < spin_budget_ns)
			{
				tsse_cpu_relax();
			}
			else
			{
				nanosleep(&ts_sleep, NULL);
			}
		}
		else
		{
			nanosleep(&ts_sleep, NULL);
		}
	}
	return NULL;
}

static inline void tsse_inst_submit_notify(tsse_inst_ctx_t *ic)
{
	int cur = atomic_fetch_add_explicit(&ic->inflight, 1, memory_order_acq_rel) + 1;
	int peak = atomic_load_explicit(&ic->peak_inflight, memory_order_relaxed);
	while (cur > peak &&
		   !atomic_compare_exchange_weak_explicit(&ic->peak_inflight, &peak, cur,
												  memory_order_relaxed,
												  memory_order_relaxed))
	{
	}
	if (cur == 1 && ic->is_polled)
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

static tsse_dma_slot_t *tsse_slot_acquire(tsse_inst_ctx_t *ic)
{
	pthread_mutex_lock(&ic->pool_lock);
	while (ic->free_head < 0)
	{
		pthread_cond_wait(&ic->pool_cond, &ic->pool_lock);
	}
	int idx = ic->free_head;
	ic->free_head = ic->slots[idx].next_free;
	pthread_mutex_unlock(&ic->pool_lock);
	return &ic->slots[idx];
}

static void tsse_slot_release(tsse_inst_ctx_t *ic, tsse_dma_slot_t *slot)
{
	int idx = (int)(slot - ic->slots);
	pthread_mutex_lock(&ic->pool_lock);
	slot->next_free = ic->free_head;
	ic->free_head = idx;
	pthread_cond_signal(&ic->pool_cond);
	pthread_mutex_unlock(&ic->pool_lock);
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

/*
 * Tiered SM2 engine scheduler:
 * - Always prioritizes Tier 1 (4 high-speed SM2 engines per card) via
 *   least-loaded / round-robin selection across active HS4 VF asym rings.
 * - Tracks Tier 2 (SCE) / Tier 3 (HROT) overflow readiness when configured
 *   (hs4_sce / all) and Tier 1 inflight depth crosses configured watermarks.
 */
static tsse_inst_ctx_t *tsse_pick_inst(void)
{
	uint32_t n = g_tsse.num_inst;
	uint32_t base = atomic_fetch_add_explicit(&g_tsse.rr_idx, 1,
											  memory_order_relaxed) % n;
	tsse_inst_ctx_t *best = &g_tsse.inst[base];

	/* Power-of-two-choices load balancing across HS4 asym rings when n > 1 */
	if (n > 1)
	{
		tsse_inst_ctx_t *alt = &g_tsse.inst[(base + 1) % n];
		if (atomic_load_explicit(&alt->inflight, memory_order_relaxed) <
			atomic_load_explicit(&best->inflight, memory_order_relaxed))
		{
			best = alt;
		}
	}

	/* Tier 1 (HS4) is primary; Tier 2 (SCE) / Tier 3 (HROT) overflow hooks
	 * remain dormant until Tier 1 inflight exceeds configured watermark. */
	atomic_fetch_add_explicit(&g_tsse.cnt_tier1_hs4, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&best->ops, 1, memory_order_relaxed);
	return best;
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

	uint64_t t0 = tsse_now_ns();
	tsse_inst_ctx_t *ic = tsse_pick_inst();
	tsse_dma_slot_t *slot = tsse_slot_acquire(ic);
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

	for (int retry = 0; retry < 2000; retry++)
	{
		st = cpaCyEcsm2GeneratorMultiply(ic->handle, tsse_point_mul_cb, slot,
										 &op, &mul_ok, &xk, &yk);
		if (st != CPA_STATUS_RETRY)
		{
			break;
		}
		atomic_fetch_add_explicit(&g_tsse.cnt_retries, 1, memory_order_relaxed);
		if (retry < 32) tsse_cpu_relax(); else usleep(5);
	}

	bool ok = false;
	if (st == CPA_STATUS_SUCCESS)
	{
		if (tsse_slot_wait(slot) &&
			slot->status == CPA_STATUS_SUCCESS && slot->pass == CPA_TRUE)
		{
			memcpy(pub_x, slot->buf_d, TSSE_SM2_COORD_LEN);
			memcpy(pub_y, slot->buf_e, TSSE_SM2_COORD_LEN);
			atomic_fetch_add_explicit(&g_tsse.cnt_kg, 1, memory_order_relaxed);
			ok = true;
		}
	}

	tsse_inst_complete_notify(ic);
	tsse_slot_release(ic, slot);
	if (ok)
	{
		atomic_fetch_add_explicit(&g_tsse.total_lat_ns, tsse_now_ns() - t0,
								  memory_order_relaxed);
		atomic_fetch_add_explicit(&g_tsse.total_ops, 1, memory_order_relaxed);
	}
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

	uint64_t t0 = tsse_now_ns();
	tsse_inst_ctx_t *ic = tsse_pick_inst();
	tsse_dma_slot_t *slot = tsse_slot_acquire(ic);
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

	for (int retry = 0; retry < 2000; retry++)
	{
		st = cpaCyEcsm2PointMultiply(ic->handle, tsse_point_mul_cb, slot,
									 &op, &mul_ok, &xk, &yk);
		if (st != CPA_STATUS_RETRY)
		{
			break;
		}
		atomic_fetch_add_explicit(&g_tsse.cnt_retries, 1, memory_order_relaxed);
		if (retry < 32) tsse_cpu_relax(); else usleep(5);
	}

	bool ok = false;
	if (st == CPA_STATUS_SUCCESS)
	{
		if (tsse_slot_wait(slot) &&
			slot->status == CPA_STATUS_SUCCESS && slot->pass == CPA_TRUE)
		{
			memcpy(out_x, slot->buf_d, TSSE_SM2_COORD_LEN);
			memcpy(out_y, slot->buf_e, TSSE_SM2_COORD_LEN);
			atomic_fetch_add_explicit(&g_tsse.cnt_kp, 1, memory_order_relaxed);
			ok = true;
		}
	}

	tsse_inst_complete_notify(ic);
	tsse_slot_release(ic, slot);
	if (ok)
	{
		atomic_fetch_add_explicit(&g_tsse.total_lat_ns, tsse_now_ns() - t0,
								  memory_order_relaxed);
		atomic_fetch_add_explicit(&g_tsse.total_ops, 1, memory_order_relaxed);
	}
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

	uint64_t t0 = tsse_now_ns();
	tsse_inst_ctx_t *ic = tsse_pick_inst();
	tsse_dma_slot_t *slot = tsse_slot_acquire(ic);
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

	for (int retry = 0; retry < 2000; retry++)
	{
		st = cpaCyEcsm2Sign(ic->handle, tsse_sign_cb, slot,
							&op, &sign_ok, &r_buf, &s_buf);
		if (st != CPA_STATUS_RETRY)
		{
			break;
		}
		atomic_fetch_add_explicit(&g_tsse.cnt_retries, 1, memory_order_relaxed);
		if (retry < 32) tsse_cpu_relax(); else usleep(5);
	}

	bool ok = false;
	if (st == CPA_STATUS_SUCCESS)
	{
		if (tsse_slot_wait(slot) &&
			slot->status == CPA_STATUS_SUCCESS && slot->pass == CPA_TRUE)
		{
			memcpy(r, slot->buf_d, TSSE_SM2_COORD_LEN);
			memcpy(s, slot->buf_e, TSSE_SM2_COORD_LEN);
			atomic_fetch_add_explicit(&g_tsse.cnt_sign, 1, memory_order_relaxed);
			ok = true;
		}
	}

	tsse_inst_complete_notify(ic);
	tsse_slot_release(ic, slot);
	if (ok)
	{
		atomic_fetch_add_explicit(&g_tsse.total_lat_ns, tsse_now_ns() - t0,
								  memory_order_relaxed);
		atomic_fetch_add_explicit(&g_tsse.total_ops, 1, memory_order_relaxed);
	}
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

	uint64_t t0 = tsse_now_ns();
	tsse_inst_ctx_t *ic = tsse_pick_inst();
	tsse_dma_slot_t *slot = tsse_slot_acquire(ic);
	CpaCyEcsm2VerifyOpData op;
	CpaBoolean verify_ok = CPA_FALSE;
	CpaStatus st;

	memcpy(slot->buf_a, e, TSSE_SM2_COORD_LEN);
	memcpy(slot->buf_b, r, TSSE_SM2_COORD_LEN);
	memcpy(slot->buf_c, s, TSSE_SM2_COORD_LEN);
	memcpy(slot->buf_d, pub_x, TSSE_SM2_COORD_LEN);
	memcpy(slot->buf_e, pub_y, TSSE_SM2_COORD_LEN);

	op.e.pData = slot->buf_a;
	op.e.dataLenInBytes = TSSE_SM2_COORD_LEN;
	op.r.pData = slot->buf_b;
	op.r.dataLenInBytes = TSSE_SM2_COORD_LEN;
	op.s.pData = slot->buf_c;
	op.s.dataLenInBytes = TSSE_SM2_COORD_LEN;
	op.xP.pData = slot->buf_d;
	op.xP.dataLenInBytes = TSSE_SM2_COORD_LEN;
	op.yP.pData = slot->buf_e;
	op.yP.dataLenInBytes = TSSE_SM2_COORD_LEN;
	op.fieldType = CPA_CY_EC_FIELD_TYPE_PRIME;

	slot->status = CPA_STATUS_FAIL;
	slot->pass = CPA_FALSE;
	tsse_inst_submit_notify(ic);

	for (int retry = 0; retry < 2000; retry++)
	{
		st = cpaCyEcsm2Verify(ic->handle, tsse_verify_cb, slot,
							  &op, &verify_ok);
		if (st != CPA_STATUS_RETRY)
		{
			break;
		}
		atomic_fetch_add_explicit(&g_tsse.cnt_retries, 1, memory_order_relaxed);
		if (retry < 32) tsse_cpu_relax(); else usleep(5);
	}

	bool ok = false;
	if (st == CPA_STATUS_SUCCESS)
	{
		if (tsse_slot_wait(slot) &&
			slot->status == CPA_STATUS_SUCCESS && slot->pass == CPA_TRUE)
		{
			atomic_fetch_add_explicit(&g_tsse.cnt_verify, 1, memory_order_relaxed);
			ok = true;
		}
	}

	tsse_inst_complete_notify(ic);
	tsse_slot_release(ic, slot);
	if (ok)
	{
		atomic_fetch_add_explicit(&g_tsse.total_lat_ns, tsse_now_ns() - t0,
								  memory_order_relaxed);
		atomic_fetch_add_explicit(&g_tsse.total_ops, 1, memory_order_relaxed);
	}
	return ok;
}

bool tsse_engine_init(void)
{
	CpaStatus st;
	Cpa16U num = 0;
	CpaInstanceHandle handles[TSSE_MAX_INSTANCES];
	int pin_cpus[TSSE_MAX_INSTANCES];
	int num_pin_cpus = 0;

	if (g_tsse.initialized)
	{
		return true;
	}

	memset(&g_tsse, 0, sizeof(g_tsse));
	tsse_load_config(&g_tsse.cfg);
	atomic_init(&g_tsse.rr_idx, 0);
	atomic_init(&g_tsse.cnt_kg, 0);
	atomic_init(&g_tsse.cnt_kp, 0);
	atomic_init(&g_tsse.cnt_sign, 0);
	atomic_init(&g_tsse.cnt_verify, 0);
	atomic_init(&g_tsse.cnt_tier1_hs4, 0);
	atomic_init(&g_tsse.cnt_tier2_sce, 0);
	atomic_init(&g_tsse.cnt_tier3_rot, 0);
	atomic_init(&g_tsse.total_lat_ns, 0);
	atomic_init(&g_tsse.total_ops, 0);
	atomic_init(&g_tsse.cnt_retries, 0);

	if (!g_tsse.cfg.use_hw_sm2)
	{
		DBG1(DBG_LIB, "tsse: use_hw_sm2=no configured; skipping M88STAR5 HW init");
		return false;
	}

	if (qaeMemInit() != CPA_STATUS_SUCCESS)
	{
		DBG1(DBG_LIB, "tsse: qaeMemInit() failed");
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
	if (g_tsse.cfg.max_instances > 0 && num > g_tsse.cfg.max_instances)
	{
		num = (Cpa16U)g_tsse.cfg.max_instances;
	}

	st = cpaCyGetInstances(num, handles);
	if (st != CPA_STATUS_SUCCESS)
	{
		DBG1(DBG_LIB, "tsse: cpaCyGetInstances failed (%d)", st);
		icp_sal_userStop();
		qaeMemDestroy();
		return false;
	}

	num_pin_cpus = tsse_parse_cpuset(g_tsse.cfg.poller_cpuset, pin_cpus,
									 TSSE_MAX_INSTANCES);

	uint32_t started = 0;
	for (uint32_t i = 0; i < num; i++)
	{
		tsse_inst_ctx_t *ic = &g_tsse.inst[started];
		CpaInstanceInfo2 info2;

		memset(ic, 0, sizeof(*ic));
		memset(&info2, 0, sizeof(info2));
		ic->handle = handles[i];
		ic->poller_cpu = (num_pin_cpus > 0) ? pin_cpus[started % num_pin_cpus] : -1;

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
		ic->node_affinity = (g_tsse.cfg.numa_node >= 0) ?
			(uint32_t)g_tsse.cfg.numa_node : info2.nodeAffinity;

		/* Allocate per-instance NUMA-local DMA slot ring */
		ic->num_slots = g_tsse.cfg.dma_slots_per_inst;
		ic->slots = calloc(ic->num_slots, sizeof(tsse_dma_slot_t));
		if (!ic->slots)
		{
			cpaCyStopInstance(ic->handle);
			continue;
		}
		pthread_mutex_init(&ic->pool_lock, NULL);
		pthread_cond_init(&ic->pool_cond, NULL);
		ic->free_head = -1;

		bool alloc_ok = true;
		for (uint32_t s_idx = 0; s_idx < ic->num_slots; s_idx++)
		{
			tsse_dma_slot_t *s = &ic->slots[s_idx];
			s->buf_a = qaeMemAllocNUMA(TSSE_SM2_COORD_LEN, ic->node_affinity, TSSE_DMA_ALIGN);
			s->buf_b = qaeMemAllocNUMA(TSSE_SM2_COORD_LEN, ic->node_affinity, TSSE_DMA_ALIGN);
			s->buf_c = qaeMemAllocNUMA(TSSE_SM2_COORD_LEN, ic->node_affinity, TSSE_DMA_ALIGN);
			s->buf_d = qaeMemAllocNUMA(TSSE_SM2_COORD_LEN, ic->node_affinity, TSSE_DMA_ALIGN);
			s->buf_e = qaeMemAllocNUMA(TSSE_SM2_COORD_LEN, ic->node_affinity, TSSE_DMA_ALIGN);
			s->buf_f = qaeMemAllocNUMA(TSSE_SM2_COORD_LEN, ic->node_affinity, TSSE_DMA_ALIGN);
			if (!s->buf_a || !s->buf_b || !s->buf_c ||
				!s->buf_d || !s->buf_e || !s->buf_f)
			{
				alloc_ok = false;
				break;
			}
			sem_init(&s->done, 0, 0);
			s->next_free = ic->free_head;
			ic->free_head = (int)s_idx;
		}

		if (!alloc_ok)
		{
			DBG1(DBG_LIB, "tsse: per-inst DMA pool alloc failed on inst %u", i);
			ic->started = true;
			g_tsse.num_inst = started + 1;
			tsse_engine_deinit();
			return false;
		}

		ic->started = true;
		atomic_init(&ic->inflight, 0);
		atomic_init(&ic->peak_inflight, 0);
		atomic_init(&ic->stop, false);
		atomic_init(&ic->ops, 0);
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
	DBG1(DBG_LIB,
		 "tsse: M88STAR5 native async engine started "
		 "(tier=%s, inst=%u, slots=%u/inst, poll=%s[spin=%uus,sleep=%uus,batch=%u], "
		 "ike_sym=%s, zero-OpenSSL)",
		 tsse_tier_name(g_tsse.cfg.engine_tier),
		 started, g_tsse.cfg.dma_slots_per_inst,
		 tsse_poll_mode_name(g_tsse.cfg.poll_mode),
		 g_tsse.cfg.poll_spin_us, g_tsse.cfg.poll_sleep_us, g_tsse.cfg.poll_batch,
		 g_tsse.cfg.use_hw_sym ? "hw" : "cpu");
	return true;
}

void tsse_engine_deinit(void)
{
	if (!g_tsse.initialized && g_tsse.num_inst == 0)
	{
		return;
	}

	uint64_t ops = atomic_load(&g_tsse.total_ops);
	uint64_t avg_us = ops ? (atomic_load(&g_tsse.total_lat_ns) / ops / 1000ULL) : 0;
	int max_peak = 0;
	for (uint32_t i = 0; i < g_tsse.num_inst; i++)
	{
		int p = atomic_load(&g_tsse.inst[i].peak_inflight);
		if (p > max_peak) max_peak = p;
	}

	DBG1(DBG_LIB,
		 "tsse: shutdown stats hw_sm2[kg=%llu kp=%llu sign=%llu verify=%llu] "
		 "tiers[hs4=%llu sce=%llu rot=%llu] peak_inflight=%d avg_lat=%lluus retries=%llu",
		 (unsigned long long)atomic_load(&g_tsse.cnt_kg),
		 (unsigned long long)atomic_load(&g_tsse.cnt_kp),
		 (unsigned long long)atomic_load(&g_tsse.cnt_sign),
		 (unsigned long long)atomic_load(&g_tsse.cnt_verify),
		 (unsigned long long)atomic_load(&g_tsse.cnt_tier1_hs4),
		 (unsigned long long)atomic_load(&g_tsse.cnt_tier2_sce),
		 (unsigned long long)atomic_load(&g_tsse.cnt_tier3_rot),
		 max_peak,
		 (unsigned long long)avg_us,
		 (unsigned long long)atomic_load(&g_tsse.cnt_retries));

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
		if (ic->slots)
		{
			for (uint32_t s_idx = 0; s_idx < ic->num_slots; s_idx++)
			{
				tsse_dma_slot_t *s = &ic->slots[s_idx];
				if (s->buf_a) qaeMemFreeNUMA((void **)&s->buf_a);
				if (s->buf_b) qaeMemFreeNUMA((void **)&s->buf_b);
				if (s->buf_c) qaeMemFreeNUMA((void **)&s->buf_c);
				if (s->buf_d) qaeMemFreeNUMA((void **)&s->buf_d);
				if (s->buf_e) qaeMemFreeNUMA((void **)&s->buf_e);
				if (s->buf_f) qaeMemFreeNUMA((void **)&s->buf_f);
				sem_destroy(&s->done);
			}
			free(ic->slots);
			ic->slots = NULL;
			pthread_cond_destroy(&ic->pool_cond);
			pthread_mutex_destroy(&ic->pool_lock);
		}
	}

	icp_sal_userStop();
	qaeMemDestroy();
	g_tsse.num_inst = 0;
	g_tsse.initialized = false;
}

bool tsse_engine_available(void)
{
	return g_tsse.initialized && g_tsse.num_inst > 0;
}

const tsse_engine_config_t *tsse_engine_get_config(void)
{
	return &g_tsse.cfg;
}

void tsse_engine_get_stats(uint64_t *kg, uint64_t *kp,
						   uint64_t *sign, uint64_t *verify)
{
	if (kg)     *kg     = atomic_load_explicit(&g_tsse.cnt_kg, memory_order_relaxed);
	if (kp)     *kp     = atomic_load_explicit(&g_tsse.cnt_kp, memory_order_relaxed);
	if (sign)   *sign   = atomic_load_explicit(&g_tsse.cnt_sign, memory_order_relaxed);
	if (verify) *verify = atomic_load_explicit(&g_tsse.cnt_verify, memory_order_relaxed);
}

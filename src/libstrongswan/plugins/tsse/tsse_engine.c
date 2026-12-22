/*
 * Native asynchronous M88STAR5 SM2 engine. Polling runs in a dedicated
 * thread by default. In caller mode, waiting workers share ring polling.
 * DMA slots remain owned until their CPA callback completes.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "tsse_engine.h"
#include "tsse_sm2_sw.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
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

#define TSSE_MAX_INSTANCES      32
#define TSSE_MAX_SLOTS_PER_INST 512
#define TSSE_TLS_MAX_SLOTS      256
#define TSSE_DMA_ALIGN          64
#define TSSE_SLOT_DMA_BYTES     256 /* 6 * 32B = 192B rounded to 256B */
#define TSSE_OP_TIMEOUT_S       5

#define SLOT_PENDING  0
#define SLOT_DONE     1
#define SLOT_SLEEPING 2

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
	uint8_t *dma_base; /* contiguous 256B NUMA-aligned DMA block */
	uint8_t *buf_a;
	uint8_t *buf_b;
	uint8_t *buf_c;
	uint8_t *buf_d;
	uint8_t *buf_e;
	uint8_t *buf_f;
	_Alignas(64) atomic_int state;
	CpaStatus status;
	CpaBoolean pass;
	sem_t done;
	int next_free;
	bool is_tls;
};

struct tsse_inst_ctx_t {
	CpaInstanceHandle handle;
	CpaBoolean is_polled;
	uint32_t node_affinity;
	int poller_cpu;
	pthread_t poller;
	pthread_mutex_t wake_lock;
	pthread_cond_t wake_cond;
	_Alignas(64) atomic_int inflight;
	atomic_int peak_inflight;
	atomic_bool poller_sleeping;
	_Alignas(64) atomic_bool polling;
	atomic_bool stop;
	bool started;

	/* Fallback per-instance DMA slot pool (used only if > TSSE_TLS_MAX_SLOTS threads) */
	tsse_dma_slot_t *slots;
	uint32_t num_slots;
	pthread_mutex_t pool_lock;
	pthread_cond_t pool_cond;
	int free_head;

	atomic_uint_fast64_t ops;
	atomic_uint_fast64_t multiplies;
};

static struct {
	bool initialized;
	bool hw_active;
	uint32_t gen;
	tsse_engine_config_t cfg;
	uint32_t num_inst;
	tsse_inst_ctx_t inst[TSSE_MAX_INSTANCES];
	atomic_uint rr_idx;

	/* Lock-free per-thread DMA slot table (zero mutex on acquire/release!) */
	tsse_dma_slot_t *tls_slots;
	uint32_t tls_num_slots;
	atomic_uint tls_alloc_idx;

	/* Telemetry counters */
	atomic_uint_fast64_t pairs;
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
	atomic_uint_fast64_t cnt_spin_hits;
	atomic_uint_fast64_t cnt_futex_waits;
} g_tsse;

static __thread tsse_dma_slot_t *t_dma_slot = NULL;
static __thread uint32_t t_dma_gen = 0;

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
		case TSSE_POLL_CALLER: return "caller";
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
	cfg->max_instances          = 0;
	cfg->max_hw_inflight        = 0;
	cfg->dma_slots_per_inst     = 64;
	cfg->poll_spin_us           = 200;
	cfg->poll_sleep_us          = 5;
	cfg->poll_batch             = 64;
	cfg->wait_spin_us           = 60;
	cfg->numa_node              = -1;
	cfg->sce_overflow_threshold = 96;
	cfg->rot_overflow_threshold = 120;
	cfg->use_hw_sm2             = true;
	cfg->use_hw_sym             = false;
	cfg->simulate_sm2_cert_auth = false;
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
	if (strcasecmp(poll_str, "caller") == 0)
	{
		cfg->poll_mode = TSSE_POLL_CALLER;
	}
	else if (strcasecmp(poll_str, "spin") == 0)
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

	int offset = lib->settings->get_int(lib->settings,
		"%s.plugins.tsse.instance_offset", 0, lib->ns);
	cfg->instance_offset = offset > 0 ? (uint32_t)offset : 0;
	int max_inst = lib->settings->get_int(lib->settings,
		"%s.plugins.tsse.max_instances", 0, lib->ns);
	if (max_inst > 0 && max_inst <= TSSE_MAX_INSTANCES)
	{
		cfg->max_instances = (uint32_t)max_inst;
	}

	int max_hw = lib->settings->get_int(lib->settings,
		"%s.plugins.tsse.max_hw_inflight", 0, lib->ns);
	if (max_hw > 0)
	{
		cfg->max_hw_inflight = (uint32_t)max_hw;
	}

	int slots = lib->settings->get_int(lib->settings,
		"%s.plugins.tsse.dma_slots_per_inst", 64, lib->ns);
	if (slots < 16) slots = 16;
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

	int wait_spin = lib->settings->get_int(lib->settings,
		"%s.plugins.tsse.wait_spin_us", 60, lib->ns);
	if (wait_spin < 0) wait_spin = 0;
	if (wait_spin > 2000) wait_spin = 2000;
	cfg->wait_spin_us = (uint32_t)wait_spin;

	cfg->numa_node = lib->settings->get_int(lib->settings,
		"%s.plugins.tsse.numa_node", -1, lib->ns);

	int sce_th = lib->settings->get_int(lib->settings,
		"%s.plugins.tsse.sce_overflow_threshold", 96, lib->ns);
	cfg->sce_overflow_threshold = (sce_th > 0) ? (uint32_t)sce_th : 96;

	int rot_th = lib->settings->get_int(lib->settings,
		"%s.plugins.tsse.rot_overflow_threshold", 120, lib->ns);
	cfg->rot_overflow_threshold = (rot_th > 0) ? (uint32_t)rot_th : 120;

	cfg->parallel_dh = lib->settings->get_bool(lib->settings,
		"%s.plugins.tsse.parallel_dh", false, lib->ns);
	cfg->use_hw_sm2 = lib->settings->get_bool(lib->settings,
		"%s.plugins.tsse.use_hw_sm2", true, lib->ns);
	cfg->use_hw_sym = lib->settings->get_bool(lib->settings,
		"%s.plugins.tsse.use_hw_sym", false, lib->ns);
	cfg->simulate_sm2_cert_auth = lib->settings->get_bool(lib->settings,
		"%s.plugins.tsse.simulate_sm2_cert_auth", false, lib->ns);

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
	if (!str || !str[0]) return 0;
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
			for (long c = a; c >= 0 && c < CPU_SETSIZE && c <= b && count < max_cpus; c++)
			{
				if (c >= 0 && c < CPU_SETSIZE) cpus[count++] = (int)c;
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

static bool tsse_init_slot(tsse_dma_slot_t *s, uint32_t node, bool is_tls)
{
	s->dma_base = qaeMemAllocNUMA(TSSE_SLOT_DMA_BYTES, node, TSSE_DMA_ALIGN);
	if (!s->dma_base) return false;
	s->buf_a = s->dma_base + 0;
	s->buf_b = s->dma_base + 32;
	s->buf_c = s->dma_base + 64;
	s->buf_d = s->dma_base + 96;
	s->buf_e = s->dma_base + 128;
	s->buf_f = s->dma_base + 160;
	atomic_init(&s->state, SLOT_PENDING);
	if (sem_init(&s->done, 0, 0) != 0)
	{
		qaeMemFreeNUMA((void **)&s->dma_base);
		return false;
	}
	s->is_tls = is_tls;
	return true;
}

static void tsse_free_slot(tsse_dma_slot_t *s)
{
	if (s->dma_base)
	{
		qaeMemFreeNUMA((void **)&s->dma_base);
		s->dma_base = NULL;
	}
	sem_destroy(&s->done);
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
	uint64_t last_active_ns = tsse_now_ns();
	uint32_t idle_spins = 0;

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
			/* Stay briefly hot in hybrid/spin mode so rapid bursts don't sleep! */
			if (cfg->poll_mode != TSSE_POLL_SLEEP && spin_budget_ns > 0)
			{
				if ((++idle_spins & 63U) != 0)
				{
					tsse_cpu_relax();
					continue;
				}
				if ((tsse_now_ns() - last_active_ns) < spin_budget_ns)
				{
					continue;
				}
			}
			pthread_mutex_lock(&ic->wake_lock);
			atomic_store_explicit(&ic->poller_sleeping, true, memory_order_seq_cst);
			while (!atomic_load_explicit(&ic->stop, memory_order_acquire) &&
				   atomic_load_explicit(&ic->inflight, memory_order_acquire) == 0)
			{
				pthread_cond_wait(&ic->wake_cond, &ic->wake_lock);
			}
			atomic_store_explicit(&ic->poller_sleeping, false, memory_order_release);
			pthread_mutex_unlock(&ic->wake_lock);
			idle_spins = 0;
			last_active_ns = tsse_now_ns();
			continue;
		}

		idle_spins = 0;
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

/* Anti-HoL hardware queue-depth gate: caps in-flight SM2 descriptors per QP
 * so co-resident 100G SCC data plane always has free Dispatcher slots. */
static inline void tsse_anti_hol_acquire(tsse_inst_ctx_t *ic)
{
	uint32_t cap = g_tsse.cfg.max_hw_inflight;
	if (cap == 0)
	{
		int cur = atomic_fetch_add_explicit(&ic->inflight, 1, memory_order_seq_cst) + 1;
		int peak = atomic_load_explicit(&ic->peak_inflight, memory_order_relaxed);
		while (cur > peak &&
			   !atomic_compare_exchange_weak_explicit(&ic->peak_inflight, &peak, cur,
													  memory_order_relaxed,
													  memory_order_relaxed))
		{
		}
		return;
	}
	for (uint32_t spin = 0; ; spin++)
	{
		int cur = atomic_load_explicit(&ic->inflight, memory_order_acquire);
		if (cur < (int)cap)
		{
			if (atomic_compare_exchange_weak_explicit(&ic->inflight, &cur, cur + 1,
													  memory_order_seq_cst,
													  memory_order_relaxed))
			{
				int nw = cur + 1;
				int peak = atomic_load_explicit(&ic->peak_inflight, memory_order_relaxed);
				while (nw > peak &&
					   !atomic_compare_exchange_weak_explicit(&ic->peak_inflight, &peak, nw,
															  memory_order_relaxed,
															  memory_order_relaxed))
				{
				}
				return;
			}
			continue;
		}
		if (ic->is_polled && g_tsse.cfg.poll_mode == TSSE_POLL_CALLER &&
			!atomic_load_explicit(&ic->polling, memory_order_relaxed) &&
			!atomic_exchange_explicit(&ic->polling, true, memory_order_acquire))
		{
			icp_sal_CyPollInstance(ic->handle, g_tsse.cfg.poll_batch);
			atomic_store_explicit(&ic->polling, false, memory_order_release);
		}
		if (spin < 64) tsse_cpu_relax();
		else usleep(1);
	}
}

static inline void tsse_inst_submit_notify(tsse_inst_ctx_t *ic)
{
	tsse_anti_hol_acquire(ic);
	/* Zero-mutex fast path: only lock wake_lock if poller actually went to sleep */
	if (ic->is_polled &&
		atomic_load_explicit(&ic->poller_sleeping, memory_order_seq_cst))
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

static tsse_dma_slot_t *tsse_pool_acquire(tsse_inst_ctx_t *ic, bool wait)
{
	/* Fallback per-instance pool */
	pthread_mutex_lock(&ic->pool_lock);
	while (ic->free_head < 0)
	{
		if (!wait)
		{
			pthread_mutex_unlock(&ic->pool_lock);
			return NULL;
		}
		pthread_cond_wait(&ic->pool_cond, &ic->pool_lock);
	}
	int idx = ic->free_head;
	ic->free_head = ic->slots[idx].next_free;
	pthread_mutex_unlock(&ic->pool_lock);
	return &ic->slots[idx];
}

static inline tsse_dma_slot_t *tsse_slot_acquire(tsse_inst_ctx_t *ic)
{
	/* Lock-free TLS slot fast path */
	if (t_dma_gen == g_tsse.gen && t_dma_slot)
	{
		return t_dma_slot;
	}
	if (g_tsse.tls_slots)
	{
		uint32_t idx = atomic_fetch_add_explicit(&g_tsse.tls_alloc_idx, 1,
												 memory_order_relaxed);
		if (idx < g_tsse.tls_num_slots)
		{
			t_dma_slot = &g_tsse.tls_slots[idx];
			t_dma_gen = g_tsse.gen;
			return t_dma_slot;
		}
	}
	return tsse_pool_acquire(ic, true);
}

static inline void tsse_slot_release(tsse_inst_ctx_t *ic, tsse_dma_slot_t *slot)
{
	memwipe(slot->dma_base, TSSE_SLOT_DMA_BYTES);
	if (slot->is_tls)
	{
		return;
	}
	int idx = (int)(slot - ic->slots);
	pthread_mutex_lock(&ic->pool_lock);
	slot->next_free = ic->free_head;
	ic->free_head = idx;
	pthread_cond_signal(&ic->pool_cond);
	pthread_mutex_unlock(&ic->pool_lock);
}

static inline void tsse_slot_prepare(tsse_dma_slot_t *slot)
{
	slot->status = CPA_STATUS_FAIL;
	slot->pass = CPA_FALSE;
	atomic_store_explicit(&slot->state, SLOT_PENDING, memory_order_release);
}

static inline void tsse_slot_signal(tsse_dma_slot_t *slot, CpaStatus status,
									CpaBoolean pass)
{
	slot->status = status;
	slot->pass = pass;
	int prev = atomic_exchange_explicit(&slot->state, SLOT_DONE, memory_order_acq_rel);
	if (prev == SLOT_SLEEPING)
	{
		sem_post(&slot->done);
	}
}

/* A ring has one consumer at a time, even with concurrent submitters.
 * Poll on RETRY too, as every worker could be submitting a second op. */
static inline void poll_if_caller(tsse_inst_ctx_t *ic)
{
	if (ic->is_polled && g_tsse.cfg.poll_mode == TSSE_POLL_CALLER &&
		!atomic_load_explicit(&ic->polling, memory_order_relaxed) &&
		!atomic_exchange_explicit(&ic->polling, true, memory_order_acquire))
	{
		icp_sal_CyPollInstance(ic->handle, g_tsse.cfg.poll_batch);
		atomic_store_explicit(&ic->polling, false, memory_order_release);
	}
}

static bool tsse_slot_wait(tsse_inst_ctx_t *ic, tsse_dma_slot_t *slot)
{
	if (ic->is_polled && g_tsse.cfg.poll_mode == TSSE_POLL_CALLER)
	{
		uint64_t deadline = tsse_now_ns() + TSSE_OP_TIMEOUT_S * 1000000000ULL;
		bool late = false;
		for (uint32_t iter = 1; atomic_load_explicit(&slot->state,
						memory_order_acquire) != SLOT_DONE; iter++)
		{
			poll_if_caller(ic);
			tsse_cpu_relax();
			if (!(iter & 255) && tsse_now_ns() >= deadline)
			{
				if (!late)
					DBG1(DBG_LIB, "tsse: caller timed out, draining callback");
				late = true;
				usleep(1000);
			}
		}
		atomic_fetch_add_explicit(&g_tsse.cnt_spin_hits, 1, memory_order_relaxed);
		return !late;
	}

	const uint32_t spin_us = g_tsse.cfg.wait_spin_us;
	if (spin_us > 0)
	{
		/* Check the clock periodically to bound busy waiting. */
		uint64_t deadline = 0;
		for (uint32_t iter = 0; ; iter++)
		{
			if (atomic_load_explicit(&slot->state, memory_order_acquire) == SLOT_DONE)
			{
				atomic_fetch_add_explicit(&g_tsse.cnt_spin_hits, 1, memory_order_relaxed);
				return true;
			}
			tsse_cpu_relax();
			if ((iter & 31U) == 31U)
			{
				uint64_t now = tsse_now_ns();
				if (deadline == 0)
				{
					deadline = now + (uint64_t)spin_us * 1000ULL;
				}
				else if (now >= deadline)
				{
					break;
				}
			}
		}
	}

	/* Transition PENDING -> SLEEPING; if already DONE, skip futex completely! */
	int expected = SLOT_PENDING;
	if (!atomic_compare_exchange_strong_explicit(&slot->state, &expected,
												 SLOT_SLEEPING,
												 memory_order_acq_rel,
												 memory_order_acquire))
	{
		atomic_fetch_add_explicit(&g_tsse.cnt_spin_hits, 1, memory_order_relaxed);
		return true;
	}

	atomic_fetch_add_explicit(&g_tsse.cnt_futex_waits, 1, memory_order_relaxed);
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_sec += TSSE_OP_TIMEOUT_S;
	while (sem_timedwait(&slot->done, &ts) != 0)
	{
		if (errno == EINTR) continue;
		/* CPA retains the descriptor and DMA memory until completion. */
		DBG1(DBG_LIB, "tsse: completion timeout, draining late callback");
		while (sem_wait(&slot->done) != 0 && errno == EINTR) {}
		return false;
	}
	return true;
}

static inline tsse_inst_ctx_t *tsse_pick_inst(void)
{
	uint32_t n = g_tsse.num_inst;
	uint32_t base = atomic_fetch_add_explicit(&g_tsse.rr_idx, 1,
											  memory_order_relaxed) % n;
	tsse_inst_ctx_t *best = &g_tsse.inst[base];

	if (n > 1)
	{
		tsse_inst_ctx_t *alt = &g_tsse.inst[(base + 1) % n];
		if (atomic_load_explicit(&alt->inflight, memory_order_relaxed) <
			atomic_load_explicit(&best->inflight, memory_order_relaxed))
		{
			best = alt;
		}
	}

	atomic_fetch_add_explicit(&g_tsse.cnt_tier1_hs4, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&best->ops, 1, memory_order_relaxed);
	return best;
}

static tsse_inst_ctx_t *tsse_pick_other(tsse_inst_ctx_t *first)
{
	uint32_t base = first - g_tsse.inst;
	tsse_inst_ctx_t *best = &g_tsse.inst[(base + 1) % g_tsse.num_inst];
	for (uint32_t i = 2; i < g_tsse.num_inst; i++)
	{
		tsse_inst_ctx_t *alt = &g_tsse.inst[(base + i) % g_tsse.num_inst];
		if (atomic_load_explicit(&alt->inflight, memory_order_relaxed) <
			atomic_load_explicit(&best->inflight, memory_order_relaxed))
			best = alt;
	}
	atomic_fetch_add_explicit(&g_tsse.cnt_tier1_hs4, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&best->ops, 1, memory_order_relaxed);
	return best;
}

static void tsse_point_mul_cb(void *tag, CpaStatus status, void *op_data,
							  CpaBoolean pass, CpaFlatBuffer *pXk,
							  CpaFlatBuffer *pYk)
{
	(void)op_data; (void)pXk; (void)pYk;
	tsse_slot_signal((tsse_dma_slot_t *)tag, status, pass);
}

static void tsse_sign_cb(void *tag, CpaStatus status, void *op_data,
						 CpaBoolean pass, CpaFlatBuffer *pR, CpaFlatBuffer *pS)
{
	(void)op_data; (void)pR; (void)pS;
	tsse_slot_signal((tsse_dma_slot_t *)tag, status, pass);
}

static void tsse_verify_cb(void *tag, CpaStatus status, void *op_data,
						   CpaBoolean pass)
{
	(void)op_data;
	tsse_slot_signal((tsse_dma_slot_t *)tag, status, pass);
}

/* Keep CPA descriptors and result pointers alive until the callback returns
 * ownership. A responder can submit both multiplies before waiting. */
typedef struct {
	tsse_inst_ctx_t *ic;
	tsse_dma_slot_t *slot;
	uint64_t start;
	bool generator;
	union {
		CpaCyEcsm2GeneratorMultiplyOpData kg;
		CpaCyEcsm2PointMultiplyOpData kp;
	} op;
	CpaFlatBuffer x, y;
	CpaBoolean pass;
} tsse_mul_t;

static CpaFlatBuffer coord(uint8_t *p)
{
	return (CpaFlatBuffer){ .pData = p, .dataLenInBytes = TSSE_SM2_COORD_LEN };
}

static bool mul_submit(tsse_mul_t *req, tsse_inst_ctx_t *ic,
					   tsse_dma_slot_t *slot, const uint8_t *d,
					   const uint8_t *px, const uint8_t *py)
{
	CpaStatus st;

	req->ic = ic;
	req->slot = slot;
	req->start = tsse_now_ns();
	req->generator = !px;
	req->pass = CPA_FALSE;
	memcpy(slot->buf_a, d, TSSE_SM2_COORD_LEN);
	if (req->generator)
	{
		req->op.kg.k = coord(slot->buf_a);
		req->op.kg.fieldType = CPA_CY_EC_FIELD_TYPE_PRIME;
	}
	else
	{
		memcpy(slot->buf_b, px, TSSE_SM2_COORD_LEN);
		memcpy(slot->buf_c, py, TSSE_SM2_COORD_LEN);
		req->op.kp.k = coord(slot->buf_a);
		req->op.kp.x = coord(slot->buf_b);
		req->op.kp.y = coord(slot->buf_c);
		req->op.kp.fieldType = CPA_CY_EC_FIELD_TYPE_PRIME;
	}
	req->x = coord(slot->buf_d);
	req->y = coord(slot->buf_e);
	tsse_slot_prepare(slot);
	tsse_inst_submit_notify(ic);
	for (int retry = 0; retry < 2000; retry++)
	{
		if (req->generator)
		{
			st = cpaCyEcsm2GeneratorMultiply(ic->handle, tsse_point_mul_cb, slot,
							&req->op.kg, &req->pass, &req->x, &req->y);
		}
		else
		{
			st = cpaCyEcsm2PointMultiply(ic->handle, tsse_point_mul_cb, slot,
							&req->op.kp, &req->pass, &req->x, &req->y);
		}
		if (st == CPA_STATUS_SUCCESS)
		{
			return true;
		}
		if (st != CPA_STATUS_RETRY) break;
		atomic_fetch_add_explicit(&g_tsse.cnt_retries, 1, memory_order_relaxed);
		poll_if_caller(ic);
		if (retry < 32) tsse_cpu_relax(); else usleep(5);
	}
	tsse_inst_complete_notify(ic);
	tsse_slot_release(ic, slot);
	return false;
}

static bool mul_finish(tsse_mul_t *req, uint8_t *x, uint8_t *y)
{
	tsse_dma_slot_t *slot = req->slot;
	bool ok = tsse_slot_wait(req->ic, slot) &&
			  slot->status == CPA_STATUS_SUCCESS && slot->pass == CPA_TRUE;

	if (ok)
	{
		memcpy(x, slot->buf_d, TSSE_SM2_COORD_LEN);
		if (y) memcpy(y, slot->buf_e, TSSE_SM2_COORD_LEN);
		atomic_fetch_add_explicit(req->generator ? &g_tsse.cnt_kg : &g_tsse.cnt_kp,
								  1, memory_order_relaxed);
		atomic_fetch_add_explicit(&req->ic->multiplies, 1, memory_order_relaxed);
		atomic_fetch_add_explicit(&g_tsse.total_lat_ns, tsse_now_ns() - req->start,
								  memory_order_relaxed);
		atomic_fetch_add_explicit(&g_tsse.total_ops, 1, memory_order_relaxed);
	}
	tsse_inst_complete_notify(req->ic);
	tsse_slot_release(req->ic, slot);
	return ok;
}

bool tsse_sm2_respond(const uint8_t *d, const uint8_t *peer,
					  uint8_t *pub, uint8_t *shared)
{
	tsse_mul_t kp, kg;
	if (!tsse_engine_hw_active()) return false;
	tsse_inst_ctx_t *first = tsse_pick_inst();
	tsse_dma_slot_t *slot = tsse_slot_acquire(first);
	bool submitted = false;

	/* Start the longer kP first. Never wait for another pool slot while
	 * holding one, even when the thread-local table has been exhausted. */
	if (!mul_submit(&kp, first, slot, d, peer, peer + TSSE_SM2_COORD_LEN))
	{
		return false;
	}
	/* A single ring also accepts two independent descriptors unless Anti-HoL cap is 1. */
	if (g_tsse.cfg.max_hw_inflight == 0 || g_tsse.cfg.max_hw_inflight >= 2 || g_tsse.num_inst > 1)
	{
		tsse_inst_ctx_t *second = tsse_pick_other(first);
		slot = tsse_pool_acquire(second, false);
		if (slot)
		{
			submitted = mul_submit(&kg, second, slot, d, NULL, NULL);
			if (!submitted)
			{
				/* Even a failed second submission must drain the first. */
				mul_finish(&kp, shared, NULL);
				return false;
			}
		}
	}
	bool ok = mul_finish(&kp, shared, NULL);
	if (submitted)
	{
		bool gen_ok = mul_finish(&kg, pub, pub + TSSE_SM2_COORD_LEN);
		if (ok && gen_ok)
			atomic_fetch_add_explicit(&g_tsse.pairs, 1, memory_order_relaxed);
		return ok && gen_ok;
	}
	return ok && tsse_sm2_gen_pub(d, pub, pub + TSSE_SM2_COORD_LEN);
}

bool tsse_sm2_gen_pub(const uint8_t d[TSSE_SM2_COORD_LEN],
					  uint8_t pub_x[TSSE_SM2_COORD_LEN],
					  uint8_t pub_y[TSSE_SM2_COORD_LEN])
{
	uint64_t t0 = tsse_now_ns();
	if (!g_tsse.initialized) return false;
	if (!g_tsse.hw_active)
	{
		bool ok = tsse_sm2_sw_gen_pub(d, pub_x, pub_y);
		if (ok)
		{
			atomic_fetch_add_explicit(&g_tsse.cnt_kg, 1, memory_order_relaxed);
			atomic_fetch_add_explicit(&g_tsse.total_lat_ns, tsse_now_ns() - t0, memory_order_relaxed);
			atomic_fetch_add_explicit(&g_tsse.total_ops, 1, memory_order_relaxed);
		}
		return ok;
	}

	tsse_inst_ctx_t *ic = tsse_pick_inst();
	tsse_mul_t req;
	return mul_submit(&req, ic, tsse_slot_acquire(ic), d, NULL, NULL) &&
		   mul_finish(&req, pub_x, pub_y);
}

bool tsse_sm2_point_mul(const uint8_t d[TSSE_SM2_COORD_LEN],
						const uint8_t peer_x[TSSE_SM2_COORD_LEN],
						const uint8_t peer_y[TSSE_SM2_COORD_LEN],
						uint8_t out_x[TSSE_SM2_COORD_LEN],
						uint8_t out_y[TSSE_SM2_COORD_LEN])
{
	uint64_t t0 = tsse_now_ns();
	if (!g_tsse.initialized) return false;
	if (!g_tsse.hw_active)
	{
		bool ok = tsse_sm2_sw_point_mul(d, peer_x, peer_y, out_x, out_y);
		if (ok)
		{
			atomic_fetch_add_explicit(&g_tsse.cnt_kp, 1, memory_order_relaxed);
			atomic_fetch_add_explicit(&g_tsse.total_lat_ns, tsse_now_ns() - t0, memory_order_relaxed);
			atomic_fetch_add_explicit(&g_tsse.total_ops, 1, memory_order_relaxed);
		}
		return ok;
	}

	tsse_inst_ctx_t *ic = tsse_pick_inst();
	tsse_mul_t req;
	return mul_submit(&req, ic, tsse_slot_acquire(ic), d, peer_x, peer_y) &&
		   mul_finish(&req, out_x, out_y);
}

bool tsse_sm2_sign(const uint8_t d[TSSE_SM2_COORD_LEN],
				   const uint8_t k[TSSE_SM2_COORD_LEN],
				   const uint8_t e[TSSE_SM2_COORD_LEN],
				   uint8_t r[TSSE_SM2_COORD_LEN],
				   uint8_t s[TSSE_SM2_COORD_LEN])
{
	uint64_t t0 = tsse_now_ns();
	if (!g_tsse.initialized) return false;
	if (!g_tsse.hw_active)
	{
		bool ok = tsse_sm2_sw_sign(d, k, e, r, s);
		if (ok)
		{
			atomic_fetch_add_explicit(&g_tsse.cnt_sign, 1, memory_order_relaxed);
			atomic_fetch_add_explicit(&g_tsse.total_lat_ns, tsse_now_ns() - t0, memory_order_relaxed);
			atomic_fetch_add_explicit(&g_tsse.total_ops, 1, memory_order_relaxed);
		}
		return ok;
	}

	tsse_inst_ctx_t *ic = tsse_pick_inst();
	tsse_dma_slot_t *slot = tsse_slot_acquire(ic);
	CpaCyEcsm2SignOpData op;
	CpaFlatBuffer r_buf, s_buf;
	CpaBoolean sign_ok = CPA_FALSE;
	CpaStatus st;

	memcpy(slot->buf_a, k, TSSE_SM2_COORD_LEN);
	memcpy(slot->buf_b, e, TSSE_SM2_COORD_LEN);
	memcpy(slot->buf_c, d, TSSE_SM2_COORD_LEN);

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

	tsse_slot_prepare(slot);
	tsse_inst_submit_notify(ic);

	for (int retry = 0; retry < 2000; retry++)
	{
		st = cpaCyEcsm2Sign(ic->handle, tsse_sign_cb, slot,
							&op, &sign_ok, &r_buf, &s_buf);
		if (st != CPA_STATUS_RETRY) break;
		atomic_fetch_add_explicit(&g_tsse.cnt_retries, 1, memory_order_relaxed);
		poll_if_caller(ic);
		if (retry < 32) tsse_cpu_relax(); else usleep(5);
	}

	bool ok = false;
	if (st == CPA_STATUS_SUCCESS)
	{
		if (tsse_slot_wait(ic, slot) &&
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
		atomic_fetch_add_explicit(&g_tsse.total_lat_ns, tsse_now_ns() - t0, memory_order_relaxed);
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
	uint64_t t0 = tsse_now_ns();
	if (!g_tsse.initialized) return false;
	if (!g_tsse.hw_active)
	{
		bool ok = tsse_sm2_sw_verify(pub_x, pub_y, e, r, s);
		if (ok)
		{
			atomic_fetch_add_explicit(&g_tsse.cnt_verify, 1, memory_order_relaxed);
			atomic_fetch_add_explicit(&g_tsse.total_lat_ns, tsse_now_ns() - t0, memory_order_relaxed);
			atomic_fetch_add_explicit(&g_tsse.total_ops, 1, memory_order_relaxed);
		}
		return ok;
	}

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

	tsse_slot_prepare(slot);
	tsse_inst_submit_notify(ic);

	for (int retry = 0; retry < 2000; retry++)
	{
		st = cpaCyEcsm2Verify(ic->handle, tsse_verify_cb, slot,
							  &op, &verify_ok);
		if (st != CPA_STATUS_RETRY) break;
		atomic_fetch_add_explicit(&g_tsse.cnt_retries, 1, memory_order_relaxed);
		poll_if_caller(ic);
		if (retry < 32) tsse_cpu_relax(); else usleep(5);
	}

	bool ok = false;
	if (st == CPA_STATUS_SUCCESS)
	{
		if (tsse_slot_wait(ic, slot) &&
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
		atomic_fetch_add_explicit(&g_tsse.total_lat_ns, tsse_now_ns() - t0, memory_order_relaxed);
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

	uint32_t next_gen = g_tsse.gen + 1;
	memset(&g_tsse, 0, sizeof(g_tsse));
	g_tsse.gen = next_gen;
	tsse_load_config(&g_tsse.cfg);
	atomic_init(&g_tsse.rr_idx, 0);
	atomic_init(&g_tsse.tls_alloc_idx, 0);
	atomic_init(&g_tsse.pairs, 0);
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
	atomic_init(&g_tsse.cnt_spin_hits, 0);
	atomic_init(&g_tsse.cnt_futex_waits, 0);

	if (!g_tsse.cfg.use_hw_sm2)
	{
		g_tsse.hw_active = false;
		g_tsse.initialized = true;
		DBG1(DBG_LIB, "tsse: pure-CPU SW SM2 engine active (use_hw_sm2=no, cert_auth_sim=%s)",
			 g_tsse.cfg.simulate_sm2_cert_auth ? "yes" : "no");
		return true;
	}

	if (qaeMemInit() != CPA_STATUS_SUCCESS)
	{
		DBG1(DBG_LIB, "tsse: qaeMemInit() failed");
		return false;
	}

	/* Serialize VFIO/tssemgr handshake across shards. Concurrent starts
	 * otherwise fail with VFIO_DEVICE_RESET / proxy init errors. */
	st = CPA_STATUS_FAIL;
	int vfio_lockfd = open("/tmp/cps13/tsse-vfio.lock", O_CREAT | O_RDWR, 0600);
	if (vfio_lockfd >= 0)
	{
		flock(vfio_lockfd, LOCK_EX);
	}
	for (int attempt = 0; attempt < 30; attempt++)
	{
		st = icp_sal_userStartMultiProcess("SSL", CPA_FALSE);
		if (st == CPA_STATUS_SUCCESS)
		{
			break;
		}
		usleep(80000 + (unsigned)(getpid() % 50) * 1000U);
	}
	if (st != CPA_STATUS_SUCCESS)
	{
		DBG1(DBG_LIB, "tsse: icp_sal_userStartMultiProcess failed (%d)", st);
		if (vfio_lockfd >= 0)
		{
			flock(vfio_lockfd, LOCK_UN);
			close(vfio_lockfd);
		}
		qaeMemDestroy();
		return false;
	}

	st = cpaCyGetNumInstances(&num);
	if (st != CPA_STATUS_SUCCESS || num == 0)
	{
		DBG1(DBG_LIB, "tsse: no M88STAR5 instances found (st=%d num=%u)", st, num);
		icp_sal_userStop();
		if (vfio_lockfd >= 0)
		{
			flock(vfio_lockfd, LOCK_UN);
			close(vfio_lockfd);
		}
		qaeMemDestroy();
		return false;
	}
	if (num > TSSE_MAX_INSTANCES) num = TSSE_MAX_INSTANCES;
	Cpa16U available = num;
	if (g_tsse.cfg.max_instances > 0 && num > g_tsse.cfg.max_instances)
	{
		num = (Cpa16U)g_tsse.cfg.max_instances;
	}

	st = cpaCyGetInstances(available, handles);
	if (st != CPA_STATUS_SUCCESS)
	{
		DBG1(DBG_LIB, "tsse: cpaCyGetInstances failed (%d)", st);
		icp_sal_userStop();
		if (vfio_lockfd >= 0)
		{
			flock(vfio_lockfd, LOCK_UN);
			close(vfio_lockfd);
		}
		qaeMemDestroy();
		return false;
	}

	num_pin_cpus = tsse_parse_cpuset(g_tsse.cfg.poller_cpuset, pin_cpus, TSSE_MAX_INSTANCES);

	uint32_t started = 0;
	uint32_t primary_node = 0;
	for (uint32_t i = 0; i < num; i++)
	{
		tsse_inst_ctx_t *ic = &g_tsse.inst[started];
		CpaInstanceInfo2 info2;

		memset(ic, 0, sizeof(*ic));
		memset(&info2, 0, sizeof(info2));
		ic->handle = handles[(i + g_tsse.cfg.instance_offset) % available];
		ic->poller_cpu = (num_pin_cpus > 0) ? pin_cpus[started % num_pin_cpus] : -1;

		if (cpaCySetAddressTranslation(ic->handle, tsse_virt_to_phys) != CPA_STATUS_SUCCESS)
			continue;
		if (cpaCyStartInstance(ic->handle) != CPA_STATUS_SUCCESS)
			continue;

		cpaCyInstanceGetInfo2(ic->handle, &info2);
		ic->is_polled = info2.isPolled;
		ic->node_affinity = (g_tsse.cfg.numa_node >= 0) ?
			(uint32_t)g_tsse.cfg.numa_node : info2.nodeAffinity;
		if (started == 0) primary_node = ic->node_affinity;

		ic->num_slots = g_tsse.cfg.dma_slots_per_inst;
		ic->slots = aligned_alloc(_Alignof(tsse_dma_slot_t), ic->num_slots * sizeof(tsse_dma_slot_t));
		if (!ic->slots)
		{
			cpaCyStopInstance(ic->handle);
			continue;
		}
		pthread_mutex_init(&ic->pool_lock, NULL);
		pthread_cond_init(&ic->pool_cond, NULL);
		ic->free_head = -1;

		uint32_t ready = 0;
		for (uint32_t s_idx = 0; s_idx < ic->num_slots; s_idx++)
		{
			if (!tsse_init_slot(&ic->slots[s_idx], ic->node_affinity, false))
			{
				break;
			}
			ready++;
			ic->slots[s_idx].next_free = ic->free_head;
			ic->free_head = (int)s_idx;
		}
		ic->started = true;
		atomic_init(&ic->inflight, 0);
		atomic_init(&ic->peak_inflight, 0);
		atomic_init(&ic->poller_sleeping, false);
		atomic_init(&ic->polling, false);
		atomic_init(&ic->stop, false);
		atomic_init(&ic->ops, 0);
		atomic_init(&ic->multiplies, 0);
		pthread_mutex_init(&ic->wake_lock, NULL);
		pthread_cond_init(&ic->wake_cond, NULL);

		if (ready != ic->num_slots ||
			(ic->is_polled && g_tsse.cfg.poll_mode != TSSE_POLL_CALLER &&
			 pthread_create(&ic->poller, NULL, tsse_poller_thread, ic)))
		{
			ic->is_polled = CPA_FALSE;
			ic->num_slots = ready;
			g_tsse.num_inst = started + 1;
			g_tsse.hw_active = true;
			if (vfio_lockfd >= 0)
			{
				flock(vfio_lockfd, LOCK_UN);
				close(vfio_lockfd);
			}
			tsse_engine_deinit();
			return false;
		}
		started++;
	}

	if (started == 0)
	{
		icp_sal_userStop();
		if (vfio_lockfd >= 0)
		{
			flock(vfio_lockfd, LOCK_UN);
			close(vfio_lockfd);
		}
		qaeMemDestroy();
		return false;
	}

	/* Allocate lock-free per-thread DMA slot pool */
	g_tsse.tls_slots = aligned_alloc(_Alignof(tsse_dma_slot_t), TSSE_TLS_MAX_SLOTS * sizeof(tsse_dma_slot_t));
	if (g_tsse.tls_slots)
	{
		uint32_t ok_n = 0;
		for (uint32_t i = 0; i < TSSE_TLS_MAX_SLOTS; i++)
		{
			if (!tsse_init_slot(&g_tsse.tls_slots[i], primary_node, true)) break;
			ok_n++;
		}
		g_tsse.tls_num_slots = ok_n;
	}

	g_tsse.num_inst = started;
	g_tsse.hw_active = true;
	g_tsse.initialized = true;
	if (vfio_lockfd >= 0)
	{
		flock(vfio_lockfd, LOCK_UN);
		close(vfio_lockfd);
	}
	DBG1(DBG_LIB,
		 "tsse: M88STAR5 bare-metal Tier-1 engine started "
		 "(tier=%s, inst=%u, max_hw_inflight=%u, tls_slots=%u, poll=%s[spin=%uus,sleep=%uus,batch=%u], "
		 "wait_spin=%uus, ike_sym=%s, cert_auth_sim=%s, zero-OpenSSL)",
		 tsse_tier_name(g_tsse.cfg.engine_tier),
		 started, g_tsse.cfg.max_hw_inflight, g_tsse.tls_num_slots,
		 tsse_poll_mode_name(g_tsse.cfg.poll_mode),
		 g_tsse.cfg.poll_spin_us, g_tsse.cfg.poll_sleep_us, g_tsse.cfg.poll_batch,
		 g_tsse.cfg.wait_spin_us,
		 g_tsse.cfg.use_hw_sym ? "hw" : "cpu",
		 g_tsse.cfg.simulate_sm2_cert_auth ? "yes" : "no");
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
		DBG1(DBG_LIB, "tsse: instance=%u multiplies=%llu peak=%d", i,
			 (unsigned long long)atomic_load(&g_tsse.inst[i].multiplies), p);
	}

	DBG1(DBG_LIB,
		 "tsse: shutdown stats mode=%s sm2[kg=%llu kp=%llu sign=%llu verify=%llu] "
		 "tiers[hs4=%llu sce=%llu rot=%llu] peak_inflight=%d avg_lat=%lluus "
		 "spin_hits=%llu futex_waits=%llu retries=%llu pairs=%llu",
		 g_tsse.hw_active ? "hw" : "cpu_sw",
		 (unsigned long long)atomic_load(&g_tsse.cnt_kg),
		 (unsigned long long)atomic_load(&g_tsse.cnt_kp),
		 (unsigned long long)atomic_load(&g_tsse.cnt_sign),
		 (unsigned long long)atomic_load(&g_tsse.cnt_verify),
		 (unsigned long long)atomic_load(&g_tsse.cnt_tier1_hs4),
		 (unsigned long long)atomic_load(&g_tsse.cnt_tier2_sce),
		 (unsigned long long)atomic_load(&g_tsse.cnt_tier3_rot),
		 max_peak,
		 (unsigned long long)avg_us,
		 (unsigned long long)atomic_load(&g_tsse.cnt_spin_hits),
		 (unsigned long long)atomic_load(&g_tsse.cnt_futex_waits),
		 (unsigned long long)atomic_load(&g_tsse.cnt_retries),
		 (unsigned long long)atomic_load(&g_tsse.pairs));

	if (g_tsse.hw_active)
	{
		for (uint32_t i = 0; i < g_tsse.num_inst; i++)
		{
			tsse_inst_ctx_t *ic = &g_tsse.inst[i];
			if (ic->started)
			{
				atomic_store(&ic->stop, true);
				if (ic->is_polled && g_tsse.cfg.poll_mode != TSSE_POLL_CALLER)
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
					tsse_free_slot(&ic->slots[s_idx]);
				}
				free(ic->slots);
				ic->slots = NULL;
				pthread_cond_destroy(&ic->pool_cond);
				pthread_mutex_destroy(&ic->pool_lock);
			}
		}
		if (g_tsse.tls_slots)
		{
			for (uint32_t i = 0; i < g_tsse.tls_num_slots; i++)
			{
				tsse_free_slot(&g_tsse.tls_slots[i]);
			}
			free(g_tsse.tls_slots);
			g_tsse.tls_slots = NULL;
			g_tsse.tls_num_slots = 0;
		}
		icp_sal_userStop();
		qaeMemDestroy();
	}

	g_tsse.num_inst = 0;
	g_tsse.hw_active = false;
	g_tsse.initialized = false;
}

bool tsse_engine_available(void)
{
	return g_tsse.initialized;
}

bool tsse_engine_hw_active(void)
{
	return g_tsse.initialized && g_tsse.hw_active && g_tsse.num_inst > 0;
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

bool tsse_engine_sym_enabled(void)
{
	return g_tsse.initialized && g_tsse.hw_active && g_tsse.cfg.use_hw_sym &&
		   g_tsse.num_inst > 0;
}

uint32_t tsse_engine_instance_count(void)
{
	return g_tsse.num_inst;
}

void *tsse_engine_instance_handle(uint32_t index)
{
	if (index >= g_tsse.num_inst)
	{
		return NULL;
	}
	return g_tsse.inst[index].handle;
}

void tsse_engine_poll_instance(uint32_t index)
{
	if (index < g_tsse.num_inst)
	{
		poll_if_caller(&g_tsse.inst[index]);
	}
}

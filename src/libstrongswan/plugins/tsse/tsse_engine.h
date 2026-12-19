/*
 * Montage-Tech M88STAR5 Native Async TSSE Engine for strongSwan
 *
 * Architectural highlights (GM/T 0023-2023 Sec 7.4):
 * - Direct libtsse/libusdm async invocation — zero OpenSSL dependency.
 * - Tiered SM2 hardware engine scheduler:
 *     Tier 1 (hs4, primary): 4 high-speed SM2 engines per M88STAR5 card
 *     Tier 2 (hs4_sce, overflow): + 2 Security SoC (SCE) SM2 engines
 *     Tier 3 (all, fallback):     + 1 HROT SoC (ROT) SM2 engine
 * - Per-instance lock-isolated 64B-aligned NUMA DMA slot pools.
 * - Dedicated asym-ring poller (icp_sal_CyPollAsymRing) with runtime-tunable
 *   hybrid spin-then-sleep mode, CPU affinity pinning, and telemetry.
 */

#ifndef TSSE_ENGINE_H_
#define TSSE_ENGINE_H_

#include <stdbool.h>
#include <stdint.h>

#define TSSE_SM2_COORD_LEN 32
#define TSSE_SM2_PUB_LEN   64

typedef enum {
	TSSE_TIER_HS4     = 0, /* Tier 1 only: 4 high-speed SM2 engines (default) */
	TSSE_TIER_HS4_SCE = 1, /* Tier 1 + Tier 2 overflow: 4 HS + 2 SCE SM2 */
	TSSE_TIER_ALL     = 2, /* Tier 1 + Tier 2 + Tier 3: 4 HS + 2 SCE + 1 HROT */
} tsse_engine_tier_t;

typedef enum {
	TSSE_POLL_HYBRID = 0, /* Spin for poll_spin_us while busy, cond_wait when idle */
	TSSE_POLL_SPIN   = 1, /* Pure busy-poll while inflight > 0, cond_wait when idle */
	TSSE_POLL_SLEEP  = 2, /* Short nanosleep between polls while busy */
} tsse_poll_mode_t;

typedef struct {
	tsse_engine_tier_t engine_tier;
	tsse_poll_mode_t poll_mode;
	uint32_t max_instances;          /* 0 = all discovered HS4 VF instances */
	uint32_t dma_slots_per_inst;     /* per-instance DMA slot ring depth */
	uint32_t poll_spin_us;           /* hybrid spin window in us */
	uint32_t poll_sleep_us;          /* sleep step in us */
	uint32_t poll_batch;             /* max responses per asym ring poll */
	int32_t  numa_node;              /* -1 = auto from instance nodeAffinity */
	uint32_t sce_overflow_threshold; /* Tier 1 inflight watermark -> Tier 2 SCE */
	uint32_t rot_overflow_threshold; /* Tier 2 inflight watermark -> Tier 3 HROT */
	bool     use_hw_sm2;             /* offload SM2 ops to M88STAR5 HW */
	bool     use_hw_sym;             /* offload IKE sym/hash (default false -> CPU) */
	uint32_t sym_offload_threshold;  /* byte threshold if use_hw_sym is enabled */
	char     poller_cpuset[128];     /* optional comma-separated CPU list */
} tsse_engine_config_t;

/**
 * Initialize global M88STAR5 TSSE async engine using runtime strongswan.conf
 * parameters (charon.plugins.tsse.*).
 */
bool tsse_engine_init(void);

/**
 * Shutdown global TSSE engine and log hardware SM2 telemetry counters.
 */
void tsse_engine_deinit(void);

/**
 * Returns TRUE if at least one M88STAR5 hardware instance is active.
 */
bool tsse_engine_available(void);

/**
 * Retrieve active runtime engine configuration (read-only).
 */
const tsse_engine_config_t *tsse_engine_get_config(void);

/**
 * Hardware-accelerated SM2 Generator Multiply: (pub_x, pub_y) = [d]G.
 */
bool tsse_sm2_gen_pub(const uint8_t d[TSSE_SM2_COORD_LEN],
					  uint8_t pub_x[TSSE_SM2_COORD_LEN],
					  uint8_t pub_y[TSSE_SM2_COORD_LEN]);

/**
 * Hardware-accelerated SM2 Point Multiply: (out_x, out_y) = [d](peer_x, peer_y).
 */
bool tsse_sm2_point_mul(const uint8_t d[TSSE_SM2_COORD_LEN],
						const uint8_t peer_x[TSSE_SM2_COORD_LEN],
						const uint8_t peer_y[TSSE_SM2_COORD_LEN],
						uint8_t out_x[TSSE_SM2_COORD_LEN],
						uint8_t out_y[TSSE_SM2_COORD_LEN]);

/**
 * Hardware-accelerated SM2 Sign: (r, s) = SM2_Sign(d, k, e).
 */
bool tsse_sm2_sign(const uint8_t d[TSSE_SM2_COORD_LEN],
				   const uint8_t k[TSSE_SM2_COORD_LEN],
				   const uint8_t e[TSSE_SM2_COORD_LEN],
				   uint8_t r[TSSE_SM2_COORD_LEN],
				   uint8_t s[TSSE_SM2_COORD_LEN]);

/**
 * Hardware-accelerated SM2 Verify: verifies (r, s) on digest e under (pub_x, pub_y).
 */
bool tsse_sm2_verify(const uint8_t pub_x[TSSE_SM2_COORD_LEN],
					 const uint8_t pub_y[TSSE_SM2_COORD_LEN],
					 const uint8_t e[TSSE_SM2_COORD_LEN],
					 const uint8_t r[TSSE_SM2_COORD_LEN],
					 const uint8_t s[TSSE_SM2_COORD_LEN]);

/**
 * Retrieve cumulative M88STAR5 hardware SM2 operation counters.
 */
void tsse_engine_get_stats(uint64_t *kg, uint64_t *kp,
						   uint64_t *sign, uint64_t *verify);

#endif /* TSSE_ENGINE_H_ */

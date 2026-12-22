/*
 * Native asynchronous M88STAR5 SM2 engine. A waiting caller can poll
 * its own ring, or spin briefly then block for a dedicated poller.
 * DMA slots remain owned until their CPA callback completes.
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
	TSSE_POLL_CALLER = 3, /* Workers share polling while awaiting completion */
} tsse_poll_mode_t;

typedef struct {
	tsse_engine_tier_t engine_tier;
	tsse_poll_mode_t poll_mode;
	uint32_t max_instances;          /* 0 = all discovered HS4 VF instances */
	uint32_t max_hw_inflight;        /* Anti-HoL per-QP SM2 descriptor cap (0 = unlimited) */
	uint32_t instance_offset;        /* first local CPA handle for this process */
	uint32_t dma_slots_per_inst;     /* per-instance fallback DMA slot count */
	uint32_t poll_spin_us;           /* poller hybrid spin window in us */
	uint32_t poll_sleep_us;          /* poller sleep step in us */
	uint32_t poll_batch;             /* max responses per ring poll */
	uint32_t wait_spin_us;           /* caller atomic spin window before futex */
	int32_t  numa_node;              /* -1 = auto from instance nodeAffinity */
	uint32_t sce_overflow_threshold; /* Tier 1 inflight watermark -> Tier 2 SCE */
	uint32_t rot_overflow_threshold; /* Tier 2 inflight watermark -> Tier 3 HROT */
	bool     parallel_dh;            /* Submit responder kP and kG together */
	bool     use_hw_sm2;             /* offload SM2 ops to M88STAR5 HW */
	bool     use_hw_sym;             /* offload IKE sym/hash (default false -> CPU) */
	bool     simulate_sm2_cert_auth; /* also run SM2 Sign+Verify per handshake */
	uint32_t sym_offload_threshold;  /* byte threshold if use_hw_sym is enabled */
	char     poller_cpuset[128];     /* optional comma-separated CPU list */
} tsse_engine_config_t;

bool tsse_engine_init(void);
void tsse_engine_deinit(void);
bool tsse_engine_available(void);
bool tsse_engine_hw_active(void);
const tsse_engine_config_t *tsse_engine_get_config(void);

/* Hardware only, called after the peer public key has been received. */
bool tsse_sm2_respond(const uint8_t *d, const uint8_t *peer,
					  uint8_t *pub, uint8_t *shared);

bool tsse_sm2_gen_pub(const uint8_t d[TSSE_SM2_COORD_LEN],
					  uint8_t pub_x[TSSE_SM2_COORD_LEN],
					  uint8_t pub_y[TSSE_SM2_COORD_LEN]);

bool tsse_sm2_point_mul(const uint8_t d[TSSE_SM2_COORD_LEN],
						const uint8_t peer_x[TSSE_SM2_COORD_LEN],
						const uint8_t peer_y[TSSE_SM2_COORD_LEN],
						uint8_t out_x[TSSE_SM2_COORD_LEN],
						uint8_t out_y[TSSE_SM2_COORD_LEN]);

bool tsse_sm2_sign(const uint8_t d[TSSE_SM2_COORD_LEN],
				   const uint8_t k[TSSE_SM2_COORD_LEN],
				   const uint8_t e[TSSE_SM2_COORD_LEN],
				   uint8_t r[TSSE_SM2_COORD_LEN],
				   uint8_t s[TSSE_SM2_COORD_LEN]);

bool tsse_sm2_verify(const uint8_t pub_x[TSSE_SM2_COORD_LEN],
					 const uint8_t pub_y[TSSE_SM2_COORD_LEN],
					 const uint8_t e[TSSE_SM2_COORD_LEN],
					 const uint8_t r[TSSE_SM2_COORD_LEN],
					 const uint8_t s[TSSE_SM2_COORD_LEN]);

void tsse_engine_get_stats(uint64_t *kg, uint64_t *kp,
						   uint64_t *sign, uint64_t *verify);

bool tsse_engine_sym_enabled(void);
uint32_t tsse_engine_instance_count(void);
void *tsse_engine_instance_handle(uint32_t index);
void tsse_engine_poll_instance(uint32_t index);

#endif /* TSSE_ENGINE_H_ */

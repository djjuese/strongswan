/*
 * Montage-Tech M88STAR5 Native Async TSSE Engine for strongSwan
 * Directly invokes libtsse/libusdm async APIs with event-driven sem_wait
 * completion and dedicated background poller threads — zero OpenSSL dependency
 * and zero sched_yield() spin-wait.
 */

#ifndef TSSE_ENGINE_H_
#define TSSE_ENGINE_H_

#include <stdbool.h>
#include <stdint.h>

#define TSSE_SM2_COORD_LEN 32
#define TSSE_SM2_PUB_LEN   64

/**
 * Initialize global M88STAR5 TSSE async engine (instances, DMA slot pool, pollers).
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

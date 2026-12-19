/*
 * Hardware-accelerated SM2 Diffie-Hellman (KE_SM2) for strongSwan via M88STAR5
 */

#ifndef TSSE_SM2_DH_H_
#define TSSE_SM2_DH_H_

#include <crypto/key_exchange.h>

typedef struct tsse_sm2_dh_t tsse_sm2_dh_t;

struct tsse_sm2_dh_t {
	key_exchange_t ke;
};

/**
 * Create a new M88STAR5 hardware-offloaded SM2 key exchange instance.
 */
tsse_sm2_dh_t *tsse_sm2_dh_create(key_exchange_method_t method);

#endif /* TSSE_SM2_DH_H_ */

/*
 * Native GM/T 0004-2012 SM3 Hasher for strongSwan tsse plugin (zero OpenSSL)
 */

#ifndef TSSE_SM3_H_
#define TSSE_SM3_H_

#include <crypto/hashers/hasher.h>

typedef struct tsse_sm3_t tsse_sm3_t;

struct tsse_sm3_t {
	hasher_t hasher;
};

tsse_sm3_t *tsse_sm3_create(hash_algorithm_t algo);

#endif /* TSSE_SM3_H_ */

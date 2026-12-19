/*
 * Native GM/T 0002-2012 SM4-CBC Crypter and SM4-GCM-16 AEAD for strongSwan
 * Zero OpenSSL dependency; used for IKEv2 control-plane encryption while ESP
 * data-plane traffic is offloaded to M88STAR5 via VPP dpdk_cryptodev.
 */

#ifndef TSSE_SM4_H_
#define TSSE_SM4_H_

#include <crypto/aead.h>
#include <crypto/crypters/crypter.h>

crypter_t *tsse_sm4_cbc_create(encryption_algorithm_t algo, size_t key_size);
aead_t *tsse_sm4_gcm_create(encryption_algorithm_t algo, size_t key_size,
							size_t salt_size);

#endif /* TSSE_SM4_H_ */

/*
 * M88STAR5 hardware SM3 / SM4 helpers for the strongSwan tsse plugin.
 * Used only when plugins.tsse.use_hw_sym is enabled.
 */

#ifndef TSSE_SYM_H_
#define TSSE_SYM_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool tsse_hw_sm3(const uint8_t *data, size_t len, uint8_t out[32]);

bool tsse_hw_sm4_cbc(bool encrypt, const uint8_t key[16], const uint8_t iv[16],
					 const uint8_t *in, uint8_t *out, size_t len);

bool tsse_hw_sm4_gcm(bool encrypt, const uint8_t key[16], const uint8_t iv[12],
					 const uint8_t *aad, size_t aad_len,
					 const uint8_t *in, size_t in_len,
					 uint8_t *out, uint8_t tag[16]);

void tsse_hw_sym_get_stats(uint64_t *sm3, uint64_t *sm4, uint64_t *fallback);

#endif /* TSSE_SYM_H_ */

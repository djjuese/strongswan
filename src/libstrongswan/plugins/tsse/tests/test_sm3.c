/* Exercise the public hasher at every split, including padding boundaries. */
#include "../tsse_sm3.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void check(hasher_t *h, const char *pattern, size_t repeats, const char *hex)
{
	uint8_t data[150], digest[32];
	size_t step = strlen(pattern), len = repeats * step;
	char out[65];

	assert(len <= sizeof(data));
	for (size_t i = 0; i < len; i += step)
	{
		memcpy(data + i, pattern, step);
	}
	for (size_t split = 0; split <= len; split++)
	{
		assert(h->get_hash(h, chunk_create(data, split), NULL));
		assert(h->get_hash(h, chunk_create(data + split, len - split), digest));
		for (size_t i = 0; i < sizeof(digest); i++)
		{
			snprintf(out + 2*i, 3, "%02x", digest[i]);
		}
		assert(strcmp(out, hex) == 0);
	}
}

int main(void)
{
	tsse_sm3_t *sm3 = tsse_sm3_create(HASH_SM3);
	assert(sm3);
	hasher_t *h = &sm3->hasher;
	check(h, "abc", 1, "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0");
	check(h, "abcd", 16, "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732");
	check(h, "abc", 0, "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b");
	check(h, "abc", 19, "336a6440a88ca98039417ca05122ffdc4cf2caf129a1ff1a528d7a8993919e63");
	check(h, "abc", 50, "3d35964cba91f5e5b3a02f3d0e15e0ba5405dacb152151cda394486b908615b2");
	h->destroy(h);
	puts("PASS: SM3 one-shot, segmented input, padding and automatic reset");
	return 0;
}

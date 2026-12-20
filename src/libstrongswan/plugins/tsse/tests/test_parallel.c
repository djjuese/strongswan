/* Device-free scheduling test. CPA stubs only copy sentinels, no crypto. */
#include "../tsse_engine.c"
#include "../tsse_sm2_dh.c"
#include <assert.h>

enum { NORMAL, RETRY, FAIL_KG, BAD_KP, REVERSE };
static __thread int mode;
static __thread tsse_dma_slot_t *pending;
static __thread CpaInstanceHandle kp_handle;
static __thread CpaCyEcPointMultiplyCbFunc complete;
static tsse_dma_slot_t *poll_slot;

CpaStatus icp_sal_CyPollInstance(CpaInstanceHandle handle, Cpa32U quota)
{
	assert(poll_slot && handle == &g_tsse.inst[0]);
	assert(atomic_load(&g_tsse.inst[0].polling));
	tsse_slot_signal(poll_slot, CPA_STATUS_SUCCESS, CPA_TRUE);
	poll_slot = NULL;
	return CPA_STATUS_SUCCESS;
}

CpaStatus cpaCyEcsm2PointMultiply(CpaInstanceHandle h, CpaCyEcPointMultiplyCbFunc cb,
	void *tag, const CpaCyEcsm2PointMultiplyOpData *op, CpaBoolean *pass,
	CpaFlatBuffer *x, CpaFlatBuffer *y)
{
	assert(!pending && op->k.dataLenInBytes == 32);
	if (mode == RETRY)
	{
		mode = REVERSE;
		return CPA_STATUS_RETRY;
	}
	memcpy(x->pData, op->x.pData, 32);
	memcpy(y->pData, op->y.pData, 32);
	if (mode == NORMAL)
	{
		cb(tag, CPA_STATUS_SUCCESS, (void*)op, CPA_TRUE, x, y);
	}
	else
	{
		pending = tag;
		kp_handle = h;
		complete = cb;
	}
	return CPA_STATUS_SUCCESS;
}

CpaStatus cpaCyEcsm2GeneratorMultiply(CpaInstanceHandle h, CpaCyEcPointMultiplyCbFunc cb,
	void *tag, const CpaCyEcsm2GeneratorMultiplyOpData *op, CpaBoolean *pass,
	CpaFlatBuffer *x, CpaFlatBuffer *y)
{
	if (mode != NORMAL)
	{
		assert(pending && tag != pending && (g_tsse.num_inst == 1 || h != kp_handle));
	}
	if (mode != FAIL_KG)
	{
		memcpy(x->pData, op->k.pData, 32);
		memset(y->pData, 42, 32);
		cb(tag, CPA_STATUS_SUCCESS, (void*)op, CPA_TRUE, x, y);
	}
	if (pending)
	{
		complete(pending, CPA_STATUS_SUCCESS, NULL, mode != BAD_KP, NULL, NULL);
		pending = NULL;
	}
	return mode == FAIL_KG ? CPA_STATUS_FAIL : CPA_STATUS_SUCCESS;
}

static void *exercise(void *arg)
{
	uint8_t d[32] = { (uintptr_t)arg + 1 }, peer[64] = { 91 };
	uint8_t pub[64], shared[32];
	for (int i = 0; i < 2000; i++)
	{
		mode = i % 5;
		bool success = mode != FAIL_KG && mode != BAD_KP;
		assert(tsse_sm2_respond(d, peer, pub, shared) == success);
		assert(!pending);
		if (success)
		{
			assert(!memcmp(pub, d, 32) && pub[32] == 42);
			assert(!memcmp(shared, peer, 32));
		}
	}
	return NULL;
}

static void *late(void *arg)
{
	tsse_dma_slot_t *s = arg;
	while (atomic_load(&s->state) != SLOT_SLEEPING) tsse_cpu_relax();
	tsse_slot_signal(s, CPA_STATUS_SUCCESS, CPA_TRUE);
	return NULL;
}

int main(void)
{
	enum { THREADS = 8, SLOTS = 2 * THREADS };
	pthread_t threads[THREADS];
	static tsse_dma_slot_t slots[4][SLOTS];
	static uint8_t dma[4][SLOTS][TSSE_SLOT_DMA_BYTES];
	uint8_t scalar[32] = {0};
	assert(!valid_scalar(scalar));
	scalar[31] = 2;
	assert(valid_scalar(scalar));
	scalar[0] = 0x80;
	assert(valid_scalar(scalar));
	memset(scalar, 0xff, sizeof(scalar));
	assert(!valid_scalar(scalar));
	g_tsse.hw_active = g_tsse.initialized = g_tsse.cfg.parallel_dh = true;
	g_tsse.num_inst = 4;
	for (int i = 0; i < 4; i++)
	{
		tsse_inst_ctx_t *ic = &g_tsse.inst[i];
		ic->handle = ic;
		ic->slots = slots[i];
		pthread_mutex_init(&ic->pool_lock, NULL);
		pthread_cond_init(&ic->pool_cond, NULL);
		for (int j = 0; j < SLOTS; j++)
		{
			tsse_dma_slot_t *s = &slots[i][j];
			s->dma_base = s->buf_a = dma[i][j];
			s->buf_b = s->buf_a + 32;
			s->buf_c = s->buf_a + 64;
			s->buf_d = s->buf_a + 96;
			s->buf_e = s->buf_a + 128;
			s->next_free = j + 1 == SLOTS ? -1 : j + 1;
			assert(!sem_init(&s->done, 0, 0));
		}
	}
	for (uintptr_t i = 0; i < THREADS; i++)
		assert(!pthread_create(&threads[i], NULL, exercise, (void*)i));
	for (int i = 0; i < THREADS; i++) pthread_join(threads[i], NULL);
	assert(atomic_load(&g_tsse.pairs) == 9600);
	assert(atomic_load(&g_tsse.cnt_retries) == 3200);

	/* Verify actual responder dispatch, cached secret and peer replacement. */
	private_tsse_sm2_dh_t dh = { .priv = { 9 } };
	uint8_t peer[64] = { 17 };
	chunk_t pub, secret;
	mode = REVERSE;
	assert(set_public_key(&dh, chunk_from_thing(peer)));
	assert(get_public_key(&dh, &pub) && pub.ptr[0] == 9);
	assert(get_shared_secret(&dh, &secret) && secret.ptr[0] == 17);
	chunk_free(&pub);
	chunk_clear(&secret);
	assert(atomic_load(&g_tsse.pairs) == 9601);
	mode = NORMAL;
	peer[0]++;
	assert(set_public_key(&dh, chunk_from_thing(peer)));
	assert(get_shared_secret(&dh, &secret) && secret.ptr[0] == 18);
	chunk_clear(&secret);

	g_tsse.num_inst = 1;
	mode = REVERSE;
	assert(tsse_sm2_respond(dh.priv, peer, dh.pub, dh.shared));
	assert(atomic_load(&g_tsse.pairs) == 9602);
	/* With only one free slot, the generator must be submitted serially. */
	mode = NORMAL;
	int head = g_tsse.inst[0].free_head;
	int rest = slots[0][head].next_free;
	slots[0][head].next_free = -1;
	assert(tsse_sm2_respond(dh.priv, peer, dh.pub, dh.shared));
	assert(atomic_load(&g_tsse.pairs) == 9602);
	slots[0][head].next_free = rest;
	tsse_dma_slot_t *s = &slots[0][0];
	tsse_slot_prepare(s);
	assert(!pthread_create(&threads[0], NULL, late, s));
	assert(tsse_slot_wait(&g_tsse.inst[0], s));
	pthread_join(threads[0], NULL);
	g_tsse.cfg.poll_mode = TSSE_POLL_CALLER;
	g_tsse.inst[0].is_polled = true;
	tsse_slot_prepare(s);
	poll_slot = s;
	assert(tsse_slot_wait(&g_tsse.inst[0], s));
	assert(!poll_slot && !atomic_load(&g_tsse.inst[0].polling));
	for (int i = 0; i < 4; i++)
	{
		assert(!atomic_load(&g_tsse.inst[i].inflight));
		assert(atomic_load(&g_tsse.inst[i].multiplies) > 0);
		int count = 0;
		for (int j = g_tsse.inst[i].free_head; j != -1; j = slots[i][j].next_free)
		{
			assert(++count <= SLOTS);
			for (size_t k = 0; k < TSSE_SLOT_DMA_BYTES; k++) assert(!dma[i][j][k]);
			sem_destroy(&slots[i][j].done);
		}
		assert(count == SLOTS);
	}
	puts("PASS: 16000 mock requests, cache, fallback, wakeup, DMA cleanup");
}

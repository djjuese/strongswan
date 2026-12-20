/* Standalone TSSE responder timing. Excludes IKE, networking and VPP. */
#include "tsse_engine.h"
#include <library.h>
#include <pthread.h>
#include <sys/random.h>
#include <time.h>

static pthread_barrier_t gate;
static unsigned int iterations;
static uint8_t peer[64];

typedef struct {
	unsigned int completed;
	uint8_t pub[64], shared[32];
} worker_t;

static void *run(void *arg)
{
	worker_t *w = arg;
	uint8_t d[32];

	pthread_barrier_wait(&gate);
	while (w->completed < iterations)
	{
		if (getrandom(d, sizeof(d), 0) != sizeof(d) ||
			!tsse_sm2_respond(d, peer, w->pub, w->shared))
		{
			break;
		}
		w->completed++;
	}
	memwipe(d, sizeof(d));
	return NULL;
}

static double now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec * 1e-9;
}

int main(int argc, char **argv)
{
	pthread_t tid[64];
	worker_t workers[64] = {0};
	uint8_t d[32], x[32], y[32];
	int threads, instances, spin;
	unsigned int completed = 0;
	bool ok = TRUE;

	if (argc != 5 || (threads = atoi(argv[1])) < 1 || threads > 64 ||
		(iterations = atoi(argv[2])) < 1 || iterations > 1000000 ||
		(instances = atoi(argv[3])) < 1 || instances > 4 ||
		(spin = atoi(argv[4])) < 0 || spin > 2000)
	{
		fprintf(stderr, "usage: %s workers iterations_per_worker instances wait_spin_us\n", argv[0]);
		return 2;
	}
	if (!library_init(NULL, "bench"))
	{
		return 1;
	}
	lib->settings->set_int(lib->settings, "bench.plugins.tsse.max_instances", instances);
	lib->settings->set_int(lib->settings, "bench.plugins.tsse.wait_spin_us", spin);
	lib->settings->set_str(lib->settings, "bench.plugins.tsse.poller_cpuset", "6,7,8,9");
	if (!tsse_engine_init() || !tsse_engine_hw_active() ||
		getrandom(d, sizeof(d), 0) != sizeof(d) ||
		!tsse_sm2_gen_pub(d, peer, peer + 32) ||
		pthread_barrier_init(&gate, NULL, threads + 1))
	{
		return 1;
	}
	for (int i = 0; i < threads; i++)
	{
		if (pthread_create(&tid[i], NULL, run, &workers[i]))
		{
			return 1;
		}
	}
	double start = now();
	pthread_barrier_wait(&gate);
	for (int i = 0; i < threads; i++)
	{
		pthread_join(tid[i], NULL);
	}
	double elapsed = now() - start;
	pthread_barrier_destroy(&gate);
	for (int i = 0; i < threads; i++)
	{
		worker_t *w = &workers[i];
		completed += w->completed;
		ok &= w->completed == iterations &&
			  tsse_sm2_point_mul(d, w->pub, w->pub + 32, x, y) &&
			  memeq_const(w->shared, x, sizeof(x));
	}
	printf("workers=%d instances_limit=%d spin_us=%d pairs=%u seconds=%.6f "
		   "checked=%d pairs_per_second=%.1f\n", threads, instances, spin,
		   completed, elapsed, ok, ok ? completed / elapsed : 0.0);
	memwipe(d, sizeof(d));
	memwipe(x, sizeof(x));
	memwipe(y, sizeof(y));
	memwipe(workers, sizeof(workers));
	tsse_engine_deinit();
	library_deinit();
	return ok ? 0 : 1;
}

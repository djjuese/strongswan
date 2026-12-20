/*
 * Userspace socket backend for VPP ike-ring shared memory queues.
 */
#define _GNU_SOURCE
#include "socket_ike_ring_socket.h"

#include <daemon.h>
#include <threading/thread.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sched.h>
#include <time.h>
#include <pthread.h>

#include "../../../../../vpp/src/plugins/ike_ring/ike_ring_shm.h"

typedef struct private_socket_ike_ring_socket_t private_socket_ike_ring_socket_t;

struct private_socket_ike_ring_socket_t {
	socket_ike_ring_socket_t public;
	int fd;
	ike_ring_shm_t *shm;
	int qid;
	uint32_t local_ip;
	uint16_t port;
	uint32_t rx_spins;
};

static int
queue_for_ip(ike_ring_shm_t *shm, uint32_t ip)
{
	uint32_t i;
	for (i = 0; i < shm->n_queues; i++)
	{
		if (shm->q[i].local_ip == ip)
		{
			return (int)i;
		}
	}
	return -1;
}

METHOD(socket_t, receiver, status_t,
	private_socket_ike_ring_socket_t *this, packet_t **out)
{
	uint8_t buf[IKE_RING_MAX_PKT];
	uint32_t src_ip, dst_ip, len, w, spins = 0;
	uint16_t src_port, dst_port;
	packet_t *pkt;
	host_t *src, *dst;
	bool old;

	old = thread_cancelability(TRUE);
	while (TRUE)
	{
		for (w = 0; w < this->shm->n_workers; w++)
		{
			if (ike_ring_dequeue(&this->shm->q[this->qid].rx[w],
					&src_ip, &dst_ip, &src_port, &dst_port, buf, &len) == 0)
			{
				thread_cancelability(old);
				src = host_create_from_chunk(AF_INET, chunk_from_thing(src_ip), src_port);
				dst = host_create_from_chunk(AF_INET, chunk_from_thing(dst_ip), dst_port);
				pkt = packet_create();
				pkt->set_source(pkt, src);
				pkt->set_destination(pkt, dst);
				pkt->set_data(pkt, chunk_clone(chunk_create(buf, len)));
				*out = pkt;
				return SUCCESS;
			}
		}
		if (++spins < this->rx_spins)
		{
			__builtin_ia32_pause();
		}
		else
		{
			/* Yield the shard CPU set so IKE workers can run SM2 waits. */
			struct timespec ts = { .tv_sec = 0, .tv_nsec = 8000 };
			nanosleep(&ts, NULL);
			spins = 0;
		}
		/* nanosleep is already a cancellation point. */
		if (!this->shm->enabled)
		{
			thread_cancelability(old);
			return FAILED;
		}
	}
}

METHOD(socket_t, sender, status_t,
	private_socket_ike_ring_socket_t *this, packet_t *packet)
{
	host_t *src, *dst;
	chunk_t data;
	chunk_t saddr, daddr;
	uint32_t src_ip, dst_ip;
	int tries;

	src = packet->get_source(packet);
	dst = packet->get_destination(packet);
	data = packet->get_data(packet);
	saddr = src->get_address(src);
	daddr = dst->get_address(dst);
	if (saddr.len != 4 || daddr.len != 4)
	{
		return FAILED;
	}
	memcpy(&src_ip, saddr.ptr, 4);
	memcpy(&dst_ip, daddr.ptr, 4);
	if (src_ip == 0)
	{
		src_ip = this->local_ip;
	}
	for (tries = 0; tries < 100000; tries++)
	{
		if (ike_ring_enqueue(&this->shm->q[this->qid].tx, src_ip, dst_ip,
				src->get_port(src) ? src->get_port(src) : this->port,
				dst->get_port(dst), data.ptr, data.len) == 0)
		{
			return SUCCESS;
		}
		__builtin_ia32_pause();
	}
	return FAILED;
}

METHOD(socket_t, get_port, uint16_t,
	private_socket_ike_ring_socket_t *this, bool nat_t)
{
	return nat_t ? 4500 : this->port;
}

METHOD(socket_t, supported_families, socket_family_t,
	private_socket_ike_ring_socket_t *this)
{
	return SOCKET_FAMILY_IPV4;
}

METHOD(socket_t, destroy, void,
	private_socket_ike_ring_socket_t *this)
{
	if (this->shm)
	{
		munmap(this->shm, sizeof(*this->shm));
	}
	if (this->fd >= 0)
	{
		close(this->fd);
	}
	free(this);
}

socket_ike_ring_socket_t *socket_ike_ring_socket_create()
{
	private_socket_ike_ring_socket_t *this;
	char *bind_addr;
	int i;

	INIT(this,
		.public = {
			.socket = {
				.send = _sender,
				.receive = _receiver,
				.get_port = _get_port,
				.supported_families = _supported_families,
				.destroy = _destroy,
			},
		},
		.fd = -1,
		.qid = -1,
		.port = lib->settings->get_int(lib->settings, "%s.port", 500, lib->ns),
	);

	int spins = lib->settings->get_int(lib->settings,
                "%s.plugins.socket-ike-ring.rx_spins", 8, lib->ns);
	this->rx_spins = max(1, min(spins, 4096));
	this->fd = shm_open(IKE_RING_SHM_NAME, O_RDWR, 0600);
	if (this->fd < 0)
	{
		DBG1(DBG_NET, "ike-ring shm_open failed");
		destroy(this);
		return NULL;
	}
	struct stat st;
	if (fstat(this->fd, &st) || !S_ISREG(st.st_mode) ||
		st.st_size != sizeof(*this->shm) || st.st_uid != geteuid() ||
		(st.st_mode & 0077))
	{
		DBG1(DBG_NET, "invalid ike-ring size or permissions");
		_destroy(this);
		return NULL;
	}
	this->shm = mmap(NULL, sizeof(*this->shm), PROT_READ | PROT_WRITE,
					 MAP_SHARED, this->fd, 0);
	if (this->shm == MAP_FAILED)
	{
		DBG1(DBG_NET, "ike-ring mmap failed");
		this->shm = NULL;
		destroy(this);
		return NULL;
	}
	if (this->shm->magic != IKE_RING_MAGIC ||
		this->shm->version != IKE_RING_VERSION ||
		!this->shm->n_workers || this->shm->n_workers > IKE_RING_MAX_WORKERS ||
		!this->shm->n_queues || this->shm->n_queues > IKE_RING_MAX_QUEUES)
	{
		DBG1(DBG_NET, "ike-ring shm ABI mismatch");
		destroy(this);
		return NULL;
	}

	bind_addr = lib->settings->get_str(lib->settings,
					"%s.plugins.socket-ike-ring.bind_addr", NULL, lib->ns);
	if (bind_addr)
	{
		this->local_ip = inet_addr(bind_addr);
		this->qid = queue_for_ip(this->shm, this->local_ip);
	}
	if (this->qid < 0 && !bind_addr)
	{
		for (i = 0; i < (int)this->shm->n_queues; i++)
		{
			if (this->shm->q[i].local_ip)
			{
				this->qid = i;
				this->local_ip = this->shm->q[i].local_ip;
				break;
			}
		}
	}
	if (this->qid < 0)
	{
		DBG1(DBG_NET, "ike-ring no queue for bind_addr %s",
			 bind_addr ? bind_addr : "(none)");
		destroy(this);
		return NULL;
	}
	/* Drop packets left by a previous run or the pps microbenchmark. */
	{
		uint8_t buf[IKE_RING_MAX_PKT];
		uint32_t src_ip, dst_ip, len, w;
		uint16_t src_port, dst_port;
		for (w = 0; w < this->shm->n_workers; w++)
		{
			while (ike_ring_dequeue(&this->shm->q[this->qid].rx[w],
					&src_ip, &dst_ip, &src_port, &dst_port, buf, &len) == 0)
			{
			}
		}
	}
	DBG1(DBG_NET, "ike-ring socket queue %d bind %s", this->qid,
	     bind_addr ? bind_addr : "(none)");
	return &this->public;
}

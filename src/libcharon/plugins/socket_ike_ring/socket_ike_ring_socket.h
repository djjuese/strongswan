/*
 * Socket plugin that exchanges IKE packets over VPP ike-ring shared memory.
 */
#ifndef SOCKET_IKE_RING_SOCKET_H_
#define SOCKET_IKE_RING_SOCKET_H_

typedef struct socket_ike_ring_socket_t socket_ike_ring_socket_t;

#include <network/socket.h>

struct socket_ike_ring_socket_t {
	socket_t socket;
};

socket_ike_ring_socket_t *socket_ike_ring_socket_create();

#endif

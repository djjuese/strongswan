/*
 * strongSwan socket plugin using VPP ike-ring shared memory.
 */
#include "socket_ike_ring_plugin.h"
#include "socket_ike_ring_socket.h"

typedef struct private_socket_ike_ring_plugin_t private_socket_ike_ring_plugin_t;

struct private_socket_ike_ring_plugin_t {
	socket_ike_ring_plugin_t public;
};

METHOD(plugin_t, get_name, char*,
	private_socket_ike_ring_plugin_t *this)
{
	return "socket-ike-ring";
}

METHOD(plugin_t, get_features, int,
	private_socket_ike_ring_plugin_t *this, plugin_feature_t *features[])
{
	static plugin_feature_t f[] = {
		PLUGIN_CALLBACK(socket_register, socket_ike_ring_socket_create),
			PLUGIN_PROVIDE(CUSTOM, "socket"),
				PLUGIN_SDEPEND(CUSTOM, "kernel-ipsec"),
	};
	*features = f;
	return countof(f);
}

METHOD(plugin_t, destroy, void,
	private_socket_ike_ring_plugin_t *this)
{
	free(this);
}

PLUGIN_DEFINE(socket_ike_ring)
{
	private_socket_ike_ring_plugin_t *this;

	INIT(this,
		.public = {
			.plugin = {
				.get_name = _get_name,
				.get_features = _get_features,
				.destroy = _destroy,
			},
		},
	);
	return &this->public.plugin;
}

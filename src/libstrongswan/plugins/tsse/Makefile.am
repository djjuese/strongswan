AM_CPPFLAGS = \
	-I$(top_srcdir)/src/libstrongswan \
	-I/usr/local/include/tsse

AM_CFLAGS = \
	$(PLUGIN_CFLAGS)

if MONOLITHIC
noinst_LTLIBRARIES = libstrongswan-tsse.la
else
plugin_LTLIBRARIES = libstrongswan-tsse.la
endif

libstrongswan_tsse_la_SOURCES = \
	tsse_engine.h tsse_engine.c \
	tsse_sm2_sw.h tsse_sm2_sw.c \
	tsse_sm2_dh.h tsse_sm2_dh.c \
	tsse_sm3.h tsse_sm3.c \
	tsse_sm4.h tsse_sm4.c \
	tsse_sym.h tsse_sym.c \
	tsse_plugin.h tsse_plugin.c

libstrongswan_tsse_la_LDFLAGS = -module -avoid-version -L/usr/local/lib -Wl,-rpath,/usr/local/lib
libstrongswan_tsse_la_LIBADD = -ltsse -lusdm -lpthread

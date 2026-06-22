#ifndef __PS_MALLOC_H__
#define __PS_MALLOC_H__

#include <stdio.h>
#include <rte_malloc.h>
#include <rte_mempool.h>
#include <rte_mbuf.h>

#include "ps_config.h"

void ps_pktmbuf_free(struct rte_mbuf* m, const char* file, int line);
struct rte_mbuf* ps_pktmbuf_alloc(struct rte_mempool* pool, const char* file, int line);

#define PS_PKTMBUF_ALLOC(pool) ps_pktmbuf_alloc(pool, __FILE__, __LINE__)
#define PS_PKTMBUF_FREE(m)     ps_pktmbuf_free(m, __FILE__, __LINE__)

#endif
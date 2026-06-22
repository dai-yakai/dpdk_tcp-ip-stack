#include "ps_malloc.h"

struct rte_mbuf* ps_pktmbuf_alloc(struct rte_mempool* pool, const char* file, int line){
#if !MALLOC_DEBUG
    (void)file;
    (void)line;
#endif
    
    struct rte_mbuf* m = rte_pktmbuf_alloc(pool);

#if MALLOC_DEBUG
    if (m) {
        printf("[MBUF_ALLOC] %p at %s:%d\n",
            m, file, line);
    } else {
        printf("[MBUF_ALLOC_FAIL] at %s:%d avail=%u in_use=%u\n",
            file, line,
            rte_mempool_avail_count(pool),
            rte_mempool_in_use_count(pool));
    }
#endif

    return m;
}

void ps_pktmbuf_free(struct rte_mbuf* m, const char* file, int line){
#if !MALLOC_DEBUG
    (void)file;
    (void)line;
#endif

    if (m) {
#if MALLOC_DEBUG
        printf("[MBUF_FREE] %p at %s:%d\n", m, file, line);
#endif
        rte_pktmbuf_free(m);
    }
}
#include "ps_pkt.h"



static t_ps_pkt* ps_alloc_pkt_from_pkt_pool(t_ps_pkt_pool* pool){
    if (pool->available == 0)   return NULL;
    
    t_ps_pkt* pkt = pool->free_head;

    pkt->magic = PS_PKT_USED;
    pkt->ref = 1;

    pthread_spin_lock(&pool->spinlock);
    pool->free_head = pkt->next;
    pool->available--;
    pthread_spin_unlock(&pool->spinlock);

    pkt->next = NULL;
    pkt->prev = NULL;
    
    return pkt;
}

static void ps_free_pkt_to_pkt_pool(t_ps_pkt_pool* pool, t_ps_pkt* pkt){
    if (pkt->magic != PS_PKT_USED)  return;
    

    pkt->next = pool->free_head;

    pkt->magic = PS_PKT_FREE;
    if (pkt->mbuf != NULL){
        PS_PKTMBUF_FREE(pkt->mbuf);
    }
    pkt->mbuf = NULL;
    pkt->prev = NULL;
    pkt->ref = 0;

    pthread_spin_lock(&pool->spinlock);
    pool->free_head = pkt;
    pool->available++;
    pthread_spin_unlock(&pool->spinlock);
}

t_ps_pkt_pool* ps_create_pkt_pool(const char* pkt_pool_name, size_t size){
    t_ps_pkt_pool* pool = rte_malloc(pkt_pool_name, sizeof(t_ps_pkt_pool), 0);
    memset(pool, 0, sizeof(t_ps_pkt_pool));

    if (pthread_spin_init(&pool->spinlock, PTHREAD_PROCESS_PRIVATE) != 0) {
        return NULL;
    }
    pool->capacity = size;
    pool->available = size;
    
    pool->items = rte_malloc("items", sizeof(t_ps_pkt) * size, 0);
    memset(pool->items, 0, sizeof(t_ps_pkt) * size);
    int i = 0;
    for (i = 0; i < size - 1; i++){
        t_ps_pkt* pkt = &(pool->items[i]);
        pkt->magic = PS_PKT_FREE;
        pkt->prev = NULL;
        pkt->ref = 0;
        pkt->next = &(pool->items[i+1]);
    }
    t_ps_pkt* pkt = &(pool->items[size]);
    pkt->magic = PS_PKT_FREE;
    pkt->ref = 0;
    pkt->next = NULL;

    pool->free_head = &(pool->items[0]);

    return pool;
}


int ps_destroy_pkt_pool(t_ps_pkt_pool* pool){
    rte_free(pool->items);
    rte_free(pool);

    return 0;
}


t_ps_pkt* ps_alloc_pkt(){
    return ps_alloc_pkt_from_pkt_pool(global_pkt_pool);
}

void ps_free_pkt(t_ps_pkt* pkt){
    ps_free_pkt_to_pkt_pool(global_pkt_pool, pkt);
}

t_ps_buffer* ps_create_buffer(const char* buffer_name){
    t_ps_buffer* buffer = rte_malloc(buffer_name, sizeof(t_ps_buffer), 0);
    memset(buffer, 0, sizeof(t_ps_buffer));
    buffer->head = NULL;
    buffer->tail = NULL;
    
    return buffer; 
}

int ps_free_buffer(t_ps_buffer* buffer){
    t_ps_pkt* pkt = buffer->head;
    t_ps_pkt* next;
    while(pkt){
        next = pkt->next;
        ps_free_pkt(pkt);
        pkt = next;
    }

    rte_free(buffer);

    return 0;
}


int ps_insert_buffer(t_ps_buffer* buffer, t_ps_pkt* pkt){
    if (buffer->head == NULL){
        buffer->head = pkt;
        buffer->tail = pkt;
        pkt->prev = NULL;
        pkt->next = NULL;
    }
    buffer->tail->next = pkt;
    pkt->prev = buffer->tail;
    pkt->next = NULL;
    buffer->tail = pkt;

    return 0;
}

t_ps_pkt* ps_pop_buffer(t_ps_buffer* buffer){
    t_ps_pkt* pkt = buffer->head;
    if (pkt == NULL)    return pkt;

    buffer->head = pkt->next;
    if (buffer->head)
        buffer->head->prev = NULL;
    else
        buffer->tail = NULL;

    return pkt;
}


#ifndef __PS_PKT_H__
#define __PS_PKT_H__

#include <pthread.h>
#include <rte_mbuf.h>
#include <rte_malloc.h>

#include "ps_malloc.h"

#define PS_PKT_USED     0x504B5455u  
#define PS_PKT_FREE     0x504B5446u  


typedef struct s_ps_pkt{
    void* mbuf;

    int ref;

    struct s_ps_pkt* prev;
    struct s_ps_pkt* next;

    uint32_t magic;
}t_ps_pkt;


typedef struct s_ps_buffer{
    t_ps_pkt* head;
    t_ps_pkt* tail;
}t_ps_buffer;

typedef struct s_ps_pkt_pool{
    t_ps_pkt* items;
    t_ps_pkt* free_head;

    size_t capacity;
    size_t available;

    pthread_spinlock_t spinlock;
} t_ps_pkt_pool;


t_ps_pkt* ps_alloc_pkt();
void ps_free_pkt(t_ps_pkt* pkt);

t_ps_buffer* ps_create_buffer(const char* buffer_name);
int ps_free_buffer(t_ps_buffer* buffer);
int ps_insert_buffer(t_ps_buffer* buffer, t_ps_pkt* pkt);
t_ps_pkt* ps_pop_buffer(t_ps_buffer* buffer);

t_ps_pkt_pool* ps_create_pkt_pool(const char* pkt_pool_name, size_t size);
int ps_destroy_pkt_pool(t_ps_pkt_pool* pool);
static t_ps_pkt* ps_alloc_pkt_from_pkt_pool(t_ps_pkt_pool* pool);
static void ps_free_pkt_to_pkt_pool(t_ps_pkt_pool* pool, t_ps_pkt* pkt);

extern t_ps_pkt_pool* global_pkt_pool;

#endif
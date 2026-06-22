#ifndef __PS_RINGBUFFER_H__
#define __PS_RINGBUFFER_H__

#include <stdio.h>
#include <rte_malloc.h>
#include <string.h>

typedef struct s_ps_inout_ringbuffer{
    struct rte_ring* in_ring;
    struct rte_ring* out_ring;
}t_ps_inout_ringbuffer;

struct s_ps_inout_ringbuffer* ps_get_inout_ringbuffer(void);

#endif
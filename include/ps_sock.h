#ifndef __PS_SOCK_H__
#define __PS_SOCK_H__

#include <stdlib.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_ip.h>
#include <rte_udp.h>
#include <rte_ethdev.h>
#include <rte_malloc.h>

#include "ps_tcp.h"

#define PS_MAX_FDS 65536

typedef struct s_ps_inet_sock{
    int fd;

    // five turple
    uint32_t sip;
    uint16_t sport;
    uint8_t proto;
    uint32_t dip;
    uint16_t dport;

    uint8_t localmac[RTE_ETHER_ADDR_LEN];

    struct s_ps_inet_sock* next;
    struct s_ps_inet_sock* prev;

    struct rte_ring* send_buffer;
    struct rte_ring* recv_buffer;

    pthread_cond_t cond;
    pthread_mutex_t mutex;

}t_ps_inet_sock;

typedef struct s_ps_inet_tcp_sock{
    t_ps_inet_sock ps_sk;

    uint32_t send_seq_num;  // seqnum
    uint32_t recv_ack_num;  // acknum

    PS_TCP_STATUS status;
};

typedef struct s_ps_inet_udp_sock{
    t_ps_inet_sock ps_sk;
};


/*****
 * 
 * use bitmap to store fd
 * look up free fd
 * 
 */
#define PS_BITS_PER_WORD  64
#define PS_FD_WORDS \
    ((PS_MAX_FDS + PS_BITS_PER_WORD - 1) / PS_BITS_PER_WORD)

static uint64_t g_fd_bitmap[PS_FD_WORDS];
static unsigned int g_next_fd = 3;

static pthread_mutex_t g_fd_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t g_fd_once = PTHREAD_ONCE_INIT;

// tool functions for fd-bitmap
static inline void ps_fd_set(unsigned int fd)
{
    g_fd_bitmap[fd / PS_BITS_PER_WORD] |=
        UINT64_C(1) << (fd % PS_BITS_PER_WORD);
}

static inline void ps_fd_clear(unsigned int fd)
{
    g_fd_bitmap[fd / PS_BITS_PER_WORD] &=
        ~(UINT64_C(1) << (fd % PS_BITS_PER_WORD));
}

static inline int ps_fd_is_set(unsigned int fd)
{
    return !!(g_fd_bitmap[fd / PS_BITS_PER_WORD] &
              (UINT64_C(1) << (fd % PS_BITS_PER_WORD)));
}

static void ps_fd_bitmap_init_once(void)
{
    ps_fd_set(0);
    ps_fd_set(1);
    ps_fd_set(2);
}

static int ps_find_next_zero_fd(unsigned int start,
                                unsigned int end)
{
    unsigned int word_index;
    unsigned int bit_offset;
    unsigned int fd;
    uint64_t available;

    if (start >= end)
        return -1;

    word_index = start / PS_BITS_PER_WORD;
    bit_offset = start % PS_BITS_PER_WORD;

    available = ~g_fd_bitmap[word_index];
    available &= UINT64_MAX << bit_offset;

    while (1) {
        if (available != 0) {
            fd = word_index * PS_BITS_PER_WORD
               + (unsigned int)__builtin_ctzll(available);

            if (fd < end)
                return (int)fd;

            return -1;
        }

        word_index++;

        if (word_index * PS_BITS_PER_WORD >= end)
            return -1;

        available = ~g_fd_bitmap[word_index];
    }
}
#endif
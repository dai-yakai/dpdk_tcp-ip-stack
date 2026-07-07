#ifndef __PS_TCP_H__
#define __PS_TCP_H__

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_ip.h>
#include <rte_udp.h>
#include <rte_ethdev.h>
#include <rte_ring.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <rte_malloc.h>
#include <rte_errno.h>
#include <rte_timer.h>

#include "ps_link.h"
#include "ps_ringbuffer.h"
#include "ps_malloc.h"
#include "ps_arp.h"
#include "ps_epoll.h"

#define PS_TCP_OPTION       10
#define PS_TCP_RING_SIZE    1024
#define PS_TCP_MAX_SEQ      4294967296    // 2^32
#define PS_TCP_INIT_WINDOW  14600
#define PS_TCP_SEND_BUFFER_NAME_LEN     32


typedef enum E_PS_TCP_STATUS{
    PS_STATUS_CLOSED = 0,
    PS_STATUS_LISTEN,
    PS_STATUS_SYN_RCVD,
    PS_STATUS_SYN_SENT,
    PS_STATUS_ESTABLISHED,
    PS_STATUS_CLOSING,
    PS_STATUS_CLOSE_WAIT,
    PS_STATUS_LAST_ACK,
    PS_STATUS_FIN_WAIT1,
    PS_STATUS_FIN_WAIT2,
    PS_STATUS_TIME_WAIT
} PS_TCP_STATUS;

typedef struct s_ps_tcp_ctl_block{
    int fd;

    // five turple
    uint32_t dip;
    uint16_t dport;
    uint8_t proto;

    uint8_t localmac[RTE_ETHER_ADDR_LEN];

    uint32_t sip;
    uint16_t sport;
    

    uint32_t send_seq_num;  // seqnum
    uint32_t recv_ack_num;  // acknum

    struct rte_ring* send_buffer;
    struct rte_ring* recv_buffer;

    PS_TCP_STATUS status;

    struct s_ps_tcp_ctl_block* next;
    struct s_ps_tcp_ctl_block* prev;

    pthread_mutex_t mutex;
    pthread_cond_t cond;

    uint32_t pending_events;

    uint8_t is_bind_address;

    struct rte_timer time_wait_timer;
} t_ps_tcp_ctl_block;

typedef struct s_ps_tcp_ctl_block_link{
    t_ps_tcp_ctl_block* head;
    t_ps_tcp_ctl_block* tail;
} t_ps_tcp_ctl_block_link;


typedef struct s_ps_tcp_epoll_set{
    struct eventpoll* head;
    struct eventpoll* tail;
} t_ps_tcp_epoll_set;

typedef struct s_ps_tcp_fragment{
    uint16_t src_port;  /**< TCP source port. */
	uint16_t dst_port;  /**< TCP destination port. */
	uint32_t sent_seq;  /**< TX data sequence number. */
	uint32_t recv_ack;  /**< RX data acknowledgement sequence number. */
	uint8_t  data_off;  /**< Data offset. */
	uint8_t  tcp_flags; /**< TCP flags */
	uint16_t rx_win;    /**< RX flow control window. */
	uint16_t cksum;     /**< TCP checksum. */
	uint16_t tcp_urp;   /**< TCP urgent pointer, if any. */

    uint16_t option_len;
    uint32_t option[PS_TCP_OPTION];

    unsigned char* data;
    int data_len;
} t_ps_tcp_fragment;

// singleton
typedef struct s_ps_tcp_table{
    uint16_t count;
    t_ps_tcp_ctl_block_link* tcp_block_link;

    t_ps_tcp_epoll_set* epoll_set;
} t_ps_tcp_table;

extern uint8_t gSrcMac[RTE_ETHER_ADDR_LEN];
extern t_ps_tcp_table* tcp_table_inst;

static inline t_ps_tcp_table*
ps_get_tcp_table_instance(void){
    if (tcp_table_inst == NULL){
        tcp_table_inst = rte_malloc("tcp_table_inst", sizeof(t_ps_tcp_table), 0);
        memset(tcp_table_inst, 0, sizeof(t_ps_tcp_table));
        tcp_table_inst->count = 0;
        tcp_table_inst->tcp_block_link = rte_malloc("tcp_block_link", sizeof(t_ps_tcp_table), 0);
        memset(tcp_table_inst->tcp_block_link, 0, sizeof(t_ps_tcp_table));

        tcp_table_inst->tcp_block_link->head = NULL;
        tcp_table_inst->tcp_block_link->head = NULL;

        tcp_table_inst->epoll_set = rte_malloc("epoll set", sizeof(t_ps_tcp_epoll_set), 0);
        tcp_table_inst->epoll_set->head = NULL;
        tcp_table_inst->epoll_set->tail = NULL;
    }

    return tcp_table_inst;
}

void ps_encode_tcp_pkt(uint8_t* msg, 
    uint32_t sip, uint8_t* smac, uint32_t dip, uint8_t* dmac,
    t_ps_tcp_fragment* fragment);

struct rte_mbuf* ps_send_tcp(struct rte_mempool* mbuf_pool,
    uint32_t sip, uint8_t* smac, uint32_t dip, uint8_t* dmac,
    t_ps_tcp_fragment* fragment);

int ps_tcp_process(void* arg);
int ps_tcp_out(struct rte_mempool* mbuf_pool);

#endif
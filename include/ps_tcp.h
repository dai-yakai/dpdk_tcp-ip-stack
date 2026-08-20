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
#include "ps_time_wheel.h"

#define PS_SEQ_LT(a, b)   ((int32_t)((a) - (b)) < 0)
#define PS_SEQ_LEQ(a, b)  ((int32_t)((a) - (b)) <= 0)
#define PS_SEQ_GT(a, b)   ((int32_t)((a) - (b)) > 0)
#define PS_SEQ_GEQ(a, b)  ((int32_t)((a) - (b)) >= 0)


#define PS_TCP_OPTION       10
#define PS_TCP_RING_SIZE    1024
#define PS_TCP_MAX_SEQ      4294967296    // 2^32
#define PS_TCP_INIT_WINDOW  14600
#define PS_TCP_SEND_BUFFER_NAME_LEN     32
#define PS_TCP_MSS 1460

#define PS_WHEEL_TICK_MS 10

// keep-alive timer
#define PS_TCP_KEEPALIVE_MAX_PROBES 12
#define PS_TCP_KEEPALIVE_INTERVAL_MS 5000       // 5s
#define PS_TCP_KEEPALIVE_IDLE_MS 10000          // 10s

// retransmit timer
#define PS_TCP_RTO_INIT_MS 1000         // 1s
#define PS_TCP_RTO_MAX_MS           60000
#define PS_TCP_RETRANSMIT_MAX       5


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

    uint32_t seq;
    uint32_t end_seq;

    unsigned char* data;
    int data_len;

    uint8_t isretransmitted;

    struct s_ps_tcp_fragment* prev;
    struct s_ps_tcp_fragment* next;
} t_ps_tcp_fragment;

typedef struct s_ps_tcp_ctl_block{
    int fd;

    // five turple
    uint32_t dip;
    uint16_t dport;
    uint8_t proto;

    uint8_t localmac[RTE_ETHER_ADDR_LEN];

    uint32_t sip;
    uint16_t sport;
    
    // old seq (for compatibility in old version)
    // TODO: delete
    uint32_t send_seq_num;  // seqnum
    uint32_t recv_ack_num;  // acknum
    // new seq 
    uint32_t snd_una;
    uint32_t snd_nxt;
    uint32_t snd_wnd;
    uint32_t rcv_nxt;
    uint32_t rcv_wnd;

    // sliding window
    // sendq: wait for sending in application layer
    t_ps_tcp_fragment* sendq_head;
    t_ps_tcp_fragment* sendq_tail;
    // recvq: has been sent but not received ACK pkt
    t_ps_tcp_fragment* recvq_head;
    t_ps_tcp_fragment* recvq_tail;

    uint32_t mss;

    uint32_t cwnd;
    uint32_t ssthresh;
    uint8_t dup_ack_count;


    struct rte_ring* send_buffer;
    struct rte_ring* recv_buffer;

    PS_TCP_STATUS status;

    struct s_ps_tcp_ctl_block* next;
    struct s_ps_tcp_ctl_block* prev;

    pthread_mutex_t mutex;
    pthread_cond_t cond;

    uint32_t pending_events;

    uint8_t is_bind_address;

    // time_wait_timer
    struct rte_timer time_wait_timer;

    // keep-alive timer
    uint8_t keep_alive_probes;
    t_ps_timer_node keep_alive_timer;

    // retransmit timer
    t_ps_timer_node retransmit_timer;
    t_ps_tcp_fragment* retransmit_fragment;

    uint32_t retransmit_seq;
    uint32_t retransmit_end_seq;

    uint32_t rto_ms;
    uint8_t retransmit_count;


} t_ps_tcp_ctl_block;

typedef struct s_ps_tcp_ctl_block_link{
    t_ps_tcp_ctl_block* head;
    t_ps_tcp_ctl_block* tail;
} t_ps_tcp_ctl_block_link;


typedef struct s_ps_tcp_epoll_set{
    struct eventpoll* head;
    struct eventpoll* tail;
} t_ps_tcp_epoll_set;



// singleton
typedef struct s_ps_tcp_table{
    uint16_t count;
    t_ps_tcp_ctl_block_link* tcp_block_link;

    t_ps_tcp_epoll_set* epoll_set;
} t_ps_tcp_table;

extern uint8_t gSrcMac[RTE_ETHER_ADDR_LEN];
extern t_ps_tcp_table* tcp_table_inst;

extern t_ps_timer_wheel tcp_timer_wheel;
extern struct rte_mempool* tcp_mbuf_pool;

// TCP time wheel
// #define PS_WHEEL_SIZE 1024
// typedef struct s_ps_time_wheel_node{
//     t_ps_tcp_ctl_block* tcb;

//     // event callback fuction
//     void (*event_func)(void *);
//     void* arg;

//     uint64_t expires;
//     uint32_t slot;
//     int active;

//     struct s_ps_time_wheel_node* next_node;
//     struct s_ps_time_wheel_node* prev_node;
// } t_ps_time_wheel_node;

// typedef struct s_ps_time_wheel{
//     uint64_t tick_ms;
//     uint64_t current_tick;

//     t_ps_time_wheel_node* time_wheel[PS_WHEEL_SIZE];
// } t_ps_time_wheel;

// extern t_ps_time_wheel* tcp_time_wheel_inst;
// static inline t_ps_time_wheel* ps_get_time_wheel_instance(void){
//     if (tcp_time_wheel_inst == NULL){
//         tcp_time_wheel_inst = rte_malloc("tcp time wheel", sizeof(t_ps_time_wheel), 0);
//         if (tcp_time_wheel_inst == NULL){
//             rte_exit(EXIT_FAILURE, "malloc tcp_time_wheel_inst failed\n");
//         }
//         memset(tcp_time_wheel_inst, 0, sizeof(t_ps_time_wheel));
//         // tcp_time_wheel_inst->time_wheel = rte_malloc("time wheel node", sizeof(t_ps_time_wheel_node) * PS_WHEEL_SIZE, 0);
//         memset(tcp_time_wheel_inst->time_wheel, 0, sizeof(t_ps_time_wheel_node*) * PS_WHEEL_SIZE);
//     }

//     return tcp_time_wheel_inst;
// }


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
void ps_tcp_keep_alive(struct rte_mempool* pool);


static void ps_tcp_fragment_free(t_ps_tcp_fragment* fragment);
static void ps_tcp_keepalive_timeout(void *arg);
static t_ps_tcp_fragment* t_ps_tcp_copy_fragment(t_ps_tcp_fragment* raw_fragment);
static void ps_tcp_fragment_free(t_ps_tcp_fragment* fragment);
static uint32_t ps_tcp_fragment_seq_len(t_ps_tcp_fragment* fragment);
static void ps_tcp_retransmit_track(t_ps_tcp_ctl_block* block, t_ps_tcp_fragment* fragment);

#endif
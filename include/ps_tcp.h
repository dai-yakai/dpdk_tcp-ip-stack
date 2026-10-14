#ifndef __PS_TCP_H__
#define __PS_TCP_H__

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_ip.h>
#include <rte_udp.h>
#include <rte_ethdev.h>
#include <rte_ring.h>
// #include <arpa/inet.h>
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
#include "ps_pkt.h"

#define PS_TCP_LOCAL_WSCALE 3U

#define PS_SEQ_LT(a, b)   ((int32_t)((a) - (b)) < 0)
#define PS_SEQ_LEQ(a, b)  ((int32_t)((a) - (b)) <= 0)
#define PS_SEQ_GT(a, b)   ((int32_t)((a) - (b)) > 0)
#define PS_SEQ_GEQ(a, b)  ((int32_t)((a) - (b)) >= 0)


#define PS_TCP_OPTION       10
#define PS_TCP_RING_SIZE    1024
#define PS_TCP_MAX_SEQ      4294967296    // 2^32
// #define PS_TCP_INIT_WINDOW  14600
#define PS_TCP_INIT_WINDOW  65535U
#define PS_TCP_SEND_BUFFER_NAME_LEN     32
#define PS_TCP_MSS 1460

#define PS_TCP_TX_BURST 32

// CC
#define PS_TCP_DUP_ACK_THRESH   3
#define PS_TCP_MSS              1460
#define PS_TCP_INIT_CWND        (1 * PS_TCP_MSS)
#define PS_TCP_INIT_SSTHRESH    65535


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

typedef enum e_ps_tcp_cc_event{
    PS_TCP_CC_NEW_ACK,
    PS_TCP_CC_DUP_ACK,
    PS_TCP_CC_TIMEOUT
}e_ps_tcp_cc_event ;


// tcp fragment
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

    uint8_t is_persist_probe;

    struct s_ps_tcp_fragment* prev;
    struct s_ps_tcp_fragment* next;
} t_ps_tcp_fragment;


// rtxq node
typedef struct s_ps_tcp_rtxq_node{
    t_ps_tcp_fragment* frag;

    uint32_t seq;
    uint32_t seq_end;

    struct s_ps_tcp_rtxq_node* prev;
    struct s_ps_tcp_rtxq_node* next;
} t_ps_tcp_rtxq_node;

// ooo queue node
typedef struct s_ps_ooo_queue_node{
    struct rte_mbuf* pkt;
    uint32_t seq;

    struct s_ps_ooo_queue_node* next;
} t_ps_ooo_queue_node;

// tcb
typedef struct s_ps_tcp_ctl_block{
    int non_block;
    int fd;

    // five turple
    uint32_t dip;
    uint16_t dport;
    uint8_t proto;

    uint8_t localmac[RTE_ETHER_ADDR_LEN];

    uint32_t sip;
    uint16_t sport;

    // new seq 
    uint32_t snd_una;       // sent but not acked
    uint32_t snd_nxt;       // expected seq from remote
    
    uint32_t rcv_nxt;       // 

    uint32_t snd_wnd;       // (remote)announce recvd window from host to remote
    uint32_t rcv_wnd;       // (host)announce recvd window from remote to host

    uint32_t snd_wscale;
    uint32_t rcv_wscale;
    uint8_t wscale_negotiated;
    uint32_t peel_scale;

    // retransmission queue
    t_ps_tcp_rtxq_node* recvq_head;
    t_ps_tcp_rtxq_node* recvq_tail;

    uint32_t mss;

    uint32_t cwnd;
    uint32_t ssthresh;
    uint8_t dup_ack_count;


    struct rte_ring* send_buffer;
    struct rte_ring* recv_buffer;
    
    t_ps_buffer* ps_send_buffer;
    t_ps_buffer* ps_recv_buffer;

    t_ps_tcp_fragment* tx_pending;

    PS_TCP_STATUS status;

    struct s_ps_tcp_ctl_block* next;
    struct s_ps_tcp_ctl_block* prev;

    pthread_mutex_t mutex;
    pthread_cond_t cond;

    uint32_t pending_events;

    uint8_t is_bind_address;

    t_ps_ooo_queue_node* ooo_queue_head;
    uint32_t ooo_dup_ack_sent;
    uint32_t ooo_dup_ack_seq;

    // persist timer
    t_ps_timer_node persist_timer;
    uint8_t persist_active;
    uint32_t persist_rto_ms;
    uint32_t persist_probe_count;

    // time_wait_timer
    // struct rte_timer time_wait_timer;
    t_ps_timer_node time_wait_timer;

    // keep-alive timer
    uint8_t keep_alive_probes;
    t_ps_timer_node keep_alive_timer;

    // retransmit timer
    t_ps_timer_node retransmit_timer;
    uint32_t rto_ms;
    uint8_t retransmit_count;

    // delay-ack timer
    t_ps_timer_node delayed_ack_timer;
    uint16_t delayed_ack_count;
    uint8_t delayed_ack_pending;

    // mac addr
    uint8_t* mac_addr;
    uint8_t is_mac_addr_marked;
    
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


#define PS_TCP_OPT_EOL       0
#define PS_TCP_OPT_NOP       1
#define PS_TCP_OPT_MSS       2
#define PS_TCP_OPT_WSCALE    3

static int ps_tcp_parse_wscale(const struct rte_tcp_hdr *tcp_hdr,
                               uint8_t *wscale)
{
    const uint8_t *opts = (const uint8_t *)(tcp_hdr + 1);
    uint8_t tcp_hdr_len = (tcp_hdr->data_off >> 4) * 4;

    if (tcp_hdr_len < sizeof(struct rte_tcp_hdr) || tcp_hdr_len > 60) {
        return 0;
    }

    uint8_t option_len = tcp_hdr_len - sizeof(struct rte_tcp_hdr);

    for (uint8_t pos = 0; pos < option_len; ) {
        uint8_t kind = opts[pos];

        if (kind == PS_TCP_OPT_EOL) {
            break;
        }

        if (kind == PS_TCP_OPT_NOP) {
            pos++;
            continue;
        }

        if (pos + 1 >= option_len) {
            break;
        }

        uint8_t len = opts[pos + 1];
        if (len < 2 || pos + len > option_len) {
            break;
        }

        if (kind == PS_TCP_OPT_WSCALE && len == 3) {
            *wscale = opts[pos + 2] > 14 ? 14 : opts[pos + 2];
            return 1;
        }

        pos += len;
    }

    return 0;
}

#define PS_TCP_OPT_EOL            0
#define PS_TCP_OPT_NOP            1
#define PS_TCP_OPT_WINDOW_SCALE   3
#define PS_TCP_MAX_WINDOW_SCALE   14

static uint8_t ps_tcp_parse_window_scale(const struct rte_tcp_hdr *tcp_hdr)
{
    uint8_t hdr_len = (tcp_hdr->data_off >> 4) * 4;

    if (hdr_len < sizeof(struct rte_tcp_hdr)) {
        return 0;
    }

    const uint8_t *opt = (const uint8_t *)(tcp_hdr + 1);
    uint8_t opt_len = hdr_len - sizeof(struct rte_tcp_hdr);
    uint8_t off = 0;

    while (off < opt_len) {
        uint8_t kind = opt[off];

        if (kind == PS_TCP_OPT_EOL) {
            break;
        }

        if (kind == PS_TCP_OPT_NOP) {
            off++;
            continue;
        }

        if (off + 1 >= opt_len) {
            break;
        }

        uint8_t len = opt[off + 1];
        if (len < 2 || off + len > opt_len) {
            break;
        }

        if (kind == PS_TCP_OPT_WINDOW_SCALE && len == 3) {
            return opt[off + 2] > PS_TCP_MAX_WINDOW_SCALE
                ? PS_TCP_MAX_WINDOW_SCALE
                : opt[off + 2];
        }

        off += len;
    }

    return 0;
}

// extern
void ps_encode_tcp_pkt(uint8_t* msg, 
    uint32_t sip, uint8_t* smac, uint32_t dip, uint8_t* dmac,
    t_ps_tcp_fragment* fragment);

struct rte_mbuf* ps_send_tcp(struct rte_mempool* mbuf_pool,
    uint32_t sip, uint8_t* smac, uint32_t dip, uint8_t* dmac,
    t_ps_tcp_fragment* fragment);

int ps_tcp_process(struct rte_mbuf* tcp_mbuf);
int ps_tcp_out(struct rte_mempool* mbuf_pool);
t_ps_tcp_ctl_block* ps_create_ctrl_block(uint32_t sip, uint16_t sport,
        uint32_t dip, uint16_t dport);

static void ps_tcp_fragment_free(t_ps_tcp_fragment* fragment);
static t_ps_tcp_fragment* t_ps_tcp_copy_fragment(t_ps_tcp_fragment* raw_fragment);
static void ps_tcp_fragment_free(t_ps_tcp_fragment* fragment);
static uint32_t ps_tcp_fragment_seq_len(t_ps_tcp_fragment* fragment);
static void ps_tcp_pop_rtxq(t_ps_tcp_ctl_block* tcb, uint32_t ack);
static void ps_tcp_push_rtxq(t_ps_tcp_ctl_block* tcb, t_ps_tcp_fragment* frag, uint32_t seq, uint32_t seq_end);
static uint32_t ps_tcp_fight_size(t_ps_tcp_ctl_block* tcb);
static void ps_tcp_congestion_control(t_ps_tcp_ctl_block* block, e_ps_tcp_cc_event event);

void ps_tcp_keepalive_timeout(void* arg);
void ps_tcp_retransmit_timeout(void* arg);
void ps_tcp_time_wait_timeout(void* arg);
void ps_tcp_persist_timeout(void* arg);
void ps_tcp_destroy_block(t_ps_tcp_ctl_block *block);
int ps_is_accept_queue_empty();

#endif
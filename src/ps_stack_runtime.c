#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_ip.h>
#include <rte_udp.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <rte_malloc.h>
#include <rte_kni.h>

#include "ps_arp.h"
#include "ps_icmp.h"
#include "ps_udp.h"
#include "ps_ringbuffer.h"
#include "ps_hook.h"
#include "ps_tcp.h"
#include "ps_config.h"

#define NUM_MBUFS (16384 - 1)
#define BURST_SIZE 2
#define RING_SIZE 1024

int gDpdkPortId = 0;
const char* gDPDKListenIp_uint32 = "192.168.137.225";
extern t_ps_local_host_link* lhost;
extern t_ps_timer_wheel tcp_timer_wheel;
extern t_ps_timer_wheel arp_timer_wheel;
extern struct rte_mempool* tcp_mbuf_pool;
extern int ps_parse_eal_args(const char *env, int *argc_out, char ***argv_out);
extern void ps_free_eal_args(int argc, char **argv);

extern int ps_app(void* arg);

uint32_t gSrcIp;
uint32_t gDstIp;
uint8_t gSrcMac[RTE_ETHER_ADDR_LEN];
uint8_t gDstMac[RTE_ETHER_ADDR_LEN];
uint16_t gSrcPort;
uint16_t gDstPort;

t_ps_pkt_pool* global_pkt_pool;

static const struct rte_eth_conf port_conf_default = {
    .rxmode = {.max_rx_pkt_len = RTE_ETHER_MAX_LEN }
};

static void ps_init_port(struct rte_mempool* mbuf_pool){
    uint16_t nb_ports = rte_eth_dev_count_avail();
    if (nb_ports == 0){
        rte_exit(EXIT_FAILURE, "Error: No available Ethernet ports\n");
    }

    struct rte_eth_dev_info dev_info;
    rte_eth_dev_info_get(gDpdkPortId, &dev_info);

    const int num_rx_queues = 1;
    const int num_tx_queues = 1;
    struct rte_eth_conf port_conf = port_conf_default;
    rte_eth_dev_configure(gDpdkPortId, num_rx_queues, num_tx_queues, &port_conf);

    if (rte_eth_rx_queue_setup(gDpdkPortId, 0, 128, 
        rte_eth_dev_socket_id(gDpdkPortId), NULL, mbuf_pool) < 0){
        rte_exit(EXIT_FAILURE, "Could not setup RX queue\n");
    }
    
    struct rte_eth_txconf txq_conf = dev_info.default_txconf;
    txq_conf.offloads = port_conf.rxmode.offloads;
    if (rte_eth_tx_queue_setup(gDpdkPortId, 0, 512, 
        rte_eth_dev_socket_id(gDpdkPortId), &txq_conf) < 0){
        rte_exit(EXIT_FAILURE, "Could not setup TX queue\n");
    }

    if (rte_eth_dev_start(gDpdkPortId) < 0){
        rte_exit(EXIT_FAILURE, "Could not start port\n");
    }

    rte_eth_promiscuous_enable(gDpdkPortId);
}

static struct rte_mempool* ps_init_dpdk_env(void){
    printf("dpdk init begin\n");
    const char *env = getenv("USTACK_EAL_ARGS");
    int argc = 0;
    char **argv = NULL;
    if (ps_parse_eal_args(env, &argc, &argv) < 0) {
        rte_exit(EXIT_FAILURE, "USTACK_EAL_ARGS is empty or invalid\n");
    }
    printf("dpdk init begin1\n");
    if (rte_eal_init(argc, argv) < 0) {
        rte_exit(EXIT_FAILURE, "Error with EAL initialization\n");
    }
    printf("dpdk init begin2\n");
    // ps_free_eal_args(argc, argv);
    
    struct rte_mempool* mbuf_pool = rte_pktmbuf_pool_create("MBUF_POOL", NUM_MBUFS, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
    if (mbuf_pool == NULL){
        rte_exit(EXIT_FAILURE, "Error with mbuf pool creation\n");
    }

    rte_eth_macaddr_get(gDpdkPortId, (struct rte_ether_addr*)gSrcMac);
    ps_init_port(mbuf_pool);
    

    // init tcp timer
    ps_timer_wheel_init(&tcp_timer_wheel);
    tcp_mbuf_pool = mbuf_pool;
    // init arp timer
    ps_timer_node_init(&arp_timer_wheel_node, ps_arp_timeout, mbuf_pool);

    // init ringbuffer
    t_ps_inout_ringbuffer* ring = ps_get_inout_ringbuffer();
    if (ring == NULL){
        rte_exit(EXIT_FAILURE, "get ring failed\n");
    }
    if (ring->in_ring == NULL){
        ring->in_ring = rte_ring_create("in ring", RING_SIZE, rte_socket_id(),
                                RING_F_SP_ENQ);
        printf("ring: %p, ring->in_ring: %p\n", ring, ring->in_ring);
    }
    if (ring->out_ring == NULL){
        ring->out_ring = rte_ring_create("out ring", RING_SIZE, rte_socket_id(),
                                 RING_F_SC_DEQ);
    }
    global_pkt_pool = ps_create_pkt_pool("global_pkt_pool", 4096);
    // init lhost
    lhost = rte_malloc("lhost", sizeof(t_ps_local_host_link), 0);

    return mbuf_pool;
}

static int ps_rx_tx_process(void* arg){
    struct rte_mempool* mbuf_pool = (struct rte_mempool*)arg;
    (void)mbuf_pool;
    t_ps_inout_ringbuffer* ring = ps_get_inout_ringbuffer();
    while(1){
        // rx
        struct rte_mbuf* rx_pkts[BURST_SIZE];
        unsigned num_recv = rte_eth_rx_burst(gDpdkPortId, 0, rx_pkts, BURST_SIZE);
        
        if (num_recv > BURST_SIZE){
            rte_exit(EXIT_FAILURE, "Error: Received more packets than burst size\n");
        }else if (num_recv > 0){
            rte_ring_sp_enqueue_burst(ring->in_ring, (void**)rx_pkts, num_recv, NULL);
        }

        // tx
        struct rte_mbuf* tx_pkts[BURST_SIZE];
        unsigned num_tx = rte_ring_sc_dequeue_burst(ring->out_ring, (void**)tx_pkts, BURST_SIZE, NULL);
        if (num_tx > 0){
            unsigned sent = rte_eth_tx_burst(gDpdkPortId, 0, tx_pkts, num_tx);

            if (sent != num_tx) {
                printf("[TX_PARTIAL] want=%u sent=%u drop=%u\n",
                    num_tx, sent, num_tx - sent);
            }

            unsigned i = 0;
            for (i = sent; i < num_tx; i++){
                PS_PKTMBUF_FREE(tx_pkts[i]);
            }
        }
    }
}


static int ps_packet_process(void* arg){
    struct rte_mempool* mbuf_pool = (struct rte_mempool*)arg;
    t_ps_inout_ringbuffer* ring = ps_get_inout_ringbuffer();

    ps_timer_mod(&tcp_timer_wheel, &arp_timer_wheel_node, PS_ARP_INTERVAL_MS);

    while(1){
        struct rte_mbuf* pkts[BURST_SIZE];
        unsigned num_recv = rte_ring_mc_dequeue_burst(ring->in_ring, (void**)pkts, BURST_SIZE, NULL);
        unsigned i = 0;
        for (i = 0; i < num_recv; i++){
            struct rte_ether_hdr* eth_hdr = rte_pktmbuf_mtod(pkts[i], struct rte_ether_hdr*);
            // ARP
            if (eth_hdr->ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_ARP)){
                ps_arp_process(mbuf_pool, pkts[i]);
            }
            // ipv4
            if (eth_hdr->ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)){
                struct rte_ipv4_hdr* ipv4_hdr = rte_pktmbuf_mtod_offset(pkts[i], struct rte_ipv4_hdr*, sizeof(struct rte_ether_hdr));
                // UDP
                if (ipv4_hdr->next_proto_id == IPPROTO_UDP){
                    ps_udp_process(pkts[i]);
                }
                // TCP
                if (ipv4_hdr->next_proto_id == IPPROTO_TCP){
                    ps_tcp_process(pkts[i]);
                }
                // ICMP
                if (ipv4_hdr->next_proto_id == IPPROTO_ICMP){
                    ps_icmp_process_pkt(mbuf_pool, pkts[i]);
                }
            }
            
            PS_PKTMBUF_FREE(pkts[i]);
        }

        ps_tcp_out(mbuf_pool);
        ps_udp_out(mbuf_pool);

        // 10ms trigger
        static uint64_t last_tcp_timer_tsc = 0;
        uint64_t now_tsc = rte_get_timer_cycles();
        uint64_t hz = rte_get_timer_hz();
        if (now_tsc - last_tcp_timer_tsc >= hz / 100) {
            ps_timer_manage(&tcp_timer_wheel);
            ps_timer_manage(&arp_timer_wheel);
            last_tcp_timer_tsc = now_tsc;
        }
    }
    return 0;
}

int ps_stack_runtime(){
    struct rte_mempool* mbuf_pool = ps_init_dpdk_env();
    printf("dpdk init success\n");

    // mult thread
    unsigned lcore_id = rte_lcore_id();

    lcore_id = rte_get_next_lcore(lcore_id, 1, 0);
    rte_eal_remote_launch(ps_rx_tx_process, mbuf_pool, lcore_id);
    
    lcore_id = rte_get_next_lcore(lcore_id, 1, 0);
    rte_eal_remote_launch(ps_packet_process, mbuf_pool, lcore_id);
    
    // lcore_id = rte_get_next_lcore(lcore_id, 1, 0);
    // rte_eal_remote_launch(ps_app, mbuf_pool, lcore_id);

    return 0;
}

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
#include "ps_tool.h"
#include "ps_timer.h"
#include "ps_udp.h"
#include "ps_ringbuffer.h"
#include "ps_hook.h"
#include "ps_tcp.h"
#include "ps_config.h"

#if ENABLE_DNS
#include "ps_dns.h"
#endif

#define ENABLE_SEND     1
#define ENABLE_ARP      1
#define ENABLE_ICMP     1
#define ENABLE_TIMER    1
#define ENABLE_UDP_APP  1

#define NUM_MBUFS (16384 - 1)
#define BURST_SIZE 2
#define RING_SIZE 1024

int gDpdkPortId = 0;
const char* gDPDKListenIp_uint32 = "192.168.137.225";
extern t_ps_local_host_link* lhost;

// function prototype
// struct rte_mbuf* ps_send_udp(struct rte_mempool* mbuf_pool, unsigned char* data, uint16_t length);


#if ENABLE_SEND
uint32_t gSrcIp;
uint32_t gDstIp;
uint8_t gSrcMac[RTE_ETHER_ADDR_LEN];
uint8_t gDstMac[RTE_ETHER_ADDR_LEN];
uint16_t gSrcPort;
uint16_t gDstPort;
#endif


// for keep-alive
// static uint64_t last_ka_tick = 0;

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
    
#if ENABLE_SEND
    struct rte_eth_txconf txq_conf = dev_info.default_txconf;
    txq_conf.offloads = port_conf.rxmode.offloads;
    if (rte_eth_tx_queue_setup(gDpdkPortId, 0, 512, 
        rte_eth_dev_socket_id(gDpdkPortId), &txq_conf) < 0){
        rte_exit(EXIT_FAILURE, "Could not setup TX queue\n");
    }
#endif

    if (rte_eth_dev_start(gDpdkPortId) < 0){
        rte_exit(EXIT_FAILURE, "Could not start port\n");
    }

    rte_eth_promiscuous_enable(gDpdkPortId);
}

#if ENABLE_KNI_APP
struct rte_kni* global_kni = NULL;
#endif


#if ENABLE_KNI_APP
static int ps_packet_process(void* arg){
    struct rte_mempool* mbuf_pool = (struct rte_mempool*)arg;
    t_ps_inout_ringbuffer* ring = ps_get_inout_ringbuffer();
    uint64_t prev_timer_tsc = rte_rdtsc();

    while(1){
        struct rte_mbuf* pkts[BURST_SIZE];
        unsigned num_recv = rte_ring_mc_dequeue_burst(ring->in_ring, (void**)pkts, BURST_SIZE, NULL);
        unsigned i = 0;
        for (i = 0; i < num_recv; i++){
            struct rte_ether_hdr* eth_hdr = rte_pktmbuf_mtod(pkts[i], struct rte_ether_hdr*);
            if (eth_hdr->ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_ARP)){
                struct rte_ipv4_hdr* ipv4_hdr = rte_pktmbuf_mtod_offset(pkts[i], struct rte_ipv4_hdr*, sizeof(struct rte_ether_hdr));
                if (ipv4_hdr->next_proto_id == IPPROTO_TCP){
                    ps_tcp_process(pkts[i]);
                } else if (ipv4_hdr->next_proto_id == IPPROTO_UDP){
                    ps_udp_process(pkts[i]);
                } else {
                    rte_kni_tx_burst(global_kni, pkts, num_recv);
                    rte_kni_handle_request(global_kni);
                }
            } else {
                rte_kni_tx_burst(global_kni, pkts, num_recv);
                rte_kni_handle_request(global_kni);
            }
        }

        uint64_t now = rte_rdtsc();
        if (now - prev_timer_tsc >= TIMER_RESOLUTION_CYCLES) {
            rte_timer_manage();
            prev_timer_tsc = now;
        }
    }

    return 0;
}
#else
static int ps_packet_process(void* arg){
    struct rte_mempool* mbuf_pool = (struct rte_mempool*)arg;
    t_ps_inout_ringbuffer* ring = ps_get_inout_ringbuffer();
    uint64_t prev_timer_tsc = rte_rdtsc();

    while(1){
        struct rte_mbuf* pkts[BURST_SIZE];
        unsigned num_recv = rte_ring_mc_dequeue_burst(ring->in_ring, (void**)pkts, BURST_SIZE, NULL);
        unsigned i = 0;
        for (i = 0; i < num_recv; i++){
            struct rte_ether_hdr* eth_hdr = rte_pktmbuf_mtod(pkts[i], struct rte_ether_hdr*);
            // ARP
#if ENABLE_ARP
            if (eth_hdr->ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_ARP)){
                struct rte_arp_hdr* arp_hdr = rte_pktmbuf_mtod_offset(pkts[i], struct rte_arp_hdr*, sizeof(struct rte_ether_hdr));
                
                struct in_addr addr;
                addr.s_addr = arp_hdr->arp_data.arp_sip;
                // printf("arp src: %s\n", inet_ntoa(addr));

                addr.s_addr = arp_hdr->arp_data.arp_tip;
                // printf("arp dst: %s\n", inet_ntoa(addr));

                inet_pton(AF_INET, gDPDKListenIp_uint32, &addr);
                
                if (arp_hdr->arp_data.arp_tip == addr.s_addr){
                    uint16_t opcode = rte_be_to_cpu_16(arp_hdr->arp_opcode);
                    if (opcode == RTE_ARP_OP_REQUEST){
                        struct rte_mbuf* arp_buf = ps_send_arp(mbuf_pool, RTE_ARP_OP_REPLY, gSrcMac, arp_hdr->arp_data.arp_sha.addr_bytes, 
                            arp_hdr->arp_data.arp_tip, arp_hdr->arp_data.arp_sip);
                        rte_ring_mp_enqueue_burst(ring->out_ring, (void**)&arp_buf, 1, NULL);
                    } else if (opcode == RTE_ARP_OP_REPLY){
                        // printf("arp reply: \n");
                        // uint8_t* hwaddr = ps_ip_get_mac(arp_hdr->arp_data.arp_sip);
                        t_ps_arp_table* table = ps_arp_table_instance();
                        t_ps_arp_entry* entry = table->head;
                        for (entry = table->head; entry != NULL; entry = entry->next){
                            if (entry->ip == arp_hdr->arp_data.arp_sip){
                                rte_memcpy(entry->mac, arp_hdr->arp_data.arp_sha.addr_bytes, RTE_ETHER_ADDR_LEN);
                                entry->status = ARP_ENTRY_STATUS_DYMANIC;
                            }
                        }

                        int i = 0;
                        entry = table->head;
                        for (i = 0; i < table->count; i++){
                            // printf("mac: ");
                            // ps_print_mac(entry->mac);
                            // struct in_addr addr;
                            // addr.s_addr = entry->ip;
                            // printf("ip: %s\n", inet_ntoa(addr));
                        }
                    } 
                }
                continue;
            }
#endif
            if (eth_hdr->ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)){
                PS_PKTMBUF_FREE(pkts[i]);
                continue;
            }

            struct rte_ipv4_hdr* ipv4_hdr = rte_pktmbuf_mtod_offset(pkts[i], struct rte_ipv4_hdr*, sizeof(struct rte_ether_hdr));
            
            if (ipv4_hdr->next_proto_id == IPPROTO_UDP){
                uint8_t ip_hdr_len = (ipv4_hdr->version_ihl & 0x0f) * 4;

                struct rte_udp_hdr* udp_hdr =
                    (struct rte_udp_hdr*)((uint8_t*)ipv4_hdr + ip_hdr_len);
                

#if ENABLE_DNS
                if (ntohs(udp_hdr->dst_port) == 53){
                    ps_dns_process(pkts[i]);
                } else       
#endif
                {
                    ps_udp_process(pkts[i]);
                }
            }
            if (ipv4_hdr->next_proto_id == IPPROTO_TCP){
                ps_tcp_process(pkts[i]);
            }
            // ICMP
#if ENABLE_ICMP
            if (ipv4_hdr->next_proto_id == IPPROTO_ICMP){
                struct rte_icmp_hdr* icmp_hdr = (struct rte_icmp_hdr*)(ipv4_hdr + 1);
                if (icmp_hdr->icmp_type == RTE_IP_ICMP_ECHO_REQUEST){
                    struct in_addr addr;
                    addr.s_addr = ipv4_hdr->dst_addr;
                    printf("icmp src: %s: %d\n", inet_ntoa(addr), ntohs(ipv4_hdr->dst_addr));
                    addr.s_addr = ipv4_hdr->src_addr;
                    printf("icmp dst: %s: %d\n", inet_ntoa(addr), ntohs(ipv4_hdr->src_addr));

                    struct rte_mbuf* mbuf = ps_send_icmp(mbuf_pool, gSrcMac, eth_hdr->s_addr.addr_bytes, 
                        ipv4_hdr->dst_addr, ipv4_hdr->src_addr, icmp_hdr->icmp_ident, icmp_hdr->icmp_seq_nb);

                    // rte_eth_tx_burst(gDpdkPortId, 0, &mbuf, 1);    
                    rte_ring_mp_enqueue_burst(ring->out_ring, (void**)&mbuf, 1, NULL);
                }
            }
#endif 
        }
        uint64_t now = rte_rdtsc();
        if (now - prev_timer_tsc >= TIMER_RESOLUTION_CYCLES) {
            rte_timer_manage();
            prev_timer_tsc = now;
        }

        ps_tcp_out(mbuf_pool);
        ps_udp_out(mbuf_pool);


        static uint64_t last_tcp_timer_tsc = 0;
        uint64_t now_tsc = rte_get_timer_cycles();
        uint64_t hz = rte_get_timer_hz();

        if (now_tsc - last_tcp_timer_tsc >= hz / 100) {
            ps_timer_manage(&tcp_timer_wheel);
            last_tcp_timer_tsc = now_tsc;
        }
    }
    return 0;
}
#endif

#if ENABLE_KNI_APP
#define MAX_PACKET_SIZE 4096

// ifconfig veth0 up/down
// static int ps_config_network_if(uint16_t port_id, uint8_t if_up);
static int ps_config_network_if(uint16_t port_id, uint8_t if_up){
    if (!rte_eth_dev_is_valid_port(port_id)){
        printf("ps_config_network_if error\n");
        return -EINVAL;
    }

    int ret = 0;
    if (if_up){
        rte_eth_dev_stop(port_id);
        ret = rte_eth_dev_start(port_id);
    } else{
        rte_eth_dev_stop(port_id);
    }

    if (ret < 0){
        printf("Failed to start port: %d\n", port_id);
    }

    return 0;
}

// static struct rte_kni* ps_alloc_kni(struct rte_mempool* pool);

static struct rte_kni* ps_alloc_kni(struct rte_mempool* pool){
    struct rte_kni* kni_handler = NULL;
    struct rte_kni_conf conf;
    memset(&conf, 0, sizeof(struct rte_kni_conf));

    snprintf(conf.name, RTE_KNI_NAMESIZE, "veth%u", gDpdkPortId);
    conf.group_id = gDpdkPortId;
    conf.mbuf_size = MAX_PACKET_SIZE;

    rte_eth_macaddr_get(gDpdkPortId, (struct rte_eth_addr*)&conf.mac_addr);
    rte_eth_dev_get_mtu(gDpdkPortId, &conf.mtu);
    // struct rte_kni_device_info dev_info;
    // memset();

    struct rte_kni_ops ops;
    memset(&ops, 0, sizeof(struct rte_kni_ops));
    ops.port_id = gDpdkPortId;
    ops.config_network_if = ps_config_network_if;

    kni_handler = rte_kni_alloc(pool, &conf, &ops);
    if (kni_handler == NULL){
        rte_exit(EXIT_FAILURE, "Failed to create kni for port: %d\n", gDpdkPortId);
    }



    return kni_handler;
}

#endif

extern t_ps_timer_wheel tcp_timer_wheel;
extern struct rte_mempool *tcp_mbuf_pool;
extern int ps_app(void* arg);
int main(int argc, char* argv[]){
    if (rte_eal_init(argc, argv) < 0) {
        rte_exit(EXIT_FAILURE, "Error with EAL initialization\n");
    }

    struct rte_mempool* mbuf_pool = rte_pktmbuf_pool_create("MBUF_POOL", NUM_MBUFS, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
    if (mbuf_pool == NULL){
        rte_exit(EXIT_FAILURE, "Error with mbuf pool creation\n");
    }

    rte_eth_macaddr_get(gDpdkPortId, (struct rte_ether_addr*)gSrcMac);

#if ENABLE_KNI_APP
    if (-1 == rte_kni_init(gDpdkPortId)){
        rte_exit(EXIT_FAILURE, "init kni error\n");
    }
    ps_init_port(mbuf_pool);
    ps_alloc_kni(mbuf_pool);
#else
    ps_init_port(mbuf_pool);
    
#endif

    // init tcp timer
    ps_timer_wheel_init(&tcp_timer_wheel);
    tcp_mbuf_pool = mbuf_pool;

    // start timer
    rte_timer_subsystem_init();

    struct rte_timer arp_timer;
    rte_timer_init(&arp_timer);

    // init timer
    uint64_t hz = rte_get_timer_hz();
	unsigned lcore_id = rte_lcore_id();
	rte_timer_reset(&arp_timer, hz, PERIODICAL, lcore_id, arp_request_timer_cb, mbuf_pool);
    
    // init ringbuffer
    t_ps_inout_ringbuffer* ring = ps_get_inout_ringbuffer();
    if (ring == NULL){
        rte_exit(EXIT_FAILURE, "get ring failed\n");
    }
    if (ring->in_ring == NULL){
        ring->in_ring = rte_ring_create("in ring", RING_SIZE, rte_socket_id(),
                                RING_F_SP_ENQ);
    }
    if (ring->out_ring == NULL){
        ring->out_ring = rte_ring_create("out ring", RING_SIZE, rte_socket_id(),
                                 RING_F_SC_DEQ);
    }
    // init lhost
    lhost = rte_malloc("lhost", sizeof(t_ps_local_host_link), 0);

    // mult thread
    lcore_id = rte_get_next_lcore(lcore_id, 1, 0);
    rte_eal_remote_launch(ps_packet_process, mbuf_pool, lcore_id);
    
    lcore_id = rte_get_next_lcore(lcore_id, 1, 0);
    rte_eal_remote_launch(ps_app, mbuf_pool, lcore_id);

    // lcore_id = rte_get_next_lcore(lcore_id, 1, 0);
    // rte_eal_remote_launch(ps_tcp_entry, mbuf_pool, lcore_id);


    // main loop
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
            rte_eth_tx_burst(gDpdkPortId, 0, tx_pkts, num_tx);

            unsigned i = 0;
            for (i = 0; i < num_tx; i++){
                PS_PKTMBUF_FREE(tx_pkts[i]);
            }
        }

        // timer trigger
        static uint64_t prev_tsc = 0, cur_tsc;
        uint64_t diff_tsc;
        cur_tsc = rte_rdtsc();
		diff_tsc = cur_tsc - prev_tsc;
		if (diff_tsc > TIMER_RESOLUTION_CYCLES) {
			rte_timer_manage();
			prev_tsc = cur_tsc;
		}

        // for keep-alive
        // uint64_t now = rte_get_timer_cycles();
        // uint64_t hz = rte_get_timer_hz();

        // if (now - last_ka_tick >= hz / 100) { // 10ms 一次
        //     ps_timer_manage(&tcp_timer_wheel);
        //     last_ka_tick = now;
        // }
    }

    return 0;
}

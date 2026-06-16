#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_ip.h>
#include <rte_udp.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <rte_malloc.h>

#include "ps_arp.h"
#include "ps_icmp.h"
#include "ps_tool.h"
#include "ps_timer.h"
#include "ps_udp.h"
#include "ps_ringbuffer.h"

#define ENABLE_SEND     1
#define ENABLE_ARP      1
#define ENABLE_ICMP     1
#define ENABLE_TIMER    1
#define ENABLE_UDP_APP  1

#define NUM_MBUFS (4096 - 1)
#define BURST_SIZE 32
#define RING_SIZE 1024

int gDpdkPortId = 0;
const char* gDPDKListenIp_uint32 = "192.168.137.225";

struct rte_mbuf* ps_send_udp(struct rte_mempool* mbuf_pool, unsigned char* data, uint16_t length);

#if ENABLE_SEND
uint32_t gSrcIp;
uint32_t gDstIp;
uint8_t gSrcMac[RTE_ETHER_ADDR_LEN];
uint8_t gDstMac[RTE_ETHER_ADDR_LEN];
uint16_t gSrcPort;
uint16_t gDstPort;
#endif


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

    // 
    rte_eth_promiscuous_enable(gDpdkPortId);
}

static int ps_packet_process(void* arg){
    struct rte_mempool* mbuf_pool = (struct rte_mempool*)arg;
    t_ps_inout_ringbuffer* ring = ps_get_inout_ringbuffer();

    while(1){
        struct rte_mbuf* pkts[BURST_SIZE];
        unsigned num_recv = rte_ring_mc_dequeue_burst(ring->in_ring, (void**)pkts, BURST_SIZE, NULL);
#if 1
        unsigned i = 0;
        for (i = 0; i < num_recv; i++){
            struct rte_ether_hdr* eth_hdr = rte_pktmbuf_mtod(pkts[i], struct rte_ether_hdr*);
            // ARP
#if ENABLE_ARP
            if (eth_hdr->ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_ARP)){
                struct rte_arp_hdr* arp_hdr = rte_pktmbuf_mtod_offset(pkts[i], struct rte_arp_hdr*, sizeof(struct rte_ether_hdr));
                
                struct in_addr addr;
                addr.s_addr = arp_hdr->arp_data.arp_sip;
                printf("arp src: %s\n", inet_ntoa(addr));

                addr.s_addr = arp_hdr->arp_data.arp_tip;
                printf("arp dst: %s\n", inet_ntoa(addr));

                inet_pton(AF_INET, gDPDKListenIp_uint32, &addr);
                
                if (arp_hdr->arp_data.arp_tip == addr.s_addr){
                    uint16_t opcode = rte_be_to_cpu_16(arp_hdr->arp_opcode);
                    if (opcode == RTE_ARP_OP_REQUEST){
                        struct rte_mbuf* arp_buf = ps_send_arp(mbuf_pool, RTE_ARP_OP_REPLY, gSrcMac, arp_hdr->arp_data.arp_sha.addr_bytes, 
                            arp_hdr->arp_data.arp_tip, arp_hdr->arp_data.arp_sip);
                        // rte_eth_tx_burst(gDpdkPortId, 0, &arp_buf, 1);
                        // rte_pktmbuf_free(arp_buf);
                        rte_ring_mp_enqueue_burst(ring->out_ring, (void**)&arp_buf, 1, NULL);
                    } else if (opcode == RTE_ARP_OP_REPLY){
                        printf("arp reply: \n");
                        uint8_t* hwaddr = ps_ip_get_mac(arp_hdr->arp_data.arp_sip);
                        t_ps_arp_table* table = ps_arp_table_instance();
                        if (hwaddr == NULL){
                            t_ps_arp_entry* entry = rte_malloc("arp entry", sizeof(struct ps_arp_entry), 0);
                            if (entry){
                                memset(entry, 0, sizeof(struct ps_arp_entry));
                                entry->ip = arp_hdr->arp_data.arp_sip;
                                rte_memcpy(entry->mac, arp_hdr->arp_data.arp_sha.addr_bytes, RTE_ETHER_ADDR_LEN);
                                entry->status = ARP_ENTRY_STATUS_DYMANIC;

                                LL_ADD(table, entry);
                                table->count++;
                            }
                        }

                        int i = 0;
                        t_ps_arp_entry* entry = table->head;
                        for (i = 0; i < table->count; i++){
                            printf("mac: ");
                            ps_print_mac(entry->mac);
                            struct in_addr addr;
                            addr.s_addr = entry->ip;
                            printf("ip: %s\n", inet_ntoa(addr));
                        }
                    } 
                }
                continue;
            }
#endif
            if (eth_hdr->ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)){
                rte_pktmbuf_free(pkts[i]);
                continue;
            }

            struct rte_ipv4_hdr* ipv4_hdr = rte_pktmbuf_mtod_offset(pkts[i], struct rte_ipv4_hdr*, sizeof(struct rte_ether_hdr));
            
            if (ipv4_hdr->next_proto_id == IPPROTO_UDP){
                struct rte_udp_hdr* udp_hdr = 
                    (struct rte_udp_hdr*)((unsigned char*)ipv4_hdr + sizeof(struct rte_ipv4_hdr));
            
                if (udp_hdr->src_port != ntohs(8888)){
                    rte_pktmbuf_free(pkts[i]);
                    continue;
                }
#if ENABLE_SEND
                rte_memcpy(gDstMac, eth_hdr->s_addr.addr_bytes, RTE_ETHER_ADDR_LEN);
                rte_memcpy(&gSrcIp, &ipv4_hdr->dst_addr, sizeof(uint32_t)); 
                rte_memcpy(&gDstIp, &ipv4_hdr->src_addr, sizeof(uint32_t)); 
                rte_memcpy(&gSrcPort, &udp_hdr->dst_port, sizeof(uint16_t));
                rte_memcpy(&gDstPort, &udp_hdr->src_port, sizeof(uint16_t));
#endif
                // length = udp_hdr_len + udp_payload_len
                uint16_t length = ntohs(udp_hdr->dgram_len);
                *((char*)udp_hdr + length) = '\0';

                struct in_addr addr;
                addr.s_addr = ipv4_hdr->src_addr;
                printf("src: %s: %d\n", inet_ntoa(addr), ntohs(udp_hdr->src_port));
                addr.s_addr = ipv4_hdr->dst_addr;
                printf("dst: %s: %d\n", inet_ntoa(addr), ntohs(udp_hdr->dst_port));
                printf("payload: %s\n", (char*)(udp_hdr + 1));

#if ENABLE_SEND
                struct rte_mbuf* txbuf = ps_send_udp(mbuf_pool, (unsigned char*)(udp_hdr + 1), length);
                // rte_eth_tx_burst(gDpdkPortId, 0, &txbuf, 1);
                // rte_pktmbuf_free(txbuf);
                rte_ring_mp_enqueue_burst(ring->out_ring, (void**)&txbuf, 1, NULL);
#endif

                rte_pktmbuf_free(pkts[i]);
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
#endif
    }
    return 0;
}

#if ENABLE_UDP_APP

#define BUFER_SIZE 4096
int ps_udp_entry(void* arg){
    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd == -1){
        return -1;
    }

    struct sockaddr_in local_addr, client_addr;
    socklen_t client_addr_len;
    memset(&local_addr, 0, sizeof(struct sockaddr_in));

    local_addr.sin_port = htons(8888);
    local_addr.sin_family = AF_INET;
    local_addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(sockfd, (struct sockaddr*)&local_addr, sizeof(local_addr)) == -1){
        return -1;
    }

    char buf[BUFER_SIZE];
    while(1){
        int n = recvfrom(sockfd, buf, BUFER_SIZE, 0, 
                            (struct sockaddr_in*)&client_addr, &client_addr_len);
        if (n < 0){
            continue;
        }else{
            printf("recv: %s\n", buf);
            sendto(sockfd, buf, strlen(buf), 0, 
                        (struct sockaddr*)&client_addr, client_addr_len);
        }  
    }

    return 0;
}
#endif

int main(int argc, char* argv[]){
    if (rte_eal_init(argc, argv) < 0) {
        rte_exit(EXIT_FAILURE, "Error with EAL initialization\n");
    }

    struct rte_mempool* mbuf_pool = rte_pktmbuf_pool_create("MBUF_POOL", NUM_MBUFS, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
    if (mbuf_pool == NULL){
        rte_exit(EXIT_FAILURE, "Error with mbuf pool creation\n");
    }

    // init
    ps_init_port(mbuf_pool);
    rte_eth_macaddr_get(gDpdkPortId, (struct rte_ether_addr*)gSrcMac);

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
        ring->in_ring = rte_ring_create("in ring", RING_SIZE, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);
    }
    if (ring->out_ring == NULL){
        ring->out_ring = rte_ring_create("out ring", RING_SIZE, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);
    }

    // mult thread
    lcore_id = rte_get_next_lcore(lcore_id, 1, 0);
    rte_eal_remote_launch(ps_packet_process, mbuf_pool, lcore_id);
    
    lcore_id = rte_get_next_lcore(lcore_id, 1, 0);
    rte_eal_remote_launch(ps_udp_entry, mbuf_pool, lcore_id);
    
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
                rte_pktmbuf_free(tx_pkts[i]);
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
    }

    return 0;
}

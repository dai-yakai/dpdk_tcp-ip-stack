#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_ip.h>
#include <rte_udp.h>
#include <rte_ethdev.h>
#include <arpa/inet.h>
#include <stdio.h>

#include "ps_arp.h"
#include "ps_icmp.h"

#define ENABLE_SEND 1
#define ENABLE_ARP  1
#define ENABLE_ICMP 1


#define NUM_MBUFS (4096 - 1)
#define BURST_SIZE 32

int gDpdkPortId = 0;
static const char* gDPDKListenIp_uint32 = "192.168.137.225";

struct rte_mbuf* ps_send_udp(struct rte_mempool* mbuf_pool, unsigned char* data, uint16_t length);

#if ENABLE_SEND
static uint32_t gSrcIp;
static uint32_t gDstIp;
static uint8_t gSrcMac[RTE_ETHER_ADDR_LEN];
static uint8_t gDstMac[RTE_ETHER_ADDR_LEN];
static uint16_t gSrcPort;
static uint16_t gDstPort;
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


static void ps_encode_udp_pkt(uint8_t* msg, unsigned char* data, uint16_t length){
    // eth_hdr
    struct rte_ether_hdr* eth_hdr = (struct rte_ether_hdr*)msg;
    rte_memcpy(eth_hdr->d_addr.addr_bytes, gDstMac, RTE_ETHER_ADDR_LEN);
    rte_memcpy(eth_hdr->s_addr.addr_bytes, gSrcMac, RTE_ETHER_ADDR_LEN);
    eth_hdr->ether_type = htons(RTE_ETHER_TYPE_IPV4);
    
    // ip_hdr
    struct rte_ipv4_hdr* ip_hdr = (struct rte_ipv4_hdr*)(msg + sizeof(struct rte_ether_hdr));
    ip_hdr->dst_addr = gDstIp;
    ip_hdr->src_addr = gSrcIp;
    ip_hdr->version_ihl = 0x45;
    ip_hdr->type_of_service = 0;
    ip_hdr->total_length = htons(length - sizeof(struct rte_ether_hdr));
    ip_hdr->packet_id = 0;
    ip_hdr->fragment_offset = 0;
    ip_hdr->time_to_live = 225;
    ip_hdr->next_proto_id = IPPROTO_UDP;

    ip_hdr->hdr_checksum = 0;
    ip_hdr->hdr_checksum = rte_ipv4_cksum(ip_hdr);
    
    // udp_hdr
    struct rte_udp_hdr* udp_hdr = (struct rte_udp_hdr*)(msg + sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr));
    udp_hdr->src_port = gSrcPort;
    udp_hdr->dst_port = gDstPort;

    uint16_t udp_len = length - sizeof(struct rte_ether_hdr) - sizeof(struct rte_ipv4_hdr) - sizeof(struct rte_udp_hdr);
    udp_hdr->dgram_len = htons(udp_len + sizeof(struct rte_udp_hdr));
    
    rte_memcpy((uint8_t*)(udp_hdr + 1), data, udp_len);

    udp_hdr->dgram_cksum = 0;
    udp_hdr->dgram_cksum = rte_ipv4_udptcp_cksum(ip_hdr, udp_hdr);
}

struct rte_mbuf* ps_send_udp(struct rte_mempool* mbuf_pool, unsigned char* data, uint16_t length){
    // MAC(14) + IP(20) + UDP(8)
    const unsigned total_len = length + 34;

    struct rte_mbuf* mbuf = rte_pktmbuf_alloc(mbuf_pool);
    if (!mbuf){
        rte_exit(EXIT_FAILURE, "rte_pktmbuf_alloc FAILE\n");

        return NULL;
    }
    mbuf->pkt_len = total_len;
    mbuf->data_len = total_len;

    uint8_t* pktdata = rte_pktmbuf_mtod(mbuf, uint8_t*);

    ps_encode_udp_pkt(pktdata, data, total_len);

    return mbuf;
}


int main(int argc, char* argv[]){
    if (rte_eal_init(argc, argv) < 0) {
        rte_exit(EXIT_FAILURE, "Error with EAL initialization\n");
    }

    struct rte_mempool* mbuf_pool = rte_pktmbuf_pool_create("MBUF_POOL", NUM_MBUFS, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
    if (mbuf_pool == NULL){
        rte_exit(EXIT_FAILURE, "Error with mbuf pool creation\n");
    }

    ps_init_port(mbuf_pool);

    rte_eth_macaddr_get(gDpdkPortId, (struct rte_ether_addr*)gSrcMac);

    while(1){
        struct rte_mbuf* pkts[BURST_SIZE];
        unsigned num_recv = rte_eth_rx_burst(gDpdkPortId, 0, pkts, BURST_SIZE);
        if (num_recv > BURST_SIZE){
            rte_exit(EXIT_FAILURE, "Error: Received more packets than burst size\n");
        }

        unsigned i = 0;
        for (i = 0; i < num_recv; i++){
            struct rte_ether_hdr* eth_hdr = rte_pktmbuf_mtod(pkts[i], struct rte_ether_hdr*);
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
                    struct rte_mbuf* arp_buf = ps_send_arp(mbuf_pool, gSrcMac, arp_hdr->arp_data.arp_sha.addr_bytes, 
                        arp_hdr->arp_data.arp_tip, arp_hdr->arp_data.arp_sip);
                    rte_eth_tx_burst(gDpdkPortId, 0, &arp_buf, 1);
                    rte_pktmbuf_free(arp_buf);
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
                rte_eth_tx_burst(gDpdkPortId, 0, &txbuf, 1);
                // rte_pktmbuf_free(txbuf);
#endif

                rte_pktmbuf_free(pkts[i]);
            }
#if ENABLE_ARP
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

                    rte_eth_tx_burst(gDpdkPortId, 0, &mbuf, 1);    
                }
            }
#endif   
        }
    }

    return 0;
}

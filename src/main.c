#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_ip.h>
#include <rte_udp.h>
#include <arpa/inet.h>
#include <stdio.h>


#define NUM_MBUFS (4096 - 1)
#define BURST_SIZE 32

int gDpdkPortId = 0;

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
    const int num_tx_queues = 0;
    struct rte_eth_conf port_conf = port_conf_default;
    rte_eth_dev_configure(gDpdkPortId, num_rx_queues, num_tx_queues, &port_conf);

    if (rte_eth_rx_queue_setup(gDpdkPortId, 0, 128, 
        rte_eth_dev_socket_id(gDpdkPortId), NULL, mbuf_pool) < 0){
        rte_exit(EXIT_FAILURE, "Could not setup RX queue\n");
    }

    if (rte_eth_dev_start(gDpdkPortId) < 0){
        rte_exit(EXIT_FAILURE, "Could not start port\n");
    }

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

    while(1){
        struct rte_mbuf* pkts[BURST_SIZE];
        unsigned num_recv = rte_eth_rx_burst(gDpdkPortId, 0, pkts, BURST_SIZE);
        if (num_recv > BURST_SIZE){
            rte_exit(EXIT_FAILURE, "Error: Received more packets than burst size\n");
        }

        unsigned i = 0;
        for (i = 0; i < num_recv; i++){
            struct rte_ether_hdr* eth_hdr = rte_pktmbuf_mtod(pkts[i], struct rte_ether_hdr*);
            if (eth_hdr->ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)){
                continue;
            }

            struct rte_ipv4_hdr* ipv4_hdr = rte_pktmbuf_mtod_offset(pkts[i], struct rte_ipv4_hdr*, sizeof(struct rte_ether_hdr));
            if (ipv4_hdr->next_proto_id == IPPROTO_UDP){
                struct rte_udp_hdr* udp_hdr = 
                    (struct rte_udp_hdr*)((unsigned char*)ipv4_hdr + sizeof(struct rte_ipv4_hdr));
            
                if (udp_hdr->src_port != ntohs(8888)){
                    continue;
                }
                uint16_t length = ntohs(udp_hdr->dgram_len);
                *((char*)udp_hdr + length) = '\0';

                struct in_addr addr;
                addr.s_addr = ipv4_hdr->src_addr;
                printf("src: %s: %d\n", inet_ntoa(addr), ntohs(udp_hdr->src_port));
                addr.s_addr = ipv4_hdr->dst_addr;
                printf("dst: %s: %d\n", inet_ntoa(addr), ntohs(udp_hdr->dst_port));
                printf("payload: %s\n", (char*)(udp_hdr + 1));

                rte_pktmbuf_free(pkts[i]);
            }
            
        }
    }

    return 0;
}
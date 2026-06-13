#include "ps_timer.h"

void arp_request_timer_cb(__attribute__((unused)) struct rte_timer *tim,
	  __attribute__((unused)) void *arg){

    struct rte_mempool* mbuf_pool = (struct rte_mempool*)arg;
    t_ps_inout_ringbuffer* ring = ps_get_inout_ringbuffer();

    int i = 0;
    struct in_addr addr;
    inet_pton(AF_INET, gDPDKListenIp_uint32, &addr);
    
    for (i = 1; i <= 254; i++){
        uint32_t dsip = (addr.s_addr & 0x00FFFFFF) | (0xFF000000 & (i << 24));
        uint8_t* dstmac = ps_ip_get_mac(dsip);
        struct rte_mbuf* arp_buf;
        if (dstmac == NULL){
            // broadcase arp pkt
            // ARP_HDR   FF:FF:FF:FF:FF:FF
            // ETHER     00:00:00:00:00:00
            arp_buf = ps_send_arp_broadcase(mbuf_pool, RTE_ARP_OP_REQUEST, gSrcMac, 
                    addr.s_addr, dsip);
        }else {
            arp_buf = ps_send_arp(mbuf_pool, RTE_ARP_OP_REQUEST, gSrcMac, dstmac, 
                    addr.s_addr, dsip);
        }

        // rte_eth_tx_burst(gDpdkPortId, 0, &arp_buf, 1);
        rte_ring_mp_enqueue_burst(ring->out_ring, (void**)&arp_buf, 1, NULL);
    }

    return;
}
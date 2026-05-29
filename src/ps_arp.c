#include "ps_arp.h"

int ps_encode_arp_pkt(uint8_t* msg, uint8_t* src_mac, 
    uint8_t* dst_mac, uint32_t sip, uint32_t dip){

    // eth_hdr
    struct rte_ether_hdr* eth_hdr = (struct rte_ether_hdr*)msg;
    rte_memcpy(eth_hdr->d_addr.addr_bytes, dst_mac, RTE_ETHER_ADDR_LEN);
    rte_memcpy(eth_hdr->s_addr.addr_bytes, src_mac, RTE_ETHER_ADDR_LEN);
    eth_hdr->ether_type = htons(RTE_ETHER_TYPE_ARP);

    // arp
    struct rte_arp_hdr* arp_hdr = (struct rte_arp_hdr*)(eth_hdr + 1);
    arp_hdr->arp_hardware = htons(1);
    arp_hdr->arp_protocol = htons(RTE_ETHER_TYPE_IPV4);
    arp_hdr->arp_hlen = RTE_ETHER_ADDR_LEN;
    arp_hdr->arp_plen = sizeof(uint32_t);
    arp_hdr->arp_opcode = htons(2);

    rte_memcpy(arp_hdr->arp_data.arp_sha.addr_bytes, src_mac, RTE_ETHER_ADDR_LEN);
    rte_memcpy(arp_hdr->arp_data.arp_tha.addr_bytes, dst_mac, RTE_ETHER_ADDR_LEN);
    arp_hdr->arp_data.arp_sip = sip;
    arp_hdr->arp_data.arp_tip = dip;
    // rte_memcpy(arp_hdr->arp_data.arp_sip, sip, sizeof(uint32_t));
    // rte_memcpy(arp_hdr->arp_data.arp_tip, dip, sizeof(uint32_t));

    // success
    return 0;
}

struct rte_mbuf* ps_send_arp(struct rte_mempool* mbuf_pool, uint8_t* src_mac, 
    uint8_t* dst_mac, uint32_t sip, uint32_t dip){
    
    const unsigned total_length = sizeof(struct rte_ether_hdr) + sizeof(struct rte_arp_hdr);
    struct rte_mbuf* mbuf = rte_pktmbuf_alloc(mbuf_pool);
    if (!mbuf){
        rte_exit(EXIT_FAILURE, "rte_pktmbuf_alloc FAILE\n");
    }

    mbuf->pkt_len = total_length;
    mbuf->data_len = total_length;

    uint8_t* pkt_data = rte_pktmbuf_mtod(mbuf, uint8_t*);

    ps_encode_arp_pkt(pkt_data, src_mac, dst_mac, sip, dip);

    return mbuf;
}
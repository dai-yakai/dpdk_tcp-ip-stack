#include "ps_icmp.h"

struct rte_mbuf* ps_send_icmp(struct rte_mempool* mbuf_pool,
    uint8_t* src_mac, uint8_t* dst_mac, uint32_t sip, uint32_t dip, uint16_t icmp_ident, uint16_t icmp_seq_nb){
    
    const unsigned total_length = sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr) + sizeof(struct rte_icmp_hdr);
    struct rte_mbuf* mbuf = rte_pktmbuf_alloc(mbuf_pool);
    if (!mbuf){
        rte_exit(EXIT_FAILURE, "rte_pktmbuf_alloc FAILE\n");
    }

    mbuf->pkt_len = total_length;
    mbuf->data_len = total_length;

    uint8_t* pkt_data = rte_pktmbuf_mtod(mbuf, uint8_t*);

    ps_encode_icmp_pkt(pkt_data, src_mac, dst_mac, sip, dip, icmp_ident, icmp_seq_nb);

    return mbuf;
}


int ps_encode_icmp_pkt(uint8_t* msg, uint8_t* src_mac, 
    uint8_t* dst_mac, uint32_t sip, uint32_t dip, uint16_t icmp_ident, uint16_t icmp_seq_nb){

    // eth_hdr
    struct rte_ether_hdr* eth_hdr = (struct rte_ether_hdr*)msg;
    rte_memcpy(eth_hdr->d_addr.addr_bytes, dst_mac, RTE_ETHER_ADDR_LEN);
    rte_memcpy(eth_hdr->s_addr.addr_bytes, src_mac, RTE_ETHER_ADDR_LEN);
    eth_hdr->ether_type = htons(RTE_ETHER_TYPE_IPV4);

    // ip_hdr
    struct rte_ipv4_hdr* ip_hdr = (struct rte_ipv4_hdr*)(msg + sizeof(struct rte_ether_hdr));
    ip_hdr->dst_addr = dip;
    ip_hdr->src_addr = sip;
    ip_hdr->version_ihl = 0x45;
    ip_hdr->type_of_service = 0;
    ip_hdr->total_length = htons(sizeof(struct rte_ipv4_hdr) + sizeof(struct rte_icmp_hdr));
    ip_hdr->packet_id = 0;
    ip_hdr->fragment_offset = 0;
    ip_hdr->time_to_live = 225;
    ip_hdr->next_proto_id = IPPROTO_ICMP;

    ip_hdr->hdr_checksum = 0;
    ip_hdr->hdr_checksum = rte_ipv4_cksum(ip_hdr);

    // ICMP
    struct rte_icmp_hdr* icmp_hdr = (struct rte_icmp_hdr*)(msg + sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr));
    icmp_hdr->icmp_type = RTE_IP_ICMP_ECHO_REPLY;
    icmp_hdr->icmp_code = 0;
    icmp_hdr->icmp_ident = icmp_ident;
    icmp_hdr->icmp_seq_nb = icmp_seq_nb;

    icmp_hdr->icmp_cksum = 0;
    // icmp_hdr->icmp_cksum = rte_ipv4_udptcp_cksum(ip_hdr, icmp_hdr);
    uint32_t cksum = rte_raw_cksum(icmp_hdr, sizeof(struct rte_icmp_hdr));
    icmp_hdr->icmp_cksum = (cksum == 0xffff) ? cksum : (uint16_t)~cksum;

    return 0;
}
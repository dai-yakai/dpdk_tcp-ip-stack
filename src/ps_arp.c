#include "ps_arp.h"

// arp table is singleton
t_ps_arp_table* global_arp_table = NULL;

// get mac according ip addr.
uint8_t* ps_ip_get_mac(uint32_t ip){
    t_ps_arp_entry* entry;
    t_ps_arp_table* table = ps_arp_table_instance();

    for (entry = table->head; entry != NULL; entry = entry->next){
        if (entry->ip == ip){
            return entry->mac;
        }
    }

    return NULL;
}

t_ps_arp_table* ps_arp_table_instance(void){
    if (global_arp_table == NULL){
        global_arp_table = rte_malloc("arp table", sizeof(t_ps_arp_table), 0);
        if (global_arp_table == NULL){
            rte_exit(EXIT_FAILURE, "global_arp_table malloc failed\n");
        }
        memset(global_arp_table, 0, sizeof(t_ps_arp_table));
    }

    return global_arp_table;
}

int ps_encode_arp_pkt(uint8_t* msg, int opcode, uint8_t* src_mac, 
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
    arp_hdr->arp_opcode = htons(opcode);

    rte_memcpy(arp_hdr->arp_data.arp_sha.addr_bytes, src_mac, RTE_ETHER_ADDR_LEN);
    rte_memcpy(arp_hdr->arp_data.arp_tha.addr_bytes, dst_mac, RTE_ETHER_ADDR_LEN);
    arp_hdr->arp_data.arp_sip = sip;
    arp_hdr->arp_data.arp_tip = dip;
    
    // success
    return 0;
}

struct rte_mbuf* ps_send_arp(struct rte_mempool* mbuf_pool, int opcode, uint8_t* src_mac, 
    uint8_t* dst_mac, uint32_t sip, uint32_t dip){
    
    const unsigned total_length = sizeof(struct rte_ether_hdr) + sizeof(struct rte_arp_hdr);
    struct rte_mbuf* mbuf = PS_PKTMBUF_ALLOC(mbuf_pool);
    if (mbuf == NULL){
        rte_exit(EXIT_FAILURE, "ps_send_arp: rte_pktmbuf_alloc FAILE\n");
    }

    mbuf->pkt_len = total_length;
    mbuf->data_len = total_length;

    uint8_t* pkt_data = rte_pktmbuf_mtod(mbuf, uint8_t*);

    ps_encode_arp_pkt(pkt_data, opcode, src_mac, dst_mac, sip, dip);

    return mbuf;
}

// send broadcast arp pkg
int ps_encode_arp_pkt_broadcase(uint8_t* msg, int opcode, uint8_t* src_mac, 
    uint32_t sip, uint32_t dip){

    // eth_hdr
    uint8_t dst_mac[RTE_ETHER_ADDR_LEN] = {0x0};
    memset(dst_mac, 0xFF, sizeof(dst_mac));
    struct rte_ether_hdr* eth_hdr = (struct rte_ether_hdr*)msg;
    rte_memcpy(eth_hdr->d_addr.addr_bytes, dst_mac, RTE_ETHER_ADDR_LEN);
    rte_memcpy(eth_hdr->s_addr.addr_bytes, src_mac, RTE_ETHER_ADDR_LEN);
    eth_hdr->ether_type = htons(RTE_ETHER_TYPE_ARP);

    // arp
    memset(dst_mac, 0x00, sizeof(dst_mac));
    struct rte_arp_hdr* arp_hdr = (struct rte_arp_hdr*)(eth_hdr + 1);
    arp_hdr->arp_hardware = htons(1);
    arp_hdr->arp_protocol = htons(RTE_ETHER_TYPE_IPV4);
    arp_hdr->arp_hlen = RTE_ETHER_ADDR_LEN;
    arp_hdr->arp_plen = sizeof(uint32_t);
    arp_hdr->arp_opcode = htons(opcode);

    rte_memcpy(arp_hdr->arp_data.arp_sha.addr_bytes, src_mac, RTE_ETHER_ADDR_LEN);
    rte_memcpy(arp_hdr->arp_data.arp_tha.addr_bytes, dst_mac, RTE_ETHER_ADDR_LEN);
    arp_hdr->arp_data.arp_sip = sip;
    arp_hdr->arp_data.arp_tip = dip;
    
    // success
    return 0;
}


struct rte_mbuf* ps_send_arp_broadcase(struct rte_mempool* mbuf_pool, int opcode, uint8_t* src_mac, 
    uint32_t sip, uint32_t dip){
    
    const unsigned total_length = sizeof(struct rte_ether_hdr) + sizeof(struct rte_arp_hdr);
    struct rte_mbuf* mbuf = PS_PKTMBUF_ALLOC(mbuf_pool);
    if (!mbuf){
        uint32_t avail = rte_mempool_avail_count(mbuf_pool);
        uint32_t in_use = rte_mempool_in_use_count(mbuf_pool);

        rte_exit(EXIT_FAILURE,
            "rte_pktmbuf_alloc failed: pool=%s avail=%u in_use=%u total=%u rte_errno=%d (%s)\n",
            mbuf_pool->name,
            avail,
            in_use,
            avail + in_use,
            rte_errno,
            rte_strerror(rte_errno));
    }

    mbuf->pkt_len = total_length;
    mbuf->data_len = total_length;

    uint8_t* pkt_data = rte_pktmbuf_mtod(mbuf, uint8_t*);

    t_ps_arp_table* table = ps_arp_table_instance();
    t_ps_arp_entry* entry = rte_malloc("arp entry", sizeof(struct ps_arp_entry), 0);
    if (entry){
        memset(entry, 0, sizeof(struct ps_arp_entry));
        entry->ip = dip;
        memset(entry->mac, 0xFF, RTE_ETHER_ADDR_LEN);
        entry->status = ARP_ENTRY_STATUS_INCOMPLETE;

        LL_ADD(table, entry);
        table->count++;
    }
    ps_encode_arp_pkt_broadcase(pkt_data, opcode, src_mac, sip, dip);

    return mbuf;
}


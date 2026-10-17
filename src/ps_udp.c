#include "ps_udp.h"
#include "ps_dns.h"

extern t_ps_local_host_link* lhost;

void ps_encode_udp_pkt(uint8_t* msg, unsigned char* data, uint16_t length, 
    uint32_t sip, uint16_t sport, uint8_t* smac,
    uint32_t dip, uint16_t dport, uint8_t* dmac){
    // eth_hdr
    struct rte_ether_hdr* eth_hdr = (struct rte_ether_hdr*)msg;
    rte_memcpy(eth_hdr->d_addr.addr_bytes, dmac, RTE_ETHER_ADDR_LEN);
    rte_memcpy(eth_hdr->s_addr.addr_bytes, smac, RTE_ETHER_ADDR_LEN);
    eth_hdr->ether_type = htons(RTE_ETHER_TYPE_IPV4);
    
    // ip_hdr
    struct rte_ipv4_hdr* ip_hdr = (struct rte_ipv4_hdr*)(msg + sizeof(struct rte_ether_hdr));
    ip_hdr->dst_addr = dip;
    ip_hdr->src_addr = sip;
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
    udp_hdr->src_port = sport;
    udp_hdr->dst_port = dport;

    uint16_t udp_len = length - sizeof(struct rte_ether_hdr) - sizeof(struct rte_ipv4_hdr) - sizeof(struct rte_udp_hdr);
    udp_hdr->dgram_len = htons(udp_len + sizeof(struct rte_udp_hdr));

    rte_memcpy((uint8_t*)(udp_hdr + 1), data, udp_len);

    udp_hdr->dgram_cksum = 0;
    udp_hdr->dgram_cksum = rte_ipv4_udptcp_cksum(ip_hdr, udp_hdr);
}

struct rte_mbuf* ps_send_udp(struct rte_mempool* mbuf_pool, unsigned char* data, uint16_t length,
    uint32_t sip, uint16_t sport, uint8_t* smac,
    uint32_t dip, uint16_t dport, uint8_t* dmac){

    // MAC(14) + IP(20) + UDP(8)
    const unsigned total_len =
        length +
        sizeof(struct rte_ether_hdr) +
        sizeof(struct rte_ipv4_hdr) +
        sizeof(struct rte_udp_hdr);

    struct rte_mbuf* mbuf = PS_PKTMBUF_ALLOC(mbuf_pool);
    if (!mbuf){
        rte_exit(EXIT_FAILURE, "ps_send_udp: rte_pktmbuf_alloc FAILE\n");

        return NULL;
    }
    mbuf->pkt_len = total_len;
    mbuf->data_len = total_len;

    uint8_t* pktdata = rte_pktmbuf_mtod(mbuf, uint8_t*);

    ps_encode_udp_pkt(pktdata, data, total_len, sip, sport, smac, dip, dport, dmac);

    return mbuf;
}

extern struct rte_mempool* udp_offload_pool;
extern struct rte_mempool* udp_data_pool;

int ps_udp_process(void* arg){
    struct rte_mbuf* udp_mbuf = (struct rte_mbuf*)arg;

    struct rte_ipv4_hdr* ipv4_hdr = rte_pktmbuf_mtod_offset(udp_mbuf, struct rte_ipv4_hdr*, sizeof(struct rte_ether_hdr));

    struct rte_udp_hdr* udp_hdr = 
        (struct rte_udp_hdr*)((unsigned char*)ipv4_hdr + sizeof(struct rte_ipv4_hdr));
    
    // process DNS
    // if (ntohs(udp_hdr->dst_port) == 53)    ps_dns_process(udp_mbuf);

    t_ps_local_host* local_host = ps_get_hostinfo_from_ip_port(ipv4_hdr->dst_addr, udp_hdr->dst_port, ipv4_hdr->next_proto_id);
    if(local_host == NULL){
        if (ntohs(udp_hdr->dst_port) == 4433){
            // printf("local_host == NULL\n");
        }
        PS_PKTMBUF_FREE(udp_mbuf);
        return -1;
    }

    // struct s_ps_udp_offload* offload = rte_malloc("offload", sizeof(t_ps_offload), 0);
    // if (offload == NULL){
    //     PS_PKTMBUF_FREE(udp_mbuf);
    //     return -1;
    // }
    t_ps_offload* offload = NULL;

    if (rte_mempool_get(udp_offload_pool, (void **)&offload) < 0) {
        printf("ps_udp_process mempool malloc offlad error\n");
        return -1;
    }

    offload->dip = ipv4_hdr->dst_addr;
    offload->dport = udp_hdr->dst_port;
    offload->sip = ipv4_hdr->src_addr;
    offload->sport = udp_hdr->src_port;

    offload->protocal = IPPROTO_UDP;
    offload->total_len = ntohs(udp_hdr->dgram_len);

    // offload->data = rte_malloc("udp offload data", offload->total_len - sizeof(struct rte_udp_hdr), 0);
    // if (offload->data == NULL){
    //     PS_PKTMBUF_FREE(udp_mbuf);
    //     rte_mempool_put(udp_offload_pool, offload);
    //     return -1;
    // }


    if (rte_mempool_get(udp_data_pool, (void **)&offload->data) < 0) {
        printf("ps_udp_process mempool malloc offlad data error\n");
        rte_mempool_put(udp_offload_pool, offload);
        return -1;
    }

    uint16_t data_len = offload->total_len - sizeof(struct rte_udp_hdr);
    rte_memcpy(offload->data, (uint8_t*)(udp_hdr + 1), data_len);

    // push into recv_buffer
    int ret = rte_ring_mp_enqueue(local_host->recv_buffer, offload);
    if (ret != 0){
        printf("error in ps_usp_process:%d\n", rte_ring_count(local_host->recv_buffer));
        rte_mempool_put(udp_data_pool, offload->data);
        rte_mempool_put(udp_offload_pool, offload);
        PS_PKTMBUF_FREE(udp_mbuf);
        return ret; 
    }

    t_ps_tcp_table* table = ps_get_tcp_table_instance();
    struct eventpoll* ep = table->epoll_set->head;
    for (; ep != NULL; ep = ep->next){
        // TODO?
        // printf("established fin block fd: %d\n", block->fd);
        epoll_event_cb(ep, local_host->fd, EPOLLIN);
    }

    if (!local_host->non_block) {
        pthread_mutex_lock(&local_host->mutex);
        pthread_cond_signal(&local_host->cond);
        pthread_mutex_unlock(&local_host->mutex);
    }

    // pthread_mutex_lock(&local_host->mutex);
    // pthread_cond_signal(&local_host->cond);
    // pthread_mutex_unlock(&local_host->mutex);

    PS_PKTMBUF_FREE(udp_mbuf);

    return 0;
}

// offload -> rInst->out_buffer 
int ps_udp_out(struct rte_mempool* mbuf_pool){
    t_ps_local_host* host;
    for (host = lhost->head; host != NULL; host = host->next){
        t_ps_offload* offload;
        int nb_send = rte_ring_mc_dequeue(host->send_buffer, (void**)&offload);
        if (nb_send < 0)    continue;

        uint16_t data_len = offload->total_len - sizeof(struct rte_udp_hdr);
        uint8_t* dstmac = ps_ip_get_mac(offload->dip);
        if (dstmac == NULL){
            struct rte_mbuf* arp_buf = ps_send_arp_broadcase(mbuf_pool, RTE_ARP_OP_REQUEST, gSrcMac, offload->sip, offload->dip);
        
            t_ps_inout_ringbuffer* ring = ps_get_inout_ringbuffer();
            rte_ring_mp_enqueue_burst(ring->out_ring, (void**)&arp_buf, 1, NULL);

            rte_ring_mp_enqueue(host->send_buffer, offload);
        } else{
            struct rte_mbuf* udp_buf = ps_send_udp(mbuf_pool, offload->data, data_len, 
                offload->sip, offload->sport, host->local_mac, offload->dip, offload->dport, dstmac);
        
            t_ps_inout_ringbuffer* ring = ps_get_inout_ringbuffer();
            int ret = rte_ring_mp_enqueue_burst(ring->out_ring, (void**)&udp_buf, 1, NULL);
            if (ret == 0){
                printf("error i udp_out:%d\n", rte_ring_count(ring->out_ring));
            }
            // rte_free(offload->data);
            // rte_free(offload);
        }
    }

    return 0;
}
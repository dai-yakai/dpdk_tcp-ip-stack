#include "ps_tcp.h"

t_ps_tcp_table* tcp_table_inst = NULL;
t_ps_timer_wheel tcp_timer_wheel;
t_ps_timer_wheel arp_timer_wheel;
struct rte_mempool* tcp_mbuf_pool = NULL;

static uint32_t tcp_ring_id = 0;


// response ack
// must update block->rcv_nxt and block->snd_nxt before excuting the function
static int ps_tcp_send_ack_pkt(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr){
    if (block->delayed_ack_pending){
        ps_timer_del(&tcp_timer_wheel, &block->delayed_ack_timer);
        block->delayed_ack_pending = 0;
        block->delayed_ack_count = 0;
    }
    
    t_ps_tcp_fragment* ack_fragment = rte_malloc("ps tcp ack fragment", sizeof(t_ps_tcp_fragment), 0);
    if (ack_fragment == NULL){
        printf("ps_tcp_handle_status_established: rte_malloc error\n");
        return -1;
    }
    memset(ack_fragment, 0, sizeof(t_ps_tcp_fragment));
    ack_fragment->dst_port = tcp_hdr->src_port;
    ack_fragment->src_port = tcp_hdr->dst_port;

    ack_fragment->sent_seq = block->snd_nxt;
    ack_fragment->recv_ack = block->rcv_nxt;

    ack_fragment->tcp_flags = RTE_TCP_ACK_FLAG;
    ack_fragment->rx_win = PS_TCP_INIT_WINDOW;
    ack_fragment->data_off = 0x50;
    ack_fragment->data = NULL;
    ack_fragment->data_len = 0;

    rte_ring_mp_enqueue(block->send_buffer, (void*)ack_fragment);
        
    return 0;
}

//////////////////////////////////////////////////////////////////////
/*
    * timeout callback function for tcp stack
*/ 
static int ps_tcp_send_keep_alive_pkt(struct rte_mempool* pool, t_ps_tcp_ctl_block* block){
    if (block->status != PS_STATUS_ESTABLISHED) {
        return -1;
    }

    uint8_t* dstmac = ps_ip_get_mac(block->sip);
    if (dstmac == NULL) {
        struct rte_mbuf* arp_buf = ps_send_arp_broadcase(
            pool,
            RTE_ARP_OP_REQUEST,
            gSrcMac,
            block->dip,
            block->sip
        );

        if (arp_buf != NULL) {
            t_ps_inout_ringbuffer* ring = ps_get_inout_ringbuffer();
            rte_ring_mp_enqueue_burst(ring->out_ring, (void**)&arp_buf, 1, NULL);
        }

        return -1;
    }

    if (memcmp(dstmac, broadcast_mac, RTE_ETHER_ADDR_LEN) == 0) {
        return -1;
    }

    t_ps_tcp_fragment* fragment = rte_malloc("ps tcp keepalive fragment", sizeof(t_ps_tcp_fragment), 0);
    if (fragment == NULL) {
        return -1;
    }
    memset(fragment, 0, sizeof(t_ps_tcp_fragment));

    fragment->src_port = block->dport;
    fragment->dst_port = block->sport;

    fragment->sent_seq = block->snd_nxt - 1;
    fragment->recv_ack = block->rcv_nxt;

    fragment->tcp_flags = RTE_TCP_ACK_FLAG;
    fragment->rx_win = PS_TCP_INIT_WINDOW;
    fragment->data_off = 0x50;
    fragment->option_len = 0;
    fragment->data = NULL;
    fragment->data_len = 0;
    fragment->tcp_urp = 0;

    struct rte_mbuf* tcp_buf = ps_send_tcp(
        pool,
        block->dip,
        gSrcMac,
        block->sip,
        dstmac,
        fragment
    );

    rte_free(fragment);

    if (tcp_buf == NULL) {
        return -1;
    }

    t_ps_inout_ringbuffer* ring = ps_get_inout_ringbuffer();
    int ret = rte_ring_mp_enqueue_burst(
        ring->out_ring,
        (void**)&tcp_buf,
        1,
        NULL
    );

    if (ret <= 0) {
        rte_pktmbuf_free(tcp_buf);
        return -1;
    }

    return 0;
}

// empty ---> return 1
int ps_is_accept_queue_empty(){
    t_ps_tcp_table* table = ps_get_tcp_table_instance();
    t_ps_tcp_ctl_block* iter;
    for (iter = table->tcp_block_link->head; iter != NULL; iter = iter->next){
        if (iter->fd == -1){
            return 0;
        }
    } 

    return 1;
}


void ps_tcp_keepalive_timeout(void *arg){
    t_ps_tcp_ctl_block *block = (t_ps_tcp_ctl_block *)arg;

    if (block->status != PS_STATUS_ESTABLISHED) {
        return;
    }

    if (block->keep_alive_probes >= PS_TCP_KEEPALIVE_MAX_PROBES) {
        block->status = PS_STATUS_CLOSED;
        return;
    }

    ps_tcp_send_keep_alive_pkt(tcp_mbuf_pool, block);
    block->keep_alive_probes++;

    ps_timer_mod(&tcp_timer_wheel, &block->keep_alive_timer, PS_TCP_KEEPALIVE_INTERVAL_MS);
}


// retransmit the head of rtxq
static int ps_tcp_retransmit_rtxq_head(t_ps_tcp_ctl_block *block){
    if (block->recvq_head == NULL) {
        return -1;
    }

    t_ps_tcp_fragment *fragment = block->recvq_head->frag;

    uint8_t *dstmac = ps_ip_get_mac(block->sip);
    if (dstmac == NULL ||
        memcmp(dstmac, broadcast_mac, RTE_ETHER_ADDR_LEN) == 0) {
        return -1;
    }

    struct rte_mbuf *tcp_buf = ps_send_tcp(tcp_mbuf_pool,
        block->dip,
        gSrcMac,
        block->sip,
        dstmac,
        fragment);

    if (tcp_buf == NULL) {
        return -1;
    }

    t_ps_inout_ringbuffer *ring = ps_get_inout_ringbuffer();
    int ret = rte_ring_mp_enqueue_burst(
        ring->out_ring,
        (void **)&tcp_buf,
        1,
        NULL
    );

    if (ret <= 0) {
        rte_pktmbuf_free(tcp_buf);
        return -1;
    }

    return 0;
}

void ps_tcp_retransmit_timeout(void* arg){
    t_ps_tcp_ctl_block *block = (t_ps_tcp_ctl_block *)arg;
    if (block->recvq_head == NULL)          return;
    if (block->status == PS_STATUS_CLOSED)  return;
    if (block->retransmit_count > PS_TCP_RETRANSMIT_MAX){

        block->status = PS_STATUS_CLOSED;
        return;
    }

    ps_tcp_congestion_control(block, PS_TCP_CC_TIMEOUT);

    if (ps_tcp_retransmit_rtxq_head(block) == 0) {
        block->retransmit_count++;
    }

    if (block->rto_ms < PS_TCP_RTO_MAX_MS / 2) {
        block->rto_ms *= 2;
    } else {
        block->rto_ms = PS_TCP_RTO_MAX_MS;
    }

    ps_timer_mod(&tcp_timer_wheel,
        &block->retransmit_timer,
        block->rto_ms);
}

void ps_tcp_time_wait_timeout(void* arg){
    t_ps_tcp_ctl_block *block = (t_ps_tcp_ctl_block *)arg;
    block->status = PS_STATUS_CLOSED;

    ps_tcp_destroy_block(block);

    // printf("time wait cb success\n");
}

// delay ack timer
void ps_tcp_delayed_ack(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr){
    block->delayed_ack_count++;

    if (block->delayed_ack_count >= 2) {
        ps_tcp_send_ack_pkt(block, tcp_hdr);
        return;
    }

    block->delayed_ack_pending = 1;
    ps_timer_mod(&tcp_timer_wheel,
                &block->delayed_ack_timer,
                10);
}



static void ps_tcp_send_persist_probe(t_ps_tcp_ctl_block* block){
    t_ps_tcp_fragment *probe = rte_malloc("persist probe", sizeof(t_ps_tcp_fragment), 0);
    if (probe == NULL) {
        rte_exit(EXIT_FAILURE, "rte_malloc persist node error in ps_tcp_send_persist_probe\n");
        return;
    }
    memset(probe, 0, sizeof(*probe));

    probe->src_port = block->dport;
    probe->dst_port = block->sport;

    probe->sent_seq = block->snd_una;
    probe->recv_ack = block->rcv_nxt;

    probe->tcp_flags = RTE_TCP_ACK_FLAG | RTE_TCP_PSH_FLAG;
    probe->rx_win = block->rcv_wnd;
    probe->data_off = 0x50;

    probe->data = rte_malloc("persist probe data", 1, 0);
    if (probe->data == NULL) {
        rte_free(probe);
        rte_exit(EXIT_FAILURE, "rte_malloc persist node error in ps_tcp_send_persist_probe\n");
        return;
    }

    probe->data[0] = 0;
    probe->data_len = 1;
    probe->is_persist_probe = 1;

    rte_ring_mp_enqueue(block->send_buffer, probe);
}

void ps_tcp_persist_timeout(void* arg){
    t_ps_tcp_ctl_block* block = (t_ps_tcp_ctl_block *)arg;

    if (block->status != PS_STATUS_ESTABLISHED && block->status != PS_STATUS_CLOSE_WAIT) {
        block->persist_active = 0;
        return;
    }

    if (block->snd_wnd > 0){
        block->persist_active = 0;
        ps_timer_del(&tcp_timer_wheel, &block->persist_timer);
        return;
    }

    ps_tcp_send_persist_probe(block);
    block->persist_probe_count++;

    if (block->persist_rto_ms < PS_TCP_PERSIST_MAX_MS / 2) {
        block->persist_rto_ms *= 2;
    } else {
        block->persist_rto_ms = PS_TCP_PERSIST_MAX_MS;
    }

    ps_timer_mod(&tcp_timer_wheel, &block->persist_timer, block->persist_rto_ms);
}

/*****
 * 
 * TOOL function
 * 
 * 
 */

// return the len of seq consumed by a fragment
static uint32_t ps_tcp_fragment_seq_len(t_ps_tcp_fragment* fragment){
    uint32_t len = fragment->data_len;
    if (fragment->tcp_flags & RTE_TCP_SYN_FLAG) len++;
    if (fragment->tcp_flags & RTE_TCP_FIN_FLAG) len++;

    return len;
}

static uint32_t ps_tcp_tcp_hdr_seq_len(struct rte_tcp_hdr* tcp_hdr, uint32_t total_len){
    uint8_t hdr_len = tcp_hdr->data_off >> 4;
    int data_len = total_len - hdr_len * 4;

    uint32_t len = data_len;
    if (tcp_hdr->tcp_flags & RTE_TCP_SYN_FLAG)  len++;
    if (tcp_hdr->tcp_flags & RTE_TCP_FIN_FLAG)  len++;

    return len;
}

// recv buffer to application layer
static int ps_tcp_send_recv_buffer(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr, int total_len){
    uint8_t hdr_len = tcp_hdr->data_off >> 4;
    int data_len = total_len - hdr_len * 4;
    
    t_ps_tcp_fragment* rfragment = rte_malloc("ps tcp recv fragment", sizeof(t_ps_tcp_fragment), 0);
    if (rfragment == NULL){
        printf("ps_tcp_handle_status_established: rte_malloc error\n");
        return -1;
    }
    memset(rfragment, 0, sizeof(t_ps_tcp_fragment));

    rfragment->dst_port = ntohs(tcp_hdr->dst_port);
    rfragment->src_port = ntohs(tcp_hdr->src_port);
    

    if (data_len > 0){
        uint8_t* data = (uint8_t*)tcp_hdr + hdr_len * 4;
        rfragment->data =rte_malloc("rfragment data", data_len + 1, 0);
        if (rfragment->data == NULL){
            rte_free(rfragment);
            printf("ps_tcp_handle_status_established: rte_malloc rfragment error\n");
            return -1;
        }
        memset(rfragment->data, 0, data_len + 1);
        rte_memcpy(rfragment->data, data, data_len);
        rfragment->data_len = data_len;
    } else if (data_len == 0){
        rfragment->data_len = 0;
        rfragment->data = NULL;
    }

    pthread_mutex_lock(&block->mutex);
    int ret = rte_ring_mp_enqueue(block->recv_buffer, (void*)rfragment);
    if (ret == 0){
        pthread_cond_signal(&block->cond);
    }
    pthread_mutex_unlock(&block->mutex);
    return 0;
}

static struct rte_mbuf* ps_mbuf_deep_copy(struct rte_mbuf* src)
{
    uint32_t len = rte_pktmbuf_pkt_len(src);

    struct rte_mbuf* dst = rte_pktmbuf_alloc(src->pool);
    if (dst == NULL) {
        return NULL;
    }

    void* dst_data = rte_pktmbuf_append(dst, len);
    if (dst_data == NULL) {
        rte_pktmbuf_free(dst);
        return NULL;
    }

    rte_memcpy(dst_data, rte_pktmbuf_mtod(src, void*), len);

    dst->port = src->port;
    dst->ol_flags = src->ol_flags;
    dst->packet_type = src->packet_type;
    dst->l2_len = src->l2_len;
    dst->l3_len = src->l3_len;
    dst->l4_len = src->l4_len;

    return dst;
}

void ps_send_tcp_out_of_order_queue(t_ps_tcp_ctl_block* block, struct rte_mbuf* tcp_mbuf, uint32_t seq){

    t_ps_ooo_queue_node* new_node = rte_malloc("t_ps_ooo_queue_node", sizeof(t_ps_ooo_queue_node), 0);
    memset(new_node, 0, sizeof(t_ps_ooo_queue_node));
    new_node->seq = seq;

    new_node->pkt = ps_mbuf_deep_copy(tcp_mbuf);

    if (block->ooo_queue_head == NULL){
        block->ooo_queue_head = new_node;
        return;
    }

    if (block->ooo_queue_head->seq > seq){
        new_node->next = block->ooo_queue_head;
        block->ooo_queue_head = new_node;
        return;
    }
    if (block->ooo_queue_head->seq == seq){
        rte_pktmbuf_free(new_node->pkt);
        rte_free(new_node);
        return;
    }

    // in-order list
    t_ps_ooo_queue_node* node = block->ooo_queue_head;
    while(1){
        if (node->next == NULL || node->next->seq >= seq) break;
        node = node->next;
    }

    if (node->seq == seq){
        rte_pktmbuf_free(new_node->pkt);
        rte_free(new_node);
        return;
    }

    t_ps_ooo_queue_node* tmp = node->next;
    node->next = new_node;
    new_node->next = tmp;

    return;
}


int ps_tcp_handle_ooo_queue(t_ps_tcp_ctl_block* block, uint32_t expected_next_seq){
    while (block->ooo_queue_head != NULL &&
           PS_SEQ_LT(block->ooo_queue_head->seq, expected_next_seq)) {
        t_ps_ooo_queue_node* old = block->ooo_queue_head;
        block->ooo_queue_head = old->next;
        rte_pktmbuf_free(old->pkt);
        rte_free(old);
    }
    
    if (block->ooo_queue_head == NULL){
        return 0;
    }
    if (block->ooo_queue_head->seq != expected_next_seq){
        return 0;
    }

    

    while(block->ooo_queue_head != NULL){
        t_ps_ooo_queue_node* node = block->ooo_queue_head;
        if (expected_next_seq != node->seq) break;
        // send to recv_buffer
        struct rte_ipv4_hdr* ipv4_hdr = rte_pktmbuf_mtod_offset(node->pkt, struct rte_ipv4_hdr*, sizeof(struct rte_ether_hdr));
        struct rte_tcp_hdr* tcp_hdr = 
            (struct rte_tcp_hdr*)((unsigned char*)ipv4_hdr + sizeof(struct rte_ipv4_hdr));
        
        uint32_t ip_hdr_len = 20;
        int total_len = ntohs(ipv4_hdr->total_length) - ip_hdr_len;
        ps_tcp_send_recv_buffer(block, tcp_hdr, total_len);

        block->ooo_queue_head = node->next;
        
        uint8_t hdr_len = tcp_hdr->data_off >> 4;
        int data_len = total_len - hdr_len * 4;
        block->rcv_nxt += data_len;
        expected_next_seq = block->rcv_nxt;

        rte_pktmbuf_free(node->pkt);
        rte_free(node);
    }
    

    return 1;
}

void ps_encode_tcp_pkt(uint8_t* msg, 
    uint32_t sip, uint8_t* smac, uint32_t dip, uint8_t* dmac,
    t_ps_tcp_fragment* fragment){

    // eth_hdr
    struct rte_ether_hdr* eth_hdr = (struct rte_ether_hdr*)msg;
    rte_memcpy(eth_hdr->d_addr.addr_bytes, dmac, RTE_ETHER_ADDR_LEN);
    rte_memcpy(eth_hdr->s_addr.addr_bytes, smac, RTE_ETHER_ADDR_LEN);
    eth_hdr->ether_type = htons(RTE_ETHER_TYPE_IPV4);
    
    uint16_t tcp_len =
        sizeof(struct rte_tcp_hdr) +
        fragment->option_len * sizeof(uint32_t) +
        fragment->data_len;

    // ip_hdr
    struct rte_ipv4_hdr* ip_hdr = (struct rte_ipv4_hdr*)(msg + sizeof(struct rte_ether_hdr));
    ip_hdr->dst_addr = dip;
    ip_hdr->src_addr = sip;
    ip_hdr->version_ihl = 0x45;
    ip_hdr->type_of_service = 0;
    ip_hdr->total_length = htons(sizeof(struct rte_ipv4_hdr) + tcp_len);
    ip_hdr->packet_id = 0;
    ip_hdr->fragment_offset = 0;
    ip_hdr->time_to_live = 225;
    ip_hdr->next_proto_id = IPPROTO_TCP;

    ip_hdr->hdr_checksum = 0;
    ip_hdr->hdr_checksum = rte_ipv4_cksum(ip_hdr);
    
    // tcp_hdr
    struct rte_tcp_hdr* tcp_hdr = (struct rte_tcp_hdr*)(msg + sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr));
    tcp_hdr->src_port = fragment->src_port;
    tcp_hdr->dst_port = fragment->dst_port;
    tcp_hdr->sent_seq = htonl(fragment->sent_seq);
    tcp_hdr->recv_ack = htonl(fragment->recv_ack);
    tcp_hdr->rx_win = htons(fragment->rx_win);
    tcp_hdr->tcp_flags = fragment->tcp_flags;
    tcp_hdr->data_off = fragment->data_off;
    tcp_hdr->tcp_urp = fragment->tcp_urp;

    uint16_t option_bytes = fragment->option_len * sizeof(fragment->option[0]);

    if (option_bytes > 0) {
        rte_memcpy((uint8_t *)(tcp_hdr + 1), fragment->option, option_bytes);
    }


    if (fragment->data != NULL){
        uint16_t tcp_hdr_len = sizeof(struct rte_tcp_hdr) + fragment->option_len * sizeof(uint32_t);
        rte_memcpy((uint8_t *)tcp_hdr + tcp_hdr_len, fragment->data, fragment->data_len);
    }
    
    tcp_hdr->cksum = 0;
    tcp_hdr->cksum = rte_ipv4_udptcp_cksum(ip_hdr, tcp_hdr);
}


/**
 * 
 * sliding window interface
 *  
*/ 
// the len of data which has been sent but not received ack
static uint32_t ps_tcp_fight_size(t_ps_tcp_ctl_block* tcb){
    return tcb->snd_nxt - tcb->snd_una;
}

static uint32_t ps_tcp_send_allowed(t_ps_tcp_ctl_block* tcb){
    uint32_t fight = ps_tcp_fight_size(tcb);
    // the length of send window
    uint32_t win = tcb->snd_wnd < tcb->cwnd ? tcb->snd_wnd : tcb->cwnd;

    if (fight >= win){
        return 0;
    }

    return win - fight;
}


/**
 * the num of ack = cwnd / MSS
 * slow start(cwnd < ssthresh): 
 * congestion avoidance: 
 * fast retransmit:
 * fast recovery:
 * timerout: 
 */
static void ps_tcp_congestion_control(t_ps_tcp_ctl_block* block, e_ps_tcp_cc_event event){
    if (event == PS_TCP_CC_NEW_ACK) {
        // slow start
        block->dup_ack_count = 0;

        if (block->cwnd < block->ssthresh) {
            block->cwnd += block->mss;
        } else {
            // linear increase: per ack --> MSS / (cwnd / MSS)
            uint32_t inc = (block->mss * block->mss) / block->cwnd;
            if (inc == 0) {
                inc = 1;
            }
            block->cwnd += inc;
        }

        return;
    }

    if (event == PS_TCP_CC_DUP_ACK) {
        block->dup_ack_count++;

        if (block->dup_ack_count == PS_TCP_DUP_ACK_THRESH) {
            uint32_t flight = ps_tcp_fight_size(block);

            block->ssthresh = flight / 2;
            if (block->ssthresh < 2 * block->mss) {
                block->ssthresh = 2 * block->mss;
            }

            block->cwnd = block->ssthresh + 3 * block->mss;
        } else if (block->dup_ack_count > PS_TCP_DUP_ACK_THRESH) {
            block->cwnd += block->mss;
        }

        return;
    }

    if (event == PS_TCP_CC_TIMEOUT) {
        uint32_t flight = ps_tcp_fight_size(block);

        block->ssthresh = flight / 2;
        if (block->ssthresh < 2 * block->mss) {
            block->ssthresh = 2 * block->mss;
        }

        block->cwnd = block->mss;
        block->dup_ack_count = 0;
    }
}

// push into retransmission queue
static void ps_tcp_push_rtxq(t_ps_tcp_ctl_block* tcb, t_ps_tcp_fragment* frag, uint32_t seq, uint32_t seq_end){
    t_ps_tcp_rtxq_node* node = rte_malloc("rtxq_node", sizeof(t_ps_tcp_rtxq_node), 0);
    if (node == NULL){
        printf("ps_tcp_push_rtxq rte_malloc error\n");
        rte_exit(EXIT_FAILURE, "ps_tcp_push_rtxq rte_malloc error\n");
    }
    memset(node, 0, sizeof(t_ps_tcp_rtxq_node));

    node->frag = t_ps_tcp_copy_fragment(frag);
    node->seq = seq;
    node->seq_end = seq_end;

    node->prev = tcb->recvq_tail;
    node->next = NULL;

    if (tcb->recvq_tail != NULL){
        tcb->recvq_tail->next = node;
    }else{
        tcb->recvq_head = node;
    }

    tcb->recvq_tail = node;

    return;
}

static void ps_tcp_rtxq_remove_acked(t_ps_tcp_ctl_block *block, uint32_t ack)
{
    while (block->recvq_head != NULL) {
        t_ps_tcp_rtxq_node* node = block->recvq_head;

        if (node->seq_end > ack) {
            break;
        }

        block->recvq_head = node->next;

        if (block->recvq_head != NULL) {
            block->recvq_head->prev = NULL;
        } else {
            block->recvq_tail = NULL;
        }

        ps_tcp_fragment_free(node->frag);
        rte_free(node);
    }
}

static void ps_tcp_pop_rtxq(t_ps_tcp_ctl_block* tcb, uint32_t ack){
    while(tcb->recvq_head != NULL){
        t_ps_tcp_rtxq_node* node = tcb->recvq_head;

        if (PS_SEQ_LT(ack, node->seq_end)) {
            break;
        }

        tcb->recvq_head = node->next;

        if (tcb->recvq_head != NULL) {
            tcb->recvq_head->prev = NULL;
        } else {
            tcb->recvq_tail = NULL;
        }

        // free
        if (node != NULL){
            ps_tcp_fragment_free(node->frag);
            rte_free(node);
        }
    }

    return;
}

static t_ps_tcp_fragment *ps_tcp_fragment_cut(t_ps_tcp_fragment *fragment, uint32_t cut_len){
    if (fragment == NULL || cut_len == 0 ||
        cut_len >= (uint32_t)fragment->data_len) {
        return fragment;
    }

    t_ps_tcp_fragment *send_fragment =
        rte_malloc("tcp cut fragment", sizeof(t_ps_tcp_fragment), 0);
    if (send_fragment == NULL) {
        return NULL;
    }

    memset(send_fragment, 0, sizeof(*send_fragment));
    rte_memcpy(send_fragment, fragment, sizeof(*send_fragment));

    send_fragment->data = rte_malloc("tcp cut data", cut_len, 0);
    if (send_fragment->data == NULL) {
        rte_free(send_fragment);
        return NULL;
    }

    rte_memcpy(send_fragment->data, fragment->data, cut_len);
    send_fragment->data_len = cut_len;

    uint32_t remain_len = fragment->data_len - cut_len;

    memmove(fragment->data,
        fragment->data + cut_len,
        remain_len);

    fragment->data_len = remain_len;

    return send_fragment;
}





/**
 * ack == tcb->snd_una: 
 *      dup ack( > thresh ack num) ---> retransmission + congestion control
 *      
 * ack > tcb->snd_una: update snd_una/cwnd/snd_win
 */
static void ps_tcp_handle_ack(t_ps_tcp_ctl_block* tcb, uint32_t ack, uint32_t wnd, uint8_t is_payload){
    wnd = (uint32_t)wnd << tcb->peel_scale;
    tcb->snd_wnd = wnd;

    if (tcb->snd_wnd == 0){
        if (!tcb->persist_active){
            tcb->persist_active = 1;
            tcb->persist_rto_ms = PS_TCP_PERSIST_INIT_MS;
            tcb->persist_probe_count = 0;
            ps_timer_mod(&tcp_timer_wheel, &tcb->persist_timer, tcb->persist_rto_ms);
        }
    } else{
        if (tcb->persist_active){
            tcb->persist_active = 0;
            ps_timer_del(&tcp_timer_wheel, &tcb->persist_timer);
        }
    }

    if (PS_SEQ_GT(ack, tcb->snd_una)){
        // ack > snd_una
        tcb->snd_una = ack;

        ps_tcp_pop_rtxq(tcb, ack);
        ps_tcp_congestion_control(tcb, PS_TCP_CC_NEW_ACK);
        if (tcb->recvq_head == NULL){
            ps_timer_del(&tcp_timer_wheel, &tcb->retransmit_timer);
            tcb->rto_ms = PS_TCP_RTO_INIT_MS;
        }else{
            tcb->rto_ms = PS_TCP_RTO_INIT_MS;
            ps_timer_mod(&tcp_timer_wheel,
                &tcb->retransmit_timer,
                tcb->rto_ms);
        }

        return;
    }

    if (ack == tcb->snd_una){
        // ACK | PSH
        if (is_payload) return;     
        // ACK
        ps_tcp_congestion_control(tcb, PS_TCP_CC_DUP_ACK);
        if (tcb->dup_ack_count == PS_TCP_DUP_ACK_THRESH && tcb->recvq_head != NULL) {
            ps_tcp_retransmit_rtxq_head(tcb);
        }
    }
}

// 
struct rte_mbuf* ps_send_tcp(struct rte_mempool* mbuf_pool,
    uint32_t sip, uint8_t* smac, uint32_t dip, uint8_t* dmac,
    t_ps_tcp_fragment* fragment){


    // unsigned char* data = fragment->data;
    uint16_t data_length = fragment->data_len;
    // MAC(14) + IP(20) + UDP(8)
    const unsigned total_len =
        data_length +
        sizeof(struct rte_ether_hdr) +
        sizeof(struct rte_ipv4_hdr) +
        sizeof(struct rte_tcp_hdr) + 
        fragment->option_len * sizeof(uint32_t);

    struct rte_mbuf* mbuf = PS_PKTMBUF_ALLOC(mbuf_pool);
    if (!mbuf){
        rte_exit(EXIT_FAILURE, "ps_send_tcp: rte_pktmbuf_alloc FAILE, avail=%u, in_use=%u\n", rte_mempool_avail_count(mbuf_pool), rte_mempool_in_use_count(mbuf_pool));

        return NULL;
    }
    mbuf->pkt_len = total_len;
    mbuf->data_len = total_len;

    uint8_t* pktdata = rte_pktmbuf_mtod(mbuf, uint8_t*);

    ps_encode_tcp_pkt(pktdata, sip, smac, dip, dmac, fragment);

    return mbuf;
}


// deep copy for tcp fragment
static t_ps_tcp_fragment* t_ps_tcp_copy_fragment(t_ps_tcp_fragment* raw_fragment){
    t_ps_tcp_fragment* new_fragment = rte_malloc("new fragment", sizeof(t_ps_tcp_fragment), 0);
    if (new_fragment == NULL){
        printf("rte_malloc new fragment in `t_ps_tcp_copy_fragment` error\n");
        rte_exit(EXIT_FAILURE, "rte_malloc failed\n");
    }

    rte_memcpy(new_fragment, raw_fragment, sizeof(t_ps_tcp_fragment));
    if (raw_fragment->data_len > 0){
        new_fragment->data = rte_malloc("tcp retrans data", raw_fragment->data_len, 0);
        if (new_fragment->data == NULL) {
            rte_free(new_fragment);
            return NULL;
        }
        rte_memcpy(new_fragment->data, raw_fragment->data, raw_fragment->data_len);
        new_fragment->data_len = raw_fragment->data_len;
    }else{
        new_fragment->data = NULL;
        new_fragment->data_len = 0;
    }

    return new_fragment;
}

// free tcp fragment
static void ps_tcp_fragment_free(t_ps_tcp_fragment* fragment){
    if (fragment == NULL) {
        return;
    }

    if (fragment->data != NULL) {
        rte_free(fragment->data);
    }

    rte_free(fragment);
}


// tcp ctrl block operation
static t_ps_tcp_ctl_block* ps_search_ctrl_block(uint32_t sip, uint16_t sport,
        uint32_t dip, uint16_t dport){

    t_ps_tcp_table* tcp_table = ps_get_tcp_table_instance();

    t_ps_tcp_ctl_block* iter;
    // lookup for established status
    for(iter = tcp_table->tcp_block_link->head; iter != NULL; iter = iter->next){
        if (iter->dip == dip && iter->sip == sip && iter->sport == sport && iter->dport == dport){
            return iter;
        }
    }

    // lookup for listen status
    for (iter = tcp_table->tcp_block_link->head; iter != NULL; iter = iter->next){
        if (iter->dport == dport && iter->status == PS_STATUS_LISTEN){
            return iter;
        }
    }

    return NULL;
}

t_ps_tcp_ctl_block* ps_create_ctrl_block(uint32_t sip, uint16_t sport,
        uint32_t dip, uint16_t dport){

    t_ps_tcp_ctl_block* tcp_block = rte_malloc("tcp_block", sizeof(t_ps_tcp_ctl_block), 0);
    if (tcp_block == NULL){
        printf("malloc tcb error\n");
        return NULL;
    }
    memset(tcp_block, 0, sizeof(t_ps_tcp_ctl_block));

    // init keep-alive timer
    ps_timer_node_init(&tcp_block->keep_alive_timer, ps_tcp_keepalive_timeout, tcp_block);
    // init retransmit timer
    ps_timer_node_init(&tcp_block->retransmit_timer, ps_tcp_retransmit_timeout, tcp_block);
    tcp_block->retransmit_count = 0;
    tcp_block->rto_ms = PS_TCP_RTO_INIT_MS;
    // init time_wait timer
    ps_timer_node_init(&tcp_block->time_wait_timer, ps_tcp_time_wait_timeout, tcp_block);
    // init persist timer
    ps_timer_node_init(&tcp_block->persist_timer, ps_tcp_persist_timeout, tcp_block);
    tcp_block->persist_active = 0;
    tcp_block->persist_rto_ms = PS_TCP_PERSIST_INIT_MS;
    tcp_block->persist_probe_count = 0;


    tcp_block->sip = sip;
    tcp_block->dip = dip;
    tcp_block->dport = dport;
    tcp_block->sport = sport;
    tcp_block->proto = IPPROTO_TCP;

    // unuse
    tcp_block->fd = -1;
    tcp_block->status = PS_STATUS_LISTEN;

    char send_buffer_name[PS_TCP_SEND_BUFFER_NAME_LEN] = {0};
    char recv_buffer_name[PS_TCP_SEND_BUFFER_NAME_LEN] = {0};
    uint32_t id = __sync_fetch_and_add(&tcp_ring_id, 1);
    snprintf(send_buffer_name, PS_TCP_SEND_BUFFER_NAME_LEN, "send buffer: %d", id);
    snprintf(recv_buffer_name, PS_TCP_SEND_BUFFER_NAME_LEN, "recv buffer: %d", id);

    size_t sz = rte_ring_get_memsize(PS_TCP_RING_SIZE);
    struct rte_ring* mem = (struct rte_ring*)rte_zmalloc("tcp ring mem", sz, RTE_CACHE_LINE_SIZE);
    rte_ring_init(mem, send_buffer_name, PS_TCP_RING_SIZE, 0);
    tcp_block->send_buffer = mem;

    sz = rte_ring_get_memsize(PS_TCP_RING_SIZE);
    mem = (struct rte_ring*)rte_zmalloc("tcp ring mem", sz, RTE_CACHE_LINE_SIZE);
    rte_ring_init(mem, recv_buffer_name, PS_TCP_RING_SIZE, 0);
    tcp_block->recv_buffer = mem;
    // tcp_block->send_buffer = rte_ring_create(send_buffer_name, PS_TCP_RING_SIZE, rte_socket_id(), 0);
    // if (tcp_block->send_buffer == NULL){
    //     printf("rte_ring_create tcp_block send_buffer error; %s\n", rte_strerror(rte_errno));
    // }
    // tcp_block->recv_buffer = rte_ring_create(recv_buffer_name, PS_TCP_RING_SIZE, rte_socket_id(), 0);
    // if (tcp_block->recv_buffer == NULL){
    //     printf("rte_ring_create tcp_block recv_buffer error; %s\n", rte_strerror(rte_errno));
    // }

    

    // tcp_block->ps_send_buffer = ps_create_buffer(send_buffer_name);
    // tcp_block->ps_recv_buffer = ps_create_buffer(recv_buffer_name);

    // init seq number and sliding window
    uint32_t time_seed = time(NULL);
    uint32_t init_seq = rand_r(&time_seed) % PS_TCP_MAX_SEQ;
    tcp_block->snd_nxt = init_seq;
    tcp_block->snd_una = init_seq;
    tcp_block->snd_wnd = PS_TCP_INIT_WINDOW;
    tcp_block->rcv_nxt = 0;
    tcp_block->rcv_wnd = PS_TCP_INIT_WINDOW;
    tcp_block->mss = PS_TCP_MSS;
    tcp_block->cwnd = PS_TCP_INIT_CWND;
    tcp_block->ssthresh = PS_TCP_INIT_SSTHRESH;
    tcp_block->dup_ack_count = 0;

    
    rte_memcpy(tcp_block->localmac, gSrcMac, RTE_ETHER_ADDR_LEN);

    pthread_cond_t blank_cond = PTHREAD_COND_INITIALIZER;
    rte_memcpy(&tcp_block->cond, &blank_cond, sizeof(pthread_cond_t));
    pthread_mutex_t blank_mutex = PTHREAD_MUTEX_INITIALIZER;
    rte_memcpy(&tcp_block->mutex, &blank_mutex, sizeof(pthread_mutex_t));

    t_ps_tcp_table* table = ps_get_tcp_table_instance();
    LL_ADD(table->tcp_block_link, tcp_block);

    return tcp_block;
}


void ps_tcp_destroy_block(t_ps_tcp_ctl_block *block){
    if (block == NULL) return;

    ps_timer_del(&tcp_timer_wheel, &block->keep_alive_timer);
    ps_timer_del(&tcp_timer_wheel, &block->retransmit_timer);
    ps_timer_del(&tcp_timer_wheel, &block->persist_timer);
    ps_timer_del(&tcp_timer_wheel, &block->time_wait_timer);

    while (block->recvq_head != NULL) {
        t_ps_tcp_rtxq_node *node = block->recvq_head;
        block->recvq_head = node->next;
        ps_tcp_fragment_free(node->frag);
        rte_free(node);
    }
    block->recvq_tail = NULL;

    t_ps_tcp_table* table = ps_get_tcp_table_instance();
    LL_DELETE(table->tcp_block_link, block);

    if (block->send_buffer) rte_free(block->send_buffer);
    if (block->recv_buffer) rte_free(block->recv_buffer);

    ps_epoll_remove_fd_from_all(block->fd);


    while (block->ooo_queue_head != NULL) {
        t_ps_ooo_queue_node *node = block->ooo_queue_head;
        block->ooo_queue_head = node->next;
        if (node->pkt) rte_pktmbuf_free(node->pkt);
        rte_free(node);
    }

    // ps_set_fd_in_bitmap(block->fd);
    rte_free(block);
}

/**
 * Functions for TCP State Transition
 */
static int ps_tcp_handle_status_listen(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr, struct rte_ipv4_hdr* ip_hdr){
    if (tcp_hdr->tcp_flags == RTE_TCP_SYN_FLAG){
        if (block->status == PS_STATUS_LISTEN){
            t_ps_tcp_ctl_block* n_block = ps_create_ctrl_block(ip_hdr->src_addr, tcp_hdr->src_port, ip_hdr->dst_addr, tcp_hdr->dst_port);
            n_block->status = PS_STATUS_SYN_RCVD;
            n_block->snd_wnd = ntohs(tcp_hdr->rx_win);
            n_block->rcv_nxt += 1;

            // response ACK/SYN packet
            t_ps_tcp_fragment* tcp_fragment = rte_malloc("tcp fragment", sizeof(t_ps_tcp_fragment), 0);
            if (tcp_fragment == NULL){
                return -1;
            }
            memset(tcp_fragment, 0, sizeof(t_ps_tcp_fragment));

            static const uint8_t synack_options_with_wscale[] = {
                2, 4, 0x05, 0xb4,          // MSS = 1460
                1,                         // NOP
                3, 3, PS_TCP_LOCAL_WSCALE  // Window Scale = 3
            };

            static const uint8_t synack_options_no_wscale[] = {
                2, 4, 0x05, 0xb4           // MSS = 1460
            };

            uint8_t peer_wscale = 0;
            int peer_supports_wscale = ps_tcp_parse_wscale(tcp_hdr, &peer_wscale);

            if (peer_supports_wscale) {
                n_block->snd_wscale = peer_wscale;
                n_block->rcv_wscale = PS_TCP_LOCAL_WSCALE;

                n_block->wscale_negotiated = 1;
            }

            if (peer_supports_wscale) {
                tcp_fragment->option_len = 2;  // 2 * uint32_t = 8 字节

                memcpy((uint8_t *)tcp_fragment->option,
                    synack_options_with_wscale,
                    sizeof(synack_options_with_wscale));

                tcp_fragment->data_off = 0x70; // 20 + 8 = 28 B
            } else {
                tcp_fragment->option_len = 1;  // 1 * uint32_t = 4 字节

                memcpy((uint8_t *)tcp_fragment->option,
                    synack_options_no_wscale,
                    sizeof(synack_options_no_wscale));

                tcp_fragment->data_off = 0x60; // 20 + 4 = 24 B
            }

            tcp_fragment->src_port = tcp_hdr->dst_port;
            tcp_fragment->dst_port = tcp_hdr->src_port;
            tcp_fragment->sent_seq = n_block->snd_nxt;
            tcp_fragment->recv_ack = ntohl(tcp_hdr->sent_seq) + 1;
        
            tcp_fragment->rx_win = PS_TCP_INIT_WINDOW;

            // tcp_fragment->data_off = 0x50;
            tcp_fragment->data = NULL;
            tcp_fragment->data_len = 0;
            tcp_fragment->tcp_flags = (RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG);

            n_block->snd_nxt += 1;
        
            rte_ring_mp_enqueue(n_block->send_buffer, tcp_fragment);
        }
    }

    return 0;
}


static int ps_tcp_handle_status_syn_rcvd(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr){
    if (tcp_hdr->tcp_flags & RTE_TCP_ACK_FLAG){
        if (block->status == PS_STATUS_SYN_RCVD){
            uint32_t ack_seq_num = ntohl(tcp_hdr->recv_ack);
            if (ack_seq_num != block->snd_nxt){
                printf("established error, tcp_hdr->recv_ack: %d, block->snd_nxt: %d\n", tcp_hdr->recv_ack, block->snd_nxt);
            }

            ps_timer_del(&tcp_timer_wheel, &block->retransmit_timer);
            ps_tcp_rtxq_remove_acked(block, ack_seq_num);
            // init for sliding window
            block->snd_una = ntohl(tcp_hdr->recv_ack);
            block->rcv_nxt = ntohl(tcp_hdr->sent_seq);

            block->snd_wnd = ntohs(tcp_hdr->rx_win);
            block->mss = PS_TCP_MSS;
            block->cwnd = block->mss;
            block->ssthresh = 65535;
            block->dup_ack_count = 0;

            block->status = PS_STATUS_ESTABLISHED;

            block->keep_alive_probes = 0;
            ps_timer_mod(&tcp_timer_wheel,
                &block->keep_alive_timer,
                PS_TCP_KEEPALIVE_IDLE_MS);

            t_ps_tcp_ctl_block* listen_block = ps_search_ctrl_block(0,0,0,block->dport);
            if (listen_block == NULL){
                rte_exit(EXIT_FAILURE, "ps_tcp_handle_status_syn_rcvd: listen_block == NULL\n");
            }
            
            pthread_mutex_lock(&listen_block->mutex);
            pthread_cond_signal(&listen_block->cond);
            pthread_mutex_unlock(&listen_block->mutex);

            t_ps_tcp_table* table = ps_get_tcp_table_instance();
            struct eventpoll* ep = table->epoll_set->head;
            for (; ep != NULL; ep = ep->next){
                // TODO?
                epoll_event_cb(ep, listen_block->fd, EPOLLIN);
            }
        }
    }

    return 0;
}


static int ps_tcp_handle_status_syn_sent(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr){
    uint8_t mask = RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG;
    if ((tcp_hdr->tcp_flags & mask) == mask) {
        if (block->status == PS_STATUS_SYN_SENT){

            block->peel_scale = ps_tcp_parse_window_scale(tcp_hdr);
            uint32_t ack = ntohl(tcp_hdr->recv_ack);
            uint16_t wnd = (uint32_t)ntohs(tcp_hdr->rx_win) << block->peel_scale;

            if (ack != block->snd_nxt){
                // TODO
                printf("[client]wrong ack in syn_sent\n");
            }
            ps_tcp_rtxq_remove_acked(block, ack);
            block->snd_wnd = wnd;
            block->snd_una = ack;
            block->rcv_nxt = ntohl(tcp_hdr->sent_seq) + 1;
            ps_tcp_send_ack_pkt(block, tcp_hdr);

            block->status = PS_STATUS_ESTABLISHED;
            pthread_cond_signal(&block->cond);

            t_ps_tcp_table *table = ps_get_tcp_table_instance();
            struct eventpoll *ep = table->epoll_set->head;

            for (; ep != NULL; ep = ep->next) {
                epoll_event_cb(ep, block->fd, EPOLLIN);
            }
        }
    }

    return 0;
}


static int ps_tcp_handle_status_established(struct rte_mbuf* tcp_mbuf, t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr, int total_len){
    uint8_t hdr_len = tcp_hdr->data_off >> 4;
    int data_len = total_len - hdr_len * 4;
    uint8_t is_payload = 0;
    
    if (tcp_hdr->tcp_flags & RTE_TCP_SYN_FLAG){
        // TODO --- warning
    }
    if ((tcp_hdr->tcp_flags & RTE_TCP_PSH_FLAG) || data_len > 0){
        uint32_t seq = ntohl(tcp_hdr->sent_seq);
        if (seq == block->rcv_nxt) {
            ps_tcp_send_recv_buffer(block, tcp_hdr, total_len);
            block->rcv_nxt = seq + data_len;

            int ooo_drained = ps_tcp_handle_ooo_queue(block, seq + data_len);

            /*
            * 如果此前因 rcv_nxt 缺口发送过 Dup ACK，则当前包填补了该缺口。
            * drain 后立即发送新的累计 ACK。
            */
            int ooo_gap_filled =
                block->ooo_dup_ack_sent &&
                block->ooo_dup_ack_seq == seq;

            if (ooo_gap_filled || ooo_drained > 0) {
                block->ooo_dup_ack_sent = 0;
                block->ooo_dup_ack_seq = 0;

                ps_tcp_send_ack_pkt(block, tcp_hdr);
            } else if (data_len < PS_TCP_MSS ||
                    (tcp_hdr->tcp_flags & RTE_TCP_PSH_FLAG)) {
                ps_tcp_send_ack_pkt(block, tcp_hdr);
            } else {
                ps_tcp_delayed_ack(block, tcp_hdr);
            }

            if (block->fd > 0) {
                t_ps_tcp_table* table = ps_get_tcp_table_instance();
                struct eventpoll* ep = table->epoll_set->head;

                for (; ep != NULL; ep = ep->next) {
                    epoll_event_cb(ep, block->fd, EPOLLIN);
                }
            } else {
                block->pending_events |= EPOLLIN;

                t_ps_tcp_ctl_block* listen_block =
                    ps_search_ctrl_block(0, 0, 0, block->dport);

                if (listen_block != NULL) {
                    t_ps_tcp_table* table = ps_get_tcp_table_instance();
                    struct eventpoll* ep = table->epoll_set->head;

                    for (; ep != NULL; ep = ep->next) {
                        epoll_event_cb(ep, listen_block->fd, EPOLLIN);
                    }
                }
            }
        }else if (PS_SEQ_LT(seq, block->rcv_nxt)) {
            ps_tcp_send_ack_pkt(block, tcp_hdr);
        }
        else{
            // recv out-of order pkt
            // add into out-of order queue
            ps_send_tcp_out_of_order_queue(block, tcp_mbuf, seq);
            ps_tcp_send_ack_pkt(block, tcp_hdr);
        }
    }
    if (tcp_hdr->tcp_flags & RTE_TCP_ACK_FLAG){
        uint32_t ack = ntohl(tcp_hdr->recv_ack);
        uint32_t wnd = ntohs(tcp_hdr->rx_win);
        if (data_len > 0)   is_payload = 1;
        ps_tcp_handle_ack(block, ack, wnd, is_payload);
    }
    if (tcp_hdr->tcp_flags & RTE_TCP_FIN_FLAG){
        // send pkt to application layer
        block->snd_wnd = ntohs(tcp_hdr->rx_win);
        uint32_t seq = ntohl(tcp_hdr->sent_seq);
        uint32_t seq_len = ps_tcp_tcp_hdr_seq_len(tcp_hdr, total_len);
        if (seq != block->rcv_nxt) {
            printf("[FIN_SEQ_MISMATCH] fd=%d sport=%u seq=%u rcv_nxt=%u seq_len=%u ack_to_send=%u status=%d\n",
                block->fd,
                ntohs(block->sport),
                seq,
                block->rcv_nxt,
                seq_len,
                block->rcv_nxt,
                block->status);
        }

        if (data_len > 0 && seq == block->rcv_nxt){
            ps_tcp_send_recv_buffer(block, tcp_hdr, total_len);
        }   

        // send ack pkt
        block->rcv_nxt = ntohl(tcp_hdr->sent_seq) + ps_tcp_tcp_hdr_seq_len(tcp_hdr, total_len);
        ps_tcp_send_ack_pkt(block, tcp_hdr);
        block->status = PS_STATUS_CLOSE_WAIT;

        t_ps_tcp_table* table = ps_get_tcp_table_instance();
        struct eventpoll* ep = table->epoll_set->head;
        for (; ep != NULL; ep = ep->next){
            // TODO?
            // printf("established fin block fd: %d\n", block->fd);
            epoll_event_cb(ep, block->fd, EPOLLIN);
        }
    }

    return 0;
}

static int ps_tcp_handle_status_close_wait(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr){
    if (tcp_hdr->tcp_flags & RTE_TCP_FIN_FLAG){
        if (block->status == PS_STATUS_CLOSE_WAIT){

        }
    }

    return 0;
}


static int ps_tcp_handle_status_fin_wait_1(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr){
    if (block->status == PS_STATUS_FIN_WAIT1){
        uint8_t flags = tcp_hdr->tcp_flags;
        uint32_t ack = ntohl(tcp_hdr->recv_ack);
        uint32_t seq = ntohl(tcp_hdr->sent_seq);

        uint8_t has_ack = flags & RTE_TCP_ACK_FLAG;
        uint8_t has_fin = flags & RTE_TCP_FIN_FLAG;
        uint8_t acked_fin = 0;

        if (has_ack){
            if (ack == block->snd_nxt){
                // acked fin
                block->snd_una = ack;
                acked_fin = 1;
            }
        }

        if (has_fin){
            if (seq != block->rcv_nxt){
                ps_tcp_send_ack_pkt(block, tcp_hdr);
                return -1;
            }  
            block->rcv_nxt += 1;
            ps_tcp_send_ack_pkt(block, tcp_hdr);
            if (acked_fin){
                // fin_wait_1   ---->   time_wait
                block->status = PS_STATUS_TIME_WAIT;
                ps_timer_mod(&tcp_timer_wheel,
                    &block->time_wait_timer,
                    PS_TCP_TIME_WAIT_MS);
            }else{
                // fin_wait_1   ---->   closing
                block->status = PS_STATUS_CLOSING;
            }
            return 0;
        }

        if (has_ack){
            // fin_wait_1    ----> fin_wait_2
            if (acked_fin){
                ps_tcp_rtxq_remove_acked(block, ack);
                block->status = PS_STATUS_FIN_WAIT2;
            }else{
                // TODO wrong ack
            }
            return 0;
        }
    }

    return 0;
}

static int ps_tcp_handle_status_fin_wait_2(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr, uint32_t total_len){
    if (block->status == PS_STATUS_FIN_WAIT2){
        uint8_t hdr_len = (tcp_hdr->data_off >> 4) * 4;
        int data_len = total_len > hdr_len ? total_len - hdr_len : 0;
        uint32_t ack = ntohl(tcp_hdr->recv_ack);
        uint32_t seq = ntohl(tcp_hdr->sent_seq);
        uint32_t win = ntohs(tcp_hdr->rx_win);
        uint32_t seq_len = ps_tcp_tcp_hdr_seq_len(tcp_hdr, total_len);

        // half close, deal with recvd data and ack
        if (tcp_hdr->tcp_flags & RTE_TCP_ACK_FLAG){
            ps_tcp_handle_ack(block, ack, win, data_len > 0);
        }
        // single ack pkt
        if(seq_len == 0)    return 0;


        if (seq != block->rcv_nxt){
            ps_tcp_send_ack_pkt(block, tcp_hdr);
            return -1;
        }
        block->rcv_nxt = ntohl(tcp_hdr->sent_seq) + ps_tcp_tcp_hdr_seq_len(tcp_hdr, total_len);
        if (data_len > 0){
            ps_tcp_send_recv_buffer(block, tcp_hdr, total_len);
            if (block->fd > 0){
                t_ps_tcp_table* table = ps_get_tcp_table_instance();
                struct eventpoll* ep = table->epoll_set->head;
                for (; ep != NULL; ep = ep->next){
                    // TODO?
                    // printf("established psh block fd: %d\n", block->fd);
                    epoll_event_cb(ep, block->fd, EPOLLIN);
                }
            }else{
                block->pending_events |= EPOLLIN;
            }
        }

        if (tcp_hdr->tcp_flags & RTE_TCP_FIN_FLAG){
            block->status = PS_STATUS_TIME_WAIT;
            ps_timer_mod(&tcp_timer_wheel,
                &block->time_wait_timer,
                PS_TCP_TIME_WAIT_MS);
        }
        ps_tcp_send_ack_pkt(block, tcp_hdr);
    }

    return 0;
}

static int ps_tcp_handle_status_closing(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr){
    if (block->status == PS_STATUS_CLOSING){
        if (tcp_hdr->tcp_flags & RTE_TCP_ACK_FLAG){
            uint32_t ack = ntohl(tcp_hdr->recv_ack);
            uint32_t win = ntohs(tcp_hdr->rx_win);
            if (ack != block->snd_nxt)  return -1;

            ps_tcp_rtxq_remove_acked(block, ack);
            ps_tcp_handle_ack(block, ack, win, 0);
            block->status = PS_STATUS_TIME_WAIT;

            // start time_wait timer 
            ps_timer_mod(&tcp_timer_wheel,
                &block->time_wait_timer,
                PS_TCP_TIME_WAIT_MS);
        }
    }

    return 0;
}

static int ps_tcp_handle_status_last_ack(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr){
    if (tcp_hdr->tcp_flags & RTE_TCP_ACK_FLAG){
        if (block->status == PS_STATUS_LAST_ACK){
            // printf("handle status last ack\n");
            block->status = PS_STATUS_CLOSED;
            ps_tcp_destroy_block(block);
            ps_set_fd_in_bitmap(block->fd);
        }
    }

    return 0;
}

static int ps_tcp_handle_status_time_wait(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr){
    if (block->status == PS_STATUS_TIME_WAIT){
        if (tcp_hdr->tcp_flags & RTE_TCP_FIN_FLAG){
            ps_tcp_send_ack_pkt(block, tcp_hdr);
            ps_timer_mod(&tcp_timer_wheel,
                &block->time_wait_timer,
                PS_TCP_TIME_WAIT_MS);

        }
    }

    return 0;
}

int ps_tcp_process(struct rte_mbuf* tcp_mbuf){
    struct rte_ipv4_hdr* ipv4_hdr = rte_pktmbuf_mtod_offset(tcp_mbuf, struct rte_ipv4_hdr*, sizeof(struct rte_ether_hdr));
    struct rte_tcp_hdr* tcp_hdr = 
        (struct rte_tcp_hdr*)((unsigned char*)ipv4_hdr + sizeof(struct rte_ipv4_hdr));
    
    t_ps_tcp_ctl_block* ctrl_block = ps_search_ctrl_block(ipv4_hdr->src_addr, tcp_hdr->src_port, ipv4_hdr->dst_addr, tcp_hdr->dst_port);
    
    if (ctrl_block == NULL){
        // printf("[TCP_LOOKUP_MISS]\n");
        return -2;
    }

    switch(ctrl_block->status){
        case PS_STATUS_CLOSED:  // client
        {
            break;
        }

        case PS_STATUS_LISTEN:  // server
        {
            ps_tcp_handle_status_listen(ctrl_block, tcp_hdr, ipv4_hdr);
            break;
        }

        case PS_STATUS_SYN_RCVD: // server
        {
            // printf("PS_STATUS_SYN_RCVD\n");
            ps_tcp_handle_status_syn_rcvd(ctrl_block, tcp_hdr);
            break;
        }

        case PS_STATUS_SYN_SENT:    // client
        {
            // uint32_t ip_hdr_len = 20;
            // int total_len = ntohs(ipv4_hdr->total_length) - ip_hdr_len;
            ps_tcp_handle_status_syn_sent(ctrl_block, tcp_hdr);
            break;
        }

        case PS_STATUS_ESTABLISHED: // server and client
        {
            // update keep-alive param
            if (tcp_hdr->data_off > 0){
                ctrl_block->keep_alive_probes = 0;
                ps_timer_mod(&tcp_timer_wheel, &ctrl_block->keep_alive_timer, PS_TCP_KEEPALIVE_IDLE_MS);
            }

            uint32_t ip_hdr_len = 20;
            int total_len = ntohs(ipv4_hdr->total_length) - ip_hdr_len;
            ps_tcp_handle_status_established(tcp_mbuf, ctrl_block, tcp_hdr, total_len);

            break;
        }

        case PS_STATUS_CLOSING:
        {
            ps_tcp_handle_status_closing(ctrl_block, tcp_hdr);
            break;
        }

        case PS_STATUS_CLOSE_WAIT:
        {
            ps_tcp_handle_status_close_wait(ctrl_block, tcp_hdr);
            break;
        }

        case PS_STATUS_LAST_ACK:
        {
            ps_tcp_handle_status_last_ack(ctrl_block, tcp_hdr);
            break;
        }

        case PS_STATUS_FIN_WAIT1:
        {
            ps_tcp_handle_status_fin_wait_1(ctrl_block, tcp_hdr);
            break;
        }

        case PS_STATUS_FIN_WAIT2:
        {
            uint32_t ip_hdr_len = 20;
            int total_len = ntohs(ipv4_hdr->total_length) - ip_hdr_len;
            ps_tcp_handle_status_fin_wait_2(ctrl_block, tcp_hdr, total_len);
            break;
        }

        case PS_STATUS_TIME_WAIT:
        {
            ps_tcp_handle_status_time_wait(ctrl_block, tcp_hdr);
            break;
        }

        PS_PKTMBUF_FREE(tcp_mbuf);
    }

    return 0;
}

// tcp_block->send_buffer  --->   out_buffer
int ps_tcp_out(struct rte_mempool *mbuf_pool)
{
    t_ps_tcp_table *tcp_table_inst = ps_get_tcp_table_instance();
    t_ps_inout_ringbuffer *ring = ps_get_inout_ringbuffer();

    for (t_ps_tcp_ctl_block *tcp_block = tcp_table_inst->tcp_block_link->head; tcp_block != NULL; tcp_block = tcp_block->next) {
        if (tcp_block->send_buffer == NULL) {
            continue;
        }

        uint8_t* dstmac = tcp_block->mac_addr;
        // uint8_t* dstmac = ps_ip_get_mac(tcp_block->sip);

        if (dstmac == NULL) {
            dstmac = ps_ip_get_mac(tcp_block->sip);
            if (dstmac != NULL){
                tcp_block->mac_addr = dstmac;
                tcp_block->is_mac_addr_marked = 1;
            }else{
                struct rte_mbuf *arp_buf = ps_send_arp_broadcase(mbuf_pool, RTE_ARP_OP_REQUEST, gSrcMac, tcp_block->dip, tcp_block->sip);

                if (arp_buf != NULL) {
                    while (rte_ring_mp_enqueue(ring->out_ring, arp_buf) < 0) {
                        rte_pause();
                    }
                }

                continue;
            }
            
        }

        // if (memcmp(dstmac, broadcast_mac, RTE_ETHER_ADDR_LEN) == 0) {
        //     continue;
        // }

        struct rte_mbuf *tx_pkts[PS_TCP_TX_BURST];
        t_ps_tcp_fragment *sent_frags[PS_TCP_TX_BURST];
        uint32_t sent_lens[PS_TCP_TX_BURST];

        unsigned nb_tx = 0;

        while (nb_tx < PS_TCP_TX_BURST) {
            if (tcp_block->tx_pending == NULL) {
                t_ps_tcp_fragment *new_fragment = NULL;

                if (rte_ring_mc_dequeue(tcp_block->send_buffer,
                                        (void **)&new_fragment) < 0) {
                    break;
                }

                tcp_block->tx_pending = new_fragment;
            }

            t_ps_tcp_fragment *fragment = tcp_block->tx_pending;
            t_ps_tcp_fragment *send_fragment = fragment;

            uint32_t original_seq_len =
                ps_tcp_fragment_seq_len(fragment);

            if (original_seq_len > 0 &&
                fragment->data_len > 0 &&
                !fragment->is_persist_probe) {

                uint32_t allowed = ps_tcp_send_allowed(tcp_block);

                if (allowed == 0) {
                    if (tcp_block->snd_wnd == 0 &&
                        !tcp_block->persist_active) {
                        tcp_block->persist_active = 1;
                        tcp_block->persist_probe_count = 0;

                        ps_timer_mod(&tcp_timer_wheel,
                                     &tcp_block->persist_timer,
                                     tcp_block->persist_rto_ms);
                    }

                    break;
                }

                uint32_t send_len = (uint32_t)fragment->data_len;

                if (send_len > tcp_block->mss) {
                    send_len = tcp_block->mss;
                }

                if (send_len > allowed) {
                    send_len = allowed;
                }

                if (send_len < (uint32_t)fragment->data_len) {
                    send_fragment =
                        ps_tcp_fragment_cut(fragment, send_len);

                    if (send_fragment == NULL) {
                        break;
                    }
                }

                send_fragment->sent_seq = tcp_block->snd_nxt;
                send_fragment->recv_ack = tcp_block->rcv_nxt;
                send_fragment->rx_win = tcp_block->rcv_wnd;

            } else if (fragment->is_persist_probe) {
                send_fragment->sent_seq = tcp_block->snd_una;

            } else if (original_seq_len > 0) {
                /* SYN / FIN */
                if ((send_fragment->tcp_flags & RTE_TCP_SYN_FLAG) == 0) {
                    uint32_t allowed = ps_tcp_send_allowed(tcp_block);

                    if (original_seq_len > allowed) {
                        break;
                    }
                }

                send_fragment->sent_seq = tcp_block->snd_nxt;

            } else {
                /* 纯 ACK */
                send_fragment->sent_seq = tcp_block->snd_nxt;
            }

            struct rte_mbuf *tcp_buf =
                ps_send_tcp(mbuf_pool,
                            tcp_block->dip,
                            gSrcMac,
                            tcp_block->sip,
                            dstmac,
                            send_fragment);

            if (tcp_buf == NULL) {
                break;
            }

            uint32_t send_seq_len =
                ps_tcp_fragment_seq_len(send_fragment);

            if (send_fragment == tcp_block->tx_pending) {
                tcp_block->tx_pending = NULL;
            }

            if (!send_fragment->is_persist_probe &&
                send_seq_len > 0) {
                tcp_block->snd_nxt += send_seq_len;
            }

            tx_pkts[nb_tx] = tcp_buf;
            sent_frags[nb_tx] = send_fragment;
            sent_lens[nb_tx] = send_seq_len;
            nb_tx++;
        }

        if (nb_tx == 0) {
            continue;
        }

        unsigned queued = 0;

        while (queued < nb_tx) {
            unsigned n =
                rte_ring_mp_enqueue_burst(ring->out_ring,
                                          (void **)&tx_pkts[queued],
                                          nb_tx - queued,
                                          NULL);

            queued += n;

            if (n == 0) {
                rte_pause();
            }
        }

        for (unsigned i = 0; i < nb_tx; i++) {
            t_ps_tcp_fragment *sent_fragment = sent_frags[i];
            uint32_t send_seq_len = sent_lens[i];

            if (sent_fragment->is_persist_probe) {
                ps_tcp_fragment_free(sent_fragment);
                continue;
            }

            if (send_seq_len > 0) {
                uint32_t seq = sent_fragment->sent_seq;
                uint32_t end_seq = seq + send_seq_len;

                ps_tcp_push_rtxq(tcp_block,
                                 sent_fragment,
                                 seq,
                                 end_seq);

                if (tcp_block->recvq_head != NULL &&
                    tcp_block->recvq_head->seq == seq) {
                    tcp_block->rto_ms = PS_TCP_RTO_INIT_MS;

                    ps_timer_mod(&tcp_timer_wheel,
                                 &tcp_block->retransmit_timer,
                                 tcp_block->rto_ms);
                }
            }

            ps_tcp_fragment_free(sent_fragment);
        }
    }

    return 0;
}


// int ps_tcp_out(struct rte_mempool* mbuf_pool){
//     t_ps_tcp_ctl_block* tcp_block;
//     t_ps_tcp_table* tcp_table_inst = ps_get_tcp_table_instance();
//     for (tcp_block = tcp_table_inst->tcp_block_link->head; tcp_block != NULL; tcp_block = tcp_block->next){
//         t_ps_tcp_fragment* fragment = NULL;
//         if (tcp_block->send_buffer == NULL) continue;
//         if (tcp_block->tx_pending == NULL){
//             int nb_send = rte_ring_mc_dequeue(tcp_block->send_buffer, (void**)&fragment);
//             if (nb_send < 0)    continue;
//         }else{
//             fragment = tcp_block->tx_pending;
//             tcp_block->tx_pending = NULL;
//         }
        

//         uint8_t* dstmac = ps_ip_get_mac(tcp_block->sip);
    
//         if (dstmac == NULL){
//             struct rte_mbuf* arp_buf = ps_send_arp_broadcase(mbuf_pool, RTE_ARP_OP_REQUEST, gSrcMac, tcp_block->dip, tcp_block->sip);
        
//             t_ps_inout_ringbuffer* ring = ps_get_inout_ringbuffer();
//             rte_ring_mp_enqueue_burst(ring->out_ring, (void**)&arp_buf, 1, NULL);

//             rte_ring_mp_enqueue(tcp_block->send_buffer, fragment);
//         } else{
//             if (memcmp(dstmac, broadcast_mac, RTE_ETHER_ADDR_LEN) == 0){
//                 // IMCOMPLETE arp entry
//                 rte_ring_mp_enqueue(tcp_block->send_buffer, fragment);
//             }else{
//                 // sliding window and cc(slice fragment)
//                 uint32_t seq_len = ps_tcp_fragment_seq_len(fragment);
//                 if (seq_len > 0 && fragment->data_len > 0 && !fragment->is_persist_probe){
//                     // data pkt
//                     uint32_t allowed = ps_tcp_send_allowed(tcp_block);

//                     if (allowed == 0){
//                         // start persist timer
//                         if (!tcp_block->persist_active){
//                             tcp_block->persist_active = 1;
//                             tcp_block->persist_probe_count = 0;
//                             ps_timer_mod(&tcp_timer_wheel, &tcp_block->persist_timer, tcp_block->persist_rto_ms);
//                         }
                        
//                         rte_ring_mp_enqueue(tcp_block->send_buffer, fragment);
//                         continue;
//                     }

//                     uint32_t send_len = fragment->data_len;
//                     if (send_len > tcp_block->mss){
//                         send_len = tcp_block->mss;
//                     }
//                     if (send_len > allowed){
//                         send_len = allowed;
//                     }

//                     t_ps_tcp_fragment *send_fragment = fragment;
//                     if (send_len < (uint32_t)send_fragment->data_len){
//                         send_fragment = ps_tcp_fragment_cut(fragment, send_len);
//                         if (send_fragment == NULL){
//                             printf("send_fragment return NULL\n");
//                             rte_ring_mp_enqueue(tcp_block->send_buffer, fragment);
//                             continue;
//                         }

//                         int ret = rte_ring_mp_enqueue(tcp_block->send_buffer, fragment);
//                         if (ret < 0){
//                             tcp_block->tx_pending = fragment;
//                         }
//                         fragment = send_fragment;
//                     }
//                     fragment->sent_seq = tcp_block->snd_nxt;
//                     fragment->recv_ack = tcp_block->rcv_nxt;
//                     fragment->rx_win = tcp_block->rcv_wnd;
//                 } else if (fragment->is_persist_probe){
//                     // persist probe
//                     fragment->sent_seq = tcp_block->snd_nxt;
//                 } else if (seq_len > 0){
//                     // syn/fin pkt
//                     if ((fragment->tcp_flags & RTE_TCP_SYN_FLAG) == 0) {
//                         uint32_t allowed = ps_tcp_send_allowed(tcp_block);
//                         if (seq_len > allowed) {
//                             rte_ring_mp_enqueue(tcp_block->send_buffer, fragment);
//                             continue;
//                         }
//                     }

//                     fragment->sent_seq = tcp_block->snd_nxt;
//                 } else {
//                     // ack pkt
//                     fragment->sent_seq = tcp_block->snd_nxt;
//                 }

//                 // send sliced fragment 
//                 struct rte_mbuf* tcp_buf = ps_send_tcp(mbuf_pool, 
//                 tcp_block->dip, gSrcMac, tcp_block->sip, dstmac, fragment);
        
//                 t_ps_inout_ringbuffer* ring = ps_get_inout_ringbuffer();
//                 int ret = rte_ring_mp_enqueue_burst(ring->out_ring, (void**)&tcp_buf, 1, NULL);
//                 if (ret > 0) {
//                     if (seq_len > 0){
//                         seq_len = ps_tcp_fragment_seq_len(fragment);
//                         // printf("fragment data: %s\n", fragment->data);
//                         if (fragment->is_persist_probe){
//                             ps_tcp_fragment_free(fragment);
//                             continue;
//                         }
//                         if (seq_len > 0) {
//                             uint32_t seq = fragment->sent_seq;
//                             uint32_t end_seq = seq + seq_len;

//                             ps_tcp_push_rtxq(tcp_block, fragment, seq, end_seq);

//                             tcp_block->snd_nxt = end_seq;
                        
//                             if (tcp_block->recvq_head != NULL && tcp_block->recvq_head->seq == seq) {
//                                 tcp_block->rto_ms = PS_TCP_RTO_INIT_MS;
//                                 ps_timer_mod(&tcp_timer_wheel, &tcp_block->retransmit_timer, tcp_block->rto_ms);
//                                 // printf("retransmit, %s, %d\n", tcp_block->recvq_head->frag->data, tcp_block->rto_ms);
//                             }
//                         }
//                     }
//                 } else {
//                     rte_pktmbuf_free(tcp_buf);
//                 }

//                 if (fragment->data != NULL){
//                     rte_free(fragment->data);
//                 }
//                 rte_free(fragment);
//             }  
//         }
//     }

//     return 0;
// }


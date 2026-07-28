#include "ps_tcp.h"

t_ps_tcp_table* tcp_table_inst = NULL;
static uint32_t tcp_ring_id = 0;
struct rte_timer time_wait_timer;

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

    if (fragment->data != NULL){
        uint16_t tcp_hdr_len = sizeof(struct rte_tcp_hdr) + fragment->option_len * sizeof(uint32_t);
        rte_memcpy((uint8_t *)tcp_hdr + tcp_hdr_len, fragment->data, fragment->data_len);
    }
    
    tcp_hdr->cksum = 0;
    tcp_hdr->cksum = rte_ipv4_udptcp_cksum(ip_hdr, tcp_hdr);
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
        rte_exit(EXIT_FAILURE, "ps_send_tcp: rte_pktmbuf_alloc FAILE\n");

        return NULL;
    }
    mbuf->pkt_len = total_len;
    mbuf->data_len = total_len;

    uint8_t* pktdata = rte_pktmbuf_mtod(mbuf, uint8_t*);

    ps_encode_tcp_pkt(pktdata, sip, smac, dip, dmac, fragment);

    return mbuf;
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

static t_ps_tcp_ctl_block* ps_create_ctrl_block(uint32_t sip, uint16_t sport,
        uint32_t dip, uint16_t dport){

    t_ps_tcp_ctl_block* tcp_block = rte_malloc("tcp_block", sizeof(t_ps_tcp_ctl_block), 0);
    if (tcp_block == NULL)  return NULL;
    memset(tcp_block, 0, sizeof(t_ps_tcp_ctl_block));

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

    tcp_block->send_buffer = rte_ring_create(send_buffer_name, PS_TCP_RING_SIZE, rte_socket_id(), 0);
    if (tcp_block->send_buffer == NULL){
        printf("rte_ring_create tcp_block send_buffer error; %s\n", rte_strerror(rte_errno));
    }
    tcp_block->recv_buffer = rte_ring_create(recv_buffer_name, PS_TCP_RING_SIZE, rte_socket_id(), 0);
    if (tcp_block->recv_buffer == NULL){
        printf("rte_ring_create tcp_block recv_buffer error; %s\n", rte_strerror(rte_errno));
    }
    uint32_t time_seed = time(NULL);
    tcp_block->send_seq_num = rand_r(&time_seed) % PS_TCP_MAX_SEQ;
    rte_memcpy(tcp_block->localmac, gSrcMac, RTE_ETHER_ADDR_LEN);

    pthread_cond_t blank_cond = PTHREAD_COND_INITIALIZER;
    rte_memcpy(&tcp_block->cond, &blank_cond, sizeof(pthread_cond_t));
    pthread_mutex_t blank_mutex = PTHREAD_MUTEX_INITIALIZER;
    rte_memcpy(&tcp_block->mutex, &blank_mutex, sizeof(pthread_mutex_t));
    rte_timer_init(&tcp_block->time_wait_timer);

    t_ps_tcp_table* table = ps_get_tcp_table_instance();
    LL_ADD(table->tcp_block_link, tcp_block);

    return tcp_block;
}

static int ps_tcp_handle_status_listen(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr, struct rte_ipv4_hdr* ip_hdr){
    if (tcp_hdr->tcp_flags == RTE_TCP_SYN_FLAG){
        if (block->status == PS_STATUS_LISTEN){
            t_ps_tcp_ctl_block* n_block = ps_create_ctrl_block(ip_hdr->src_addr, tcp_hdr->src_port, ip_hdr->dst_addr, tcp_hdr->dst_port);
            // t_ps_tcp_table* table = ps_get_tcp_table_instance();
            // LL_ADD(table->tcp_block_link, n_block);
            n_block->status = PS_STATUS_SYN_RCVD;

            // response ACK/SYN packet
            t_ps_tcp_fragment* tcp_fragment = rte_malloc("tcp fragment", sizeof(t_ps_tcp_fragment), 0);
            if (tcp_fragment == NULL){
                return -1;
            }
            memset(tcp_fragment, 0, sizeof(t_ps_tcp_fragment));

            tcp_fragment->src_port = tcp_hdr->dst_port;
            tcp_fragment->dst_port = tcp_hdr->src_port;
            tcp_fragment->sent_seq = n_block->send_seq_num;
            tcp_fragment->recv_ack = ntohl(tcp_hdr->sent_seq) + 1;
        
            tcp_fragment->rx_win = PS_TCP_INIT_WINDOW;

            tcp_fragment->data_off = 0x50;
            tcp_fragment->data = NULL;
            tcp_fragment->data_len = 0;

            tcp_fragment->tcp_flags = (RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG);
        
            rte_ring_mp_enqueue(n_block->send_buffer, tcp_fragment);
        }
    }

    return 0;
}


static int ps_tcp_handle_status_syn_rcvd(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr){
    if (tcp_hdr->tcp_flags & RTE_TCP_ACK_FLAG){
        if (block->status == PS_STATUS_SYN_RCVD){
            uint32_t ack_seq_num = ntohl(tcp_hdr->recv_ack);
            if (ack_seq_num != block->send_seq_num + 1){
                printf("send error\n");
            }
            block->status = PS_STATUS_ESTABLISHED;

            t_ps_tcp_ctl_block* listen_block = ps_search_ctrl_block(0,0,0,block->dport);
            if (listen_block == NULL){
                // printf("ps_tcp_handle_status_syn_rcvd: listen_block == NULL\n");
                rte_exit(EXIT_FAILURE, "ps_tcp_handle_status_syn_rcvd: listen_block == NULL\n");
            }
            
            pthread_mutex_lock(&listen_block->mutex);
            pthread_cond_signal(&listen_block->cond);
            pthread_mutex_unlock(&listen_block->mutex);

            t_ps_tcp_table* table = ps_get_tcp_table_instance();
            struct eventpoll* ep = table->epoll_set->head;
            for (; ep != NULL; ep = ep->next){
                // TODO?
                printf("syn rcvd block fd: %d\n", block->fd);
                epoll_event_cb(ep, listen_block->fd, EPOLLIN);
            }
            
        }
    }

    return 0;
}

static int ps_tcp_send_ack_pkt(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr, int total_len){
    // ack pkt to client
    uint8_t hdr_len = tcp_hdr->data_off >> 4;
    int data_len = total_len - hdr_len * 4;
    t_ps_tcp_fragment* ack_fragment = rte_malloc("ps tcp ack fragment", sizeof(t_ps_tcp_fragment), 0);
    if (ack_fragment == NULL){
        printf("ps_tcp_handle_status_established: rte_malloc error\n");
        return -1;
    }
    memset(ack_fragment, 0, sizeof(t_ps_tcp_fragment));
    ack_fragment->dst_port = tcp_hdr->src_port;
    ack_fragment->src_port = tcp_hdr->dst_port;

    // dup ack
    if (block->recv_ack_num != ntohl(tcp_hdr->sent_seq)){

    }
    uint32_t recv_seq = ntohl(tcp_hdr->sent_seq);
    block->recv_ack_num = recv_seq + data_len;
    block->send_seq_num = ntohl(tcp_hdr->recv_ack);

    if (tcp_hdr->tcp_flags & RTE_TCP_SYN_FLAG){
        block->recv_ack_num++;
    }
    if (tcp_hdr->tcp_flags & RTE_TCP_FIN_FLAG){
        block->recv_ack_num++;
    }

    ack_fragment->sent_seq = block->send_seq_num;
    ack_fragment->recv_ack = block->recv_ack_num;

    ack_fragment->tcp_flags = RTE_TCP_ACK_FLAG;
    ack_fragment->rx_win = PS_TCP_INIT_WINDOW;
    ack_fragment->data_off = 0x50;
    ack_fragment->data = NULL;
    ack_fragment->data_len = 0;

    rte_ring_mp_enqueue(block->send_buffer, (void*)ack_fragment);
        
    return 0;
}

// recv buffer to application layer
static int ps_tcp_send_recv_buffer(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr, int total_len){
    t_ps_tcp_fragment* rfragment = rte_malloc("ps tcp recv fragment", sizeof(t_ps_tcp_fragment), 0);
    if (rfragment == NULL){
        printf("ps_tcp_handle_status_established: rte_malloc error\n");
        return -1;
    }
    memset(rfragment, 0, sizeof(t_ps_tcp_fragment));

    rfragment->dst_port = ntohs(tcp_hdr->dst_port);
    rfragment->src_port = ntohs(tcp_hdr->src_port);
    uint8_t hdr_len = tcp_hdr->data_off >> 4;
    int data_len = total_len - hdr_len * 4;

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

        // printf("tcp recv: %s\n", data);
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


static int ps_tcp_handle_status_syn_sent(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr, int total_len){
    (void)total_len;
    
    if ((tcp_hdr->tcp_flags &
            (RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG)) ==
            (RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG)) {
        if (block->status == PS_STATUS_SYN_SENT){
            // reponse ACK pkt
            printf("handle syn ack\n");
            // uint8_t hdr_len = tcp_hdr->data_off >> 4;
            // int data_len = total_len - hdr_len * 4;
            t_ps_tcp_fragment* ack_fragment = rte_malloc("ps tcp ack fragment", sizeof(t_ps_tcp_fragment), 0);
            if (ack_fragment == NULL){
                printf("ps_tcp_handle_status_established: rte_malloc error\n");
                return -1;
            }
            memset(ack_fragment, 0, sizeof(t_ps_tcp_fragment));
            ack_fragment->dst_port = tcp_hdr->src_port;
            ack_fragment->src_port = tcp_hdr->dst_port;
            
            // dup ack
            if (block->recv_ack_num != ntohl(tcp_hdr->sent_seq)){

            }
            uint32_t recv_seq = ntohl(tcp_hdr->sent_seq);
            block->recv_ack_num = recv_seq + 1;
            block->send_seq_num = ntohl(tcp_hdr->recv_ack);

            ack_fragment->sent_seq = block->send_seq_num;
            ack_fragment->recv_ack = block->recv_ack_num;

            ack_fragment->tcp_flags = RTE_TCP_ACK_FLAG;
            ack_fragment->rx_win = PS_TCP_INIT_WINDOW;
            ack_fragment->data_off = 0x50;
            ack_fragment->data = NULL;
            ack_fragment->data_len = 0;

            rte_ring_mp_enqueue(block->send_buffer, (void*)ack_fragment);

            block->status = PS_STATUS_ESTABLISHED;
            pthread_cond_signal(&block->cond);
        }
    }

    return 0;
}


// TODO： 延迟ACK
static int ps_tcp_handle_status_established(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr, int total_len){
    uint8_t hdr_len = tcp_hdr->data_off >> 4;
    int data_len = total_len - hdr_len * 4;

    if (tcp_hdr->tcp_flags & RTE_TCP_SYN_FLAG){
        
    }
    if (tcp_hdr->tcp_flags & RTE_TCP_PSH_FLAG){
        // recv buffer to application layer
        ps_tcp_send_recv_buffer(block, tcp_hdr, total_len);

        // ack pkt to client
        uint32_t recv_seq = ntohl(tcp_hdr->sent_seq);
        block->recv_ack_num = recv_seq + data_len;
        block->send_seq_num = ntohl(tcp_hdr->recv_ack);
        ps_tcp_send_ack_pkt(block, tcp_hdr, total_len);

        if (block->fd > 0){
            t_ps_tcp_table* table = ps_get_tcp_table_instance();
            struct eventpoll* ep = table->epoll_set->head;
            for (; ep != NULL; ep = ep->next){
                // TODO?
                printf("established psh block fd: %d\n", block->fd);
                epoll_event_cb(ep, block->fd, EPOLLIN);
            }
        }else{
            block->pending_events |= EPOLLIN;
        }
        
         
#if 0
        // echo pkt
        t_ps_tcp_fragment* echo_fragment = rte_malloc("ps tcp ack fragment", sizeof(t_ps_tcp_fragment), 0);
        if (echo_fragment == NULL){
            printf("ps_tcp_handle_status_established: rte_malloc error\n");
            return -1;
        }
        memset(echo_fragment, 0, sizeof(t_ps_tcp_fragment));
        echo_fragment->dst_port = tcp_hdr->src_port;
        echo_fragment->src_port = tcp_hdr->dst_port;
        echo_fragment->recv_ack = block->recv_ack_num;
        echo_fragment->sent_seq = block->send_seq_num;
        echo_fragment->tcp_flags = RTE_TCP_ACK_FLAG | RTE_TCP_PSH_FLAG;
        echo_fragment->rx_win = PS_TCP_INIT_WINDOW;
        echo_fragment->data_off = 0x50;
        
        uint8_t* data = (uint8_t*)tcp_hdr + hdr_len * 4;
        echo_fragment->data = rte_malloc("echo_fragment data", data_len + 1, 0);
        if (echo_fragment->data == NULL){
            printf("ps_tcp_handle_status_established: rte_malloc rfragment error\n");
            return -1;
        }
        rte_memcpy(echo_fragment->data, data, data_len);
        echo_fragment->data[data_len] = '\0';
        echo_fragment->data_len = data_len;

        rte_ring_mp_enqueue(block->send_buffer, (void*)echo_fragment);
#endif
    }
    if (tcp_hdr->tcp_flags & RTE_TCP_ACK_FLAG){

    }
    if (tcp_hdr->tcp_flags & RTE_TCP_FIN_FLAG){
        // send pkt to application layer
        ps_tcp_send_recv_buffer(block, tcp_hdr, total_len);

        t_ps_tcp_table* table = ps_get_tcp_table_instance();
        struct eventpoll* ep = table->epoll_set->head;
        for (; ep != NULL; ep = ep->next){
            // TODO?
            printf("established fin block fd: %d\n", block->fd);
            epoll_event_cb(ep, block->fd, EPOLLIN);
        }

        // send ack pkt
        uint32_t recv_seq = ntohl(tcp_hdr->sent_seq);
        block->recv_ack_num = recv_seq + data_len;
        block->send_seq_num = ntohl(tcp_hdr->recv_ack);
        
        ps_tcp_send_ack_pkt(block, tcp_hdr, total_len);
        block->status = PS_STATUS_CLOSE_WAIT;
    }

    return 0;
}

static int ps_tcp_handle_status_close_wait(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr){
    if (tcp_hdr->tcp_flags & RTE_TCP_FIN_FLAG){
        if (block->status == PS_STATUS_CLOSE_WAIT){
            // block->status = PS_STATUS_LAST_ACK;
        }
    }

    return 0;
}

static int ps_tcp_response_single_ack(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr){
    // uint8_t hdr_len = tcp_hdr->data_off >> 4;
            
    t_ps_tcp_fragment* ack_fragment = rte_malloc("ps tcp ack fragment", sizeof(t_ps_tcp_fragment), 0);
    if (ack_fragment == NULL){
        printf("ps_tcp_handle_status_established: rte_malloc error\n");
        return -1;
    }
    memset(ack_fragment, 0, sizeof(t_ps_tcp_fragment));
    ack_fragment->dst_port = tcp_hdr->src_port;
    ack_fragment->src_port = tcp_hdr->dst_port;
    
    // dup ack
    if (block->recv_ack_num != ntohl(tcp_hdr->sent_seq)){

    }

    uint32_t recv_seq = ntohl(tcp_hdr->sent_seq);
    block->recv_ack_num = recv_seq + 1;
    block->send_seq_num = ntohl(tcp_hdr->recv_ack);

    ack_fragment->sent_seq = block->send_seq_num;
    ack_fragment->recv_ack = block->recv_ack_num;

    ack_fragment->tcp_flags = RTE_TCP_ACK_FLAG;
    ack_fragment->rx_win = PS_TCP_INIT_WINDOW;
    ack_fragment->data_off = 0x50;
    ack_fragment->data = NULL;
    ack_fragment->data_len = 0;

    rte_ring_mp_enqueue(block->send_buffer, (void*)ack_fragment);

    return 0;
}

extern void ps_time_wait_timer_cb(__attribute__((unused)) struct rte_timer *tim,
	  __attribute__((unused)) void *arg);
void ps_time_wait_timer_cb(__attribute__((unused)) struct rte_timer *tim,
	  __attribute__((unused)) void *arg) {
    t_ps_tcp_ctl_block* block = (t_ps_tcp_ctl_block*)arg;
    block->status = PS_STATUS_CLOSED;
    t_ps_tcp_table* table = ps_get_tcp_table_instance();
    LL_DELETE(table->tcp_block_link, block);

    rte_ring_free(block->send_buffer);
    rte_ring_free(block->recv_buffer);
    rte_free(block);

    printf("time wait cb success\n");
}

static int ps_tcp_start_time_wait_timer(t_ps_tcp_ctl_block* block){
    printf("start time wait success\n");
    rte_timer_init(&block->time_wait_timer);

    uint64_t hz = rte_get_timer_hz();
	unsigned lcore_id = rte_lcore_id();
	rte_timer_reset(&block->time_wait_timer, hz, SINGLE, lcore_id, ps_time_wait_timer_cb, block);

    return 0;
}

static int ps_tcp_handle_status_fin_wait_1(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr){
    if (block->status == PS_STATUS_FIN_WAIT1){
        // uint8_t mask = RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG;
        if (tcp_hdr->tcp_flags & RTE_TCP_FIN_FLAG){
            if (ntohl(tcp_hdr->recv_ack) == block->send_seq_num){
                // fin_wait_1 ----> closing
                printf("fin_wait_1 ---> closing\n");
                // response ack
                t_ps_tcp_fragment* ack_fragment = rte_malloc("ps tcp ack fragment", sizeof(t_ps_tcp_fragment), 0);
                if (ack_fragment == NULL){
                    printf("ps_tcp_handle_status_established: rte_malloc error\n");
                    return -1;
                }
                memset(ack_fragment, 0, sizeof(t_ps_tcp_fragment));
                ack_fragment->dst_port = tcp_hdr->src_port;
                ack_fragment->src_port = tcp_hdr->dst_port;
                uint32_t recv_seq = ntohl(tcp_hdr->sent_seq);
                block->recv_ack_num = recv_seq + 1;
                block->send_seq_num++;

                ack_fragment->sent_seq = block->send_seq_num;
                ack_fragment->recv_ack = block->recv_ack_num;

                ack_fragment->tcp_flags = RTE_TCP_ACK_FLAG;
                ack_fragment->rx_win = PS_TCP_INIT_WINDOW;
                ack_fragment->data_off = 0x50;
                ack_fragment->data = NULL;
                ack_fragment->data_len = 0;
                // ps_tcp_response_single_ack(block, tcp_hdr);
                block->status = PS_STATUS_CLOSING;

                rte_ring_mp_enqueue(block->send_buffer, (void*)ack_fragment);
            }else{
                printf("fin_wait_1 ---> time_wait\n");
                // response ACK
                ps_tcp_response_single_ack(block, tcp_hdr);
                block->status = PS_STATUS_TIME_WAIT;
                ps_tcp_start_time_wait_timer(block);
            }
        } else if (tcp_hdr->tcp_flags & RTE_TCP_ACK_FLAG){
            printf("fin_wait_1 ---> fin_wait_2\n");
            block->status = PS_STATUS_FIN_WAIT2;
        }
    }

    return 0;
}

static int ps_tcp_handle_status_fin_wait_2(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr){
    if (block->status == PS_STATUS_FIN_WAIT2){
        if (tcp_hdr->tcp_flags & (RTE_TCP_ACK_FLAG | RTE_TCP_FIN_FLAG)){
            // response ACK
            ps_tcp_response_single_ack(block, tcp_hdr);

            block->status = PS_STATUS_TIME_WAIT;
            ps_tcp_start_time_wait_timer(block);
        }
    }

    return 0;
}

static int ps_tcp_handle_status_closing(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr){
    if (block->status == PS_STATUS_CLOSING){
        if (tcp_hdr->tcp_flags & RTE_TCP_ACK_FLAG){
            block->status = PS_STATUS_TIME_WAIT;

            // start time_wait timer 
            ps_tcp_start_time_wait_timer(block);
        }
    }

    return 0;
}

static int ps_tcp_handle_status_last_ack(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr){
    if (tcp_hdr->tcp_flags & RTE_TCP_ACK_FLAG){
        if (block->status == PS_STATUS_LAST_ACK){
            printf("handle status last ack\n");
            block->status = PS_STATUS_CLOSED;
            t_ps_tcp_table* table = ps_get_tcp_table_instance();
            LL_DELETE(table->tcp_block_link, block);

            rte_ring_free(block->send_buffer);
            rte_ring_free(block->recv_buffer);
            rte_free(block);
        }
    }

    return 0;
}

static int ps_tcp_handle_status_time_wait(t_ps_tcp_ctl_block* block, struct rte_tcp_hdr* tcp_hdr){
    if (block->status == PS_STATUS_TIME_WAIT){
        if (tcp_hdr->tcp_flags & (RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG)){
            // reset timer and resend ack fragment
            uint64_t hz = rte_get_timer_hz();
            unsigned lcore_id = rte_lcore_id();
            rte_timer_reset(&time_wait_timer, hz, SINGLE, lcore_id, ps_time_wait_timer_cb, block);
            
            ps_tcp_response_single_ack(block, tcp_hdr);
        }
    }

    return 0;
}

int ps_tcp_process(void* arg){
    struct rte_mbuf* udp_mbuf = (struct rte_mbuf*)arg;

    struct rte_ipv4_hdr* ipv4_hdr = rte_pktmbuf_mtod_offset(udp_mbuf, struct rte_ipv4_hdr*, sizeof(struct rte_ether_hdr));

    struct rte_tcp_hdr* tcp_hdr = 
        (struct rte_tcp_hdr*)((unsigned char*)ipv4_hdr + sizeof(struct rte_ipv4_hdr));

    uint16_t tcp_cksum = tcp_hdr->cksum;
    tcp_hdr->cksum = 0;
    uint16_t cksum = rte_ipv4_udptcp_cksum(ipv4_hdr, tcp_hdr);
    if (cksum != tcp_cksum){
        printf("cksum: %x, tcp_hdr_cksum: %x\n", tcp_cksum, cksum);
        return -1;
    }
    
    t_ps_tcp_ctl_block* ctrl_block = ps_search_ctrl_block(ipv4_hdr->src_addr, tcp_hdr->src_port, ipv4_hdr->dst_addr, tcp_hdr->dst_port);
    if (ctrl_block == NULL){
        // ctrl_block = ps_create_ctrl_block(ipv4_hdr->src_addr, tcp_hdr->src_port, ipv4_hdr->dst_addr, tcp_hdr->dst_port);
        // if (ctrl_block == NULL) return -1;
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
            printf("PS_STATUS_SYN_RCVD\n");
            ps_tcp_handle_status_syn_rcvd(ctrl_block, tcp_hdr);
            break;
        }

        case PS_STATUS_SYN_SENT:    // client
        {
            uint32_t ip_hdr_len = 20;
            int total_len = ntohs(ipv4_hdr->total_length) - ip_hdr_len;
            ps_tcp_handle_status_syn_sent(ctrl_block, tcp_hdr, total_len);
            break;
        }

        case PS_STATUS_ESTABLISHED: // server and client
        {
            uint32_t ip_hdr_len = 20;
            int total_len = ntohs(ipv4_hdr->total_length) - ip_hdr_len;
            ps_tcp_handle_status_established(ctrl_block, tcp_hdr, total_len);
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
            ps_tcp_handle_status_fin_wait_2(ctrl_block, tcp_hdr);
            break;
        }

        case PS_STATUS_TIME_WAIT:
        {
            ps_tcp_handle_status_time_wait(ctrl_block, tcp_hdr);
            break;
        }
    }

    return 0;
}

// tcp_block->send_buffer  --->   out_buffer
int ps_tcp_out(struct rte_mempool* mbuf_pool){
    t_ps_tcp_ctl_block* tcp_block;
    t_ps_tcp_table* tcp_table_inst = ps_get_tcp_table_instance();
    for (tcp_block = tcp_table_inst->tcp_block_link->head; tcp_block != NULL; tcp_block = tcp_block->next){
        t_ps_tcp_fragment* fragment = NULL;
        if (tcp_block->send_buffer == NULL) continue;
        int nb_send = rte_ring_mc_dequeue(tcp_block->send_buffer, (void**)&fragment);
        if (nb_send < 0)    continue;

        // uint16_t data_len = offload->total_len - sizeof(struct rte_udp_hdr);
        uint8_t* dstmac = ps_ip_get_mac(tcp_block->sip);
        if (dstmac == NULL){
            struct rte_mbuf* arp_buf = ps_send_arp_broadcase(mbuf_pool, RTE_ARP_OP_REQUEST, gSrcMac, tcp_block->dip, tcp_block->sip);
        
            t_ps_inout_ringbuffer* ring = ps_get_inout_ringbuffer();
            rte_ring_mp_enqueue_burst(ring->out_ring, (void**)&arp_buf, 1, NULL);

            rte_ring_mp_enqueue(tcp_block->send_buffer, fragment);
        } else{
            if (memcmp(dstmac, broadcast_mac, RTE_ETHER_ADDR_LEN) == 0){
                // IMCOMPLETE arp entry
                rte_ring_mp_enqueue(tcp_block->send_buffer, fragment);
            }else{
                struct rte_mbuf* tcp_buf = ps_send_tcp(mbuf_pool, 
                tcp_block->dip, gSrcMac, tcp_block->sip, dstmac, fragment);
        
                t_ps_inout_ringbuffer* ring = ps_get_inout_ringbuffer();
                rte_ring_mp_enqueue_burst(ring->out_ring, (void**)&tcp_buf, 1, NULL);
            
                if (fragment->data != NULL){
                    rte_free(fragment->data);
                }
                rte_free(fragment);
            }  
        }
    }

    return 0;
}
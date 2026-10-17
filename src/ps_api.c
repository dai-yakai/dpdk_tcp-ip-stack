#include "ps_api.h"
#include "ps_link.h"
#include "ps_config.h"
#include "ps_preload.h"

#define DEFAULT_FD  3

static pthread_spinlock_t ps_fd_lock;
static pthread_once_t ps_fd_lock_once = PTHREAD_ONCE_INIT;

t_ps_local_host_link* lhost;
unsigned char ps_fd_table[MAX_FD] = {0};
// index --- val
// linux fd --- inner fd
int ps_userfd_to_innerfd[MAX_FD];
int ps_innerfd_to_userfd[MAX_FD];

/***************************TOOL ************************ */
void ps_print_host_info(t_ps_local_host* host){
    printf("------------host info------------\n");
    printf("host sockfd: %d\n", host->fd);
    
    struct in_addr addr;
    addr.s_addr = host->local_ip;
    printf("host ip: %s\n", inet_ntoa(addr));

    printf("host port: %d\n", ntohs(host->local_port));
    printf("host proto: %d\n", host->protocal);
}


static void ps_fd_lock_init(void){
    pthread_spin_init(&ps_fd_lock, PTHREAD_PROCESS_PRIVATE);
    int i = 0;
    for (i = 0; i < MAX_FD; i++){
        ps_userfd_to_innerfd[i] = -1;
        ps_innerfd_to_userfd[i] = -1;
    }
}

// return inner_fd
int ps_get_fd_from_bitmap(void){
    pthread_once(&ps_fd_lock_once, ps_fd_lock_init);

    pthread_spin_lock(&ps_fd_lock);

    int user_fd = libc_eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (user_fd == -1 || user_fd >= MAX_FD){
        printf("user_fd == -1 || user_fd >= MAX_FD\n");
        return -1;
    }

    int fd = DEFAULT_FD;
    for (; fd < MAX_FD; fd++){
        if ((ps_fd_table[fd/8] & (0x1 << (fd % 8))) == 0){
            ps_fd_table[fd/8] |= (0x1 << (fd % 8));
            ps_userfd_to_innerfd[user_fd] = fd;
            ps_innerfd_to_userfd[fd] = user_fd;
            pthread_spin_unlock(&ps_fd_lock);
            return fd;
        }
    }
    
    pthread_spin_unlock(&ps_fd_lock);
    libc_close(user_fd);
    return -1;
}

int ps_set_fd_in_bitmap(int fd){
    pthread_once(&ps_fd_lock_once, ps_fd_lock_init);
    if (fd >= MAX_FD || fd < 0)   return -1;

    int userfd = ps_to_user_fd(fd);
    if (userfd != -1)   {
        libc_close(userfd);
    }

    pthread_spin_lock(&ps_fd_lock);
    ps_userfd_to_innerfd[userfd] = -1;
    ps_innerfd_to_userfd[fd] = -1;
    ps_fd_table[fd/8] &= ~(0x1 << (fd % 8));
    pthread_spin_unlock(&ps_fd_lock);

    return 0;
}

int ps_is_ustack_fd(int fd){
    pthread_once(&ps_fd_lock_once, ps_fd_lock_init);

    if (fd < 0 || fd >= MAX_FD)  return 0;
    if (ps_userfd_to_innerfd[fd] == -1)    return 0;

    return 1;
}

int ps_to_inner_fd(int fd){
    pthread_once(&ps_fd_lock_once, ps_fd_lock_init);

    if (fd < 0 || fd >= MAX_FD)  return -1;
    return ps_userfd_to_innerfd[fd];
}

int ps_to_user_fd(int fd){
    pthread_once(&ps_fd_lock_once, ps_fd_lock_init);

    if (fd < 0 || fd >= MAX_FD)  return -1;
    return ps_innerfd_to_userfd[fd];
}

void* ps_get_hostinfo_from_fd(int sockfd){
    t_ps_local_host* host;
    for (host = lhost->head; host != NULL; host = host->next){
        if (sockfd == host->fd){
            return host;
        }
    }

    t_ps_tcp_ctl_block* block;
    t_ps_tcp_table* table = ps_get_tcp_table_instance();
    for (block = table->tcp_block_link->head; block != NULL; block = block->next){
        if (block->fd == sockfd){
            return block;
        }
    }

    return NULL;
}

t_ps_local_host* ps_get_hostinfo_from_ip_port(uint32_t ip, uint16_t port, uint8_t protocal){
    t_ps_local_host* host;
    for (host = lhost->head; host != NULL; host = host->next){
        if (host->local_ip == ip && host->local_port == port && host->protocal == protocal){
            return host;
        }
    }

    return NULL;
}

// alloc port randomly
#define PS_EPHEMERAL_PORT_MIN 49152
#define PS_EPHEMERAL_PORT_MAX 65535
#define PS_EPHEMERAL_PORT_NUM \
    (PS_EPHEMERAL_PORT_MAX - PS_EPHEMERAL_PORT_MIN + 1)

static int ps_tcp_local_port_used(uint16_t port)
{
    t_ps_tcp_table *table = ps_get_tcp_table_instance();

    for (t_ps_tcp_ctl_block *iter = table->tcp_block_link->head;
         iter != NULL;
         iter = iter->next) {

        if (iter->dport == port &&
            iter->status != PS_STATUS_CLOSED) {
            return 1;
        }
    }

    return 0;
}


static uint16_t ps_tcp_alloc_local_port(void)
{
    uint32_t start = (uint32_t)(rte_rand() % PS_EPHEMERAL_PORT_NUM);

    for (uint32_t i = 0; i < PS_EPHEMERAL_PORT_NUM; i++) {
        uint16_t host_port =
            PS_EPHEMERAL_PORT_MIN +
            (uint16_t)((start + i) % PS_EPHEMERAL_PORT_NUM);

        uint16_t net_port = htons(host_port);

        if (!ps_tcp_local_port_used(net_port))
            return net_port;
    }

    return 0;
}

/********************************************************* */

/**
 * For tcp:
 *      alloc tcp ctrl block
 * return inner_fd
 */
int ps_socket(int domain, int type, int protocal){
    // unused
    (void)domain;
    (void)protocal;

    // printf("ps_socket\n");
    int fd = ps_get_fd_from_bitmap();
    // int user_fd = libc_eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (type == SOCK_DGRAM){
        // UDP
        t_ps_local_host* host = rte_malloc("local host", sizeof(t_ps_local_host), 0);
        if (host == NULL){
            return -1;
        }
        memset(host, 0, sizeof(t_ps_local_host));

        host->fd = fd;
        host->protocal = IPPROTO_UDP;

        host->recv_buffer = rte_ring_create("recv buffer", 16777216, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);
        if (host->recv_buffer == NULL){
            rte_free(host);
            return -1;
        }

        host->send_buffer = rte_ring_create("send buffer", BUFFER_SIZE, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);
        if (host->send_buffer == NULL){
            rte_free(host->recv_buffer);
            rte_free(host);
            return -1;
        }

        pthread_cond_t blank_cond = PTHREAD_COND_INITIALIZER;
        rte_memcpy(&host->cond, &blank_cond, sizeof(pthread_cond_t));

        pthread_mutex_t blank_mutex = PTHREAD_MUTEX_INITIALIZER;
        rte_memcpy(&host->mutex, &blank_mutex, sizeof(pthread_mutex_t));

        LL_ADD(lhost, host);
    }else if (type == SOCK_STREAM){
        // TCP
        t_ps_tcp_ctl_block* block = ps_create_ctrl_block(0, 0, 0, 0);
        block->fd = fd;
    }
    
    return fd;
}


int ps_bind(int sockfd, const struct sockaddr* addr, socklen_t addrlen){
    // unused
    (void)addrlen;

    t_ps_local_host* host = (t_ps_local_host*)ps_get_hostinfo_from_fd(sockfd);
    if (host == NULL)   return -1;

    const struct sockaddr_in* laddr = (const struct sockaddr_in*)addr;
    if (host->protocal == IPPROTO_UDP){
        host->local_port = laddr->sin_port;
        rte_memcpy(&host->local_ip, &laddr->sin_addr.s_addr, sizeof(uint32_t));
        rte_memcpy(host->local_mac, gSrcMac, RTE_ETHER_ADDR_LEN);
    } else if (host->protocal == IPPROTO_TCP){
        t_ps_tcp_ctl_block* block = (t_ps_tcp_ctl_block*)host;
        block->dport = laddr->sin_port;
        rte_memcpy(&block->dip, &laddr->sin_addr.s_addr, sizeof(uint32_t));
        rte_memcpy(block->localmac, gSrcMac, RTE_ETHER_ADDR_LEN);
        block->status = PS_STATUS_CLOSED;

        struct in_addr saddr = {.s_addr = block->sip};
        // printf("[PS_BIND]block->dip:%s, dport:%d\n", inet_ntoa(saddr), block->dport);
    }

    return 0;
}

int ps_listen(int fd, int backlog){
    (void) backlog;

    t_ps_tcp_ctl_block* block = (t_ps_tcp_ctl_block*)ps_get_hostinfo_from_fd(fd);
    if (block == NULL){
        printf("ps_listen get block NULL\n");
        return -1;
    }

    if (block->proto == IPPROTO_TCP){
        block->status = PS_STATUS_LISTEN;
    }

    return 0;
}

static t_ps_tcp_ctl_block* ps_get_accpet_block(uint16_t dport){
    t_ps_tcp_table* table = ps_get_tcp_table_instance();
    t_ps_tcp_ctl_block* iter;
    for (iter = table->tcp_block_link->head; iter != NULL; iter = iter->next){
        if (dport == iter->dport && iter->fd == -1 &&
            (iter->status == PS_STATUS_ESTABLISHED ||
                iter->status == PS_STATUS_CLOSE_WAIT)){
            return iter;
        }
    } 
    
    return NULL;
}

int ps_accept(int sockfd, struct sockaddr* addr, socklen_t* addr_len){
    (void)addr_len;

    t_ps_tcp_ctl_block* block = (t_ps_tcp_ctl_block*)ps_get_hostinfo_from_fd(sockfd);
    if (block == NULL){
        printf("ps_accept: get block NULL\n");
        return -1;
    }

    if (block->proto == IPPROTO_TCP){
        t_ps_tcp_ctl_block* accept_block = ps_get_accpet_block(block->dport);
        pthread_mutex_lock(&block->mutex);
        while((accept_block = ps_get_accpet_block(block->dport)) == NULL){
            if (block->non_block || ps_is_accept_queue_empty()){
                pthread_mutex_unlock(&block->mutex);
                errno = EAGAIN;
                return -1;
            }
            pthread_cond_wait(&block->cond, &block->mutex);
        }
        pthread_mutex_unlock(&block->mutex);

        accept_block->fd = ps_get_fd_from_bitmap();
        struct sockaddr_in* saddr = (struct sockaddr_in*)addr;
        saddr->sin_family = AF_INET;
        saddr->sin_port = accept_block->dport;
        rte_memcpy(&saddr->sin_addr.s_addr, &accept_block->dip, sizeof(uint32_t));
        *addr_len = sizeof(struct sockaddr_in);
    
        if (!ps_is_accept_queue_empty()){
            t_ps_tcp_table* table = ps_get_tcp_table_instance();
            struct eventpoll* ep = table->epoll_set->head;

            for (; ep != NULL; ep = ep->next){
                epoll_event_cb(ep, block->fd, EPOLLIN);
            }
        }
        
        // printf("ps_accept return fd: %d\n", accept_block->fd);
        return accept_block->fd;
    }

    return -1;
}

static int ps_tcp_sent_syn_fragment(t_ps_tcp_ctl_block* block){
    static const uint8_t syn_options[] = {
        2, 4, 0x05, 0xb4,          // MSS = 1460
        1,                         // NOP
        3, 3, 3                    // Window Scale = 3
    };
    
    
    t_ps_tcp_fragment* tcp_fragment = rte_malloc("tcp fragment1", sizeof(t_ps_tcp_fragment), 0);
    if (tcp_fragment == NULL){
        return -1;
    }
    memset(tcp_fragment, 0, sizeof(t_ps_tcp_fragment));

    tcp_fragment->src_port = block->dport;
    tcp_fragment->dst_port = block->sport;
    tcp_fragment->sent_seq = block->snd_nxt;

    tcp_fragment->rx_win = PS_TCP_INIT_WINDOW;

    tcp_fragment->option_len = 2;  // 2 * uint32_t = 8 bytes
    memcpy((uint8_t *)tcp_fragment->option, syn_options, sizeof(syn_options));

    tcp_fragment->data_off = 0x70;
    tcp_fragment->data = NULL;
    tcp_fragment->data_len = 0;

    tcp_fragment->tcp_flags = RTE_TCP_SYN_FLAG;

    rte_ring_mp_enqueue(block->send_buffer, tcp_fragment);

    return 0;
}

// for client
int ps_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen){
    (void)addrlen;
    
    t_ps_tcp_ctl_block* block = (t_ps_tcp_ctl_block*)ps_get_hostinfo_from_fd(sockfd);
    if (block == NULL){
        printf("ps_recv: ps_listen get block NULL\n");
        return -1;
    }

    if (block->proto == IPPROTO_TCP){
        // bind address and port in block
        const struct sockaddr_in* laddr = (const struct sockaddr_in*)addr;
        block->sport = laddr->sin_port;
        rte_memcpy(&block->sip, &laddr->sin_addr.s_addr, sizeof(uint32_t));
        rte_memcpy(block->localmac, gSrcMac, RTE_ETHER_ADDR_LEN);
        if (!block->is_bind_address){
            // alloc port randomly
            uint16_t port = ps_tcp_alloc_local_port();
            if (port == 0){
                printf("alloc port error in connect\n");
                return -1;
            }
            block->dport = htons(port);
            
            struct in_addr clinet_addr = {0};
            inet_pton(AF_INET, CLIENT_ADDRESS, &clinet_addr);
            rte_memcpy(&block->dip, &clinet_addr.s_addr, sizeof(uint32_t));
        }
        
        // sent SYN tcp fragment
        ps_tcp_sent_syn_fragment(block);
        block->snd_nxt++;
        // set status
        block->status = PS_STATUS_SYN_SENT;

        // wait three-way handshake success
        pthread_mutex_lock(&block->mutex);
        while(block->status == PS_STATUS_SYN_SENT){
            if (block->non_block){
                errno = EINPROGRESS;
                pthread_mutex_unlock(&block->mutex);
                return -1;
            }
            pthread_cond_wait(&block->cond, &block->mutex);
        }
        pthread_mutex_unlock(&block->mutex);
    }

    return 0;
}

ssize_t ps_recv(int fd, void* buf, size_t len, int flags){
    (void)flags; 

    t_ps_tcp_ctl_block* block = (t_ps_tcp_ctl_block*)ps_get_hostinfo_from_fd(fd);
    if (block == NULL){
        printf("ps_recv: ps_listen get block NULL\n");
        return -1;
    }

    ssize_t length = 0;
    int nb_recv = 0;

    if (block->proto == IPPROTO_TCP){
        t_ps_tcp_fragment* fragment = NULL;
        
        pthread_mutex_lock(&block->mutex);
        while ((nb_recv = rte_ring_mc_dequeue(block->recv_buffer, (void**)&fragment)) < 0){
            if (block->status == PS_STATUS_CLOSE_WAIT || block->status == PS_STATUS_CLOSED){
                pthread_mutex_unlock(&block->mutex);
                return 0;
            }
            if (block->non_block){
                pthread_mutex_unlock(&block->mutex);
                errno = EAGAIN;
                return -1;
            }
            pthread_cond_wait(&block->cond, &block->mutex);
        }
        pthread_mutex_unlock(&block->mutex);

        if (fragment->data_len > len){
            rte_memcpy(buf, fragment->data, len);
            int i = 0;
            for (i = 0; i < fragment->data_len - len; i++){
                fragment->data[i] = fragment->data[len + i];
            }
            fragment->data_len -= len;
            length = len;

            rte_ring_mp_enqueue(block->recv_buffer, (void*)fragment);
        } else if (fragment->data_len == 0){
            rte_free(fragment);
            return 0;
        } else{
            rte_memcpy(buf, fragment->data, fragment->data_len);
            length = fragment->data_len;

            rte_free(fragment->data);
            fragment->data = NULL;
            rte_free(fragment);
        }
    }


    if (block->recv_buffer && rte_ring_count(block->recv_buffer) > 0) {
        t_ps_tcp_table* table = ps_get_tcp_table_instance();
        struct eventpoll* ep = table->epoll_set->head;
        for (; ep != NULL; ep = ep->next) {
            epoll_event_cb(ep, block->fd, EPOLLIN);
        }
    }

    return length;
}

uint32_t send_alloc_count = 0;
ssize_t ps_send(int fd, const void* buf, size_t len, int flags){
    (void)flags;

    t_ps_tcp_ctl_block* block = (t_ps_tcp_ctl_block*)ps_get_hostinfo_from_fd(fd);
    if (block == NULL){
        printf("ps_listen get block NULL\n");
        return -1;
    }

    // if (len > block->mss) {
    //     len = block->mss;
    // }

    ssize_t length = 0;
    
    if (block->proto == IPPROTO_TCP){
        // fragment
        t_ps_tcp_fragment* fragment = rte_malloc("tcp_fragment", sizeof(t_ps_tcp_fragment), 0);
        if (fragment == NULL){
            printf("rte_malloc error\n");
        }
        memset(fragment, 0, sizeof(t_ps_tcp_fragment));

        fragment->dst_port = block->sport;
        fragment->src_port = block->dport;
        fragment->recv_ack = block->rcv_nxt;
        // fragment->sent_seq = block->send_seq_num;
        fragment->sent_seq = 0;
        fragment->tcp_flags = RTE_TCP_ACK_FLAG | RTE_TCP_PSH_FLAG;
        fragment->rx_win = PS_TCP_INIT_WINDOW;
        fragment->data_off = 0x50;
        
        fragment->data = rte_malloc("fragment data", len + 1, 0);
        send_alloc_count++;
        if (fragment->data == NULL) {
            fprintf(stderr,
                    "[ps_send] rte_malloc FAILED: alloc_count:%d len=%zu, alloc_size=%zu, "
                    "fragment=%p, errno=%d (%s)\n",
                    send_alloc_count,
                    (size_t)len,
                    (size_t)len + 1,
                    (void *)fragment,
                    rte_errno,
                    rte_strerror(rte_errno));

            rte_malloc_dump_stats(stderr, NULL);

            return -1;
        }
        // memset(fragment->data, 0, len+1);

        rte_memcpy(fragment->data, buf, len);
        fragment->data[len] = '\0';
        fragment->data_len = len;

        length = len;


        int ret = rte_ring_mp_enqueue(block->send_buffer, (void*)fragment);
        if (ret < 0){
            rte_free(fragment->data);
            rte_free(fragment);
            errno = EAGAIN;

            return -1;
        }
        // TODO 
        // rte_ring_mp_enqueue < 0
    }

    return length;
}


extern struct rte_mempool* udp_offload_pool;
extern struct rte_mempool* udp_data_pool;

ssize_t ps_recvfrom(int sockfd, void* buf, size_t len, int flags, 
                    struct sockaddr* src_addr, socklen_t* addr_len ){
       
    // unused
    (void)flags;

    t_ps_local_host* host = (t_ps_local_host*)ps_get_hostinfo_from_fd(sockfd);
    if (host == NULL)  return -1;

    t_ps_offload* offload = NULL;
    
    int nb = -1;
    pthread_mutex_lock(&host->mutex);
    while((nb = rte_ring_mc_dequeue(host->recv_buffer, (void**)&offload)) < 0){
        if (host->non_block){
            errno = EAGAIN;
            pthread_mutex_unlock(&host->mutex);
            return -1;
        }
        
        pthread_cond_wait(&host->cond, &host->mutex);
    }
    pthread_mutex_unlock(&host->mutex);

    if (rte_ring_count(host->recv_buffer) > 0) {
        t_ps_tcp_table *table = ps_get_tcp_table_instance();
        for (struct eventpoll *ep = table->epoll_set->head; ep; ep = ep->next)
            epoll_event_cb(ep, host->fd, EPOLLIN);
    }

    struct sockaddr_in* saddr = (struct sockaddr_in*)src_addr;
    saddr->sin_family = AF_INET;
    saddr->sin_port = offload->sport;
    rte_memcpy(&saddr->sin_addr.s_addr, &offload->sip, sizeof(uint32_t));
    *addr_len = sizeof(struct sockaddr_in);

    uint16_t data_len = offload->total_len - sizeof(struct rte_udp_hdr);

    if (len < offload->total_len - sizeof(struct rte_udp_hdr)){
        unsigned char* ptr = NULL;
        
        rte_memcpy(buf, offload->data, len);
        ptr = rte_malloc("unsigned char", data_len - len, 0);
        memcpy(ptr, offload->data + len, data_len - len);
        offload->total_len -= len;
        rte_mempool_put(udp_data_pool, offload->data);
        offload->data = ptr;
        printf("[recvfrom]data: %s\n", offload->data);

        rte_ring_mp_enqueue(host->recv_buffer, offload);

        return len;
    }else{
        rte_memcpy(buf, offload->data, data_len);
        rte_mempool_put(udp_data_pool, offload->data);
        rte_mempool_put(udp_offload_pool, offload);

        return data_len;
    }

    return 0;
}

ssize_t ps_sendto(int sockfd, const void* buf, size_t len, int flags, 
                    const struct sockaddr* dest_addr, socklen_t addrlen){

    // unused
    (void)flags;
    (void)addrlen;

    t_ps_local_host* host = (t_ps_local_host*)ps_get_hostinfo_from_fd(sockfd);
    if (host == NULL)   return -1;

    t_ps_offload* offload = NULL;

    const struct sockaddr_in* saddr = (const struct sockaddr_in*)dest_addr;

    offload = rte_malloc("offload", sizeof(t_ps_offload), 0);
    if (offload == NULL){
        return -1;
    }

    offload->dip = saddr->sin_addr.s_addr;
    offload->dport = saddr->sin_port;
    offload->sip = host->local_ip;
    offload->sport = host->local_port;
    offload->total_len = len + sizeof(struct rte_udp_hdr);


    char sip_str[INET_ADDRSTRLEN];
    char dip_str[INET_ADDRSTRLEN];

    inet_ntop(AF_INET, &offload->sip, sip_str, sizeof(sip_str));
    inet_ntop(AF_INET, &offload->dip, dip_str, sizeof(dip_str));

    offload->data = rte_malloc("send", len, 0);
    if (offload->data == NULL){
        rte_free(offload);
        return -1;
    }
    rte_memcpy(offload->data, buf, len);

    int ret = rte_ring_mp_enqueue(host->send_buffer, offload);
    if (ret != 0){
        printf("error:%d\n", ret);
    }

    return len;
}

int ps_close(int sockfd){
    t_ps_local_host* host = (t_ps_local_host*)ps_get_hostinfo_from_fd(sockfd);
    if (host == NULL)   return -1;

    if (host->protocal == IPPROTO_UDP){
        LL_DELETE(lhost, host);

        if (host->recv_buffer != NULL){
            rte_free(host->recv_buffer);
        }
        if (host->send_buffer != NULL){
            rte_free(host->send_buffer);
        }

        ps_set_fd_in_bitmap(sockfd);

        rte_free(host);
    }else if (host->protocal == IPPROTO_TCP){
        // server ----> passive close
        t_ps_tcp_ctl_block* block = (t_ps_tcp_ctl_block*)host;
        if (block->status == PS_STATUS_CLOSE_WAIT){
            t_ps_tcp_fragment* fin_fragment = rte_malloc("fin fragment", sizeof(t_ps_tcp_fragment), 0);
            if (fin_fragment == NULL){
                return -1;
            }
            fin_fragment->data = NULL;
            fin_fragment->data_len = 0;
            fin_fragment->src_port = block->dport;
            fin_fragment->dst_port = block->sport;
            fin_fragment->sent_seq = block->snd_nxt;
            fin_fragment->recv_ack = block->rcv_nxt;

            fin_fragment->tcp_flags = RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG;
            fin_fragment->rx_win = PS_TCP_INIT_WINDOW;

            fin_fragment->data_off = 0x50;

            rte_ring_mp_enqueue(block->send_buffer, (void*)fin_fragment);
            block->status = PS_STATUS_LAST_ACK;
        } else if (block->status == PS_STATUS_ESTABLISHED){
            // client ----> active close
            t_ps_tcp_fragment* fin_fragment = rte_malloc("fin fragment", sizeof(t_ps_tcp_fragment), 0);
            if (fin_fragment == NULL){
                return -1;
            }
            fin_fragment->data = NULL;
            fin_fragment->data_len = 0;
            fin_fragment->src_port = block->dport;
            fin_fragment->dst_port = block->sport;
            fin_fragment->sent_seq = block->snd_nxt;
            fin_fragment->recv_ack = block->rcv_nxt;

            fin_fragment->tcp_flags = RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG;
            fin_fragment->rx_win = PS_TCP_INIT_WINDOW;

            fin_fragment->data_off = 0x50;

            rte_ring_mp_enqueue(block->send_buffer, (void*)fin_fragment);
            block->status = PS_STATUS_FIN_WAIT1;
        } else{
            // create in socket
            // t_ps_tcp_table* table = ps_get_tcp_table_instance();
            // LL_DELETE(table->tcp_block_link, block);
            // rte_free(block);
            ps_tcp_destroy_block(block);
        }
        
    }

    return 0;
}
#include "ps_api.h"
#include "ps_link.h"

#define DEFAULT_FD  3

t_ps_local_host_link* lhost;

void ps_print_host_info(t_ps_local_host* host){
    printf("------------host info------------\n");
    printf("host sockfd: %d\n", host->fd);
    
    struct in_addr addr;
    addr.s_addr = host->local_ip;
    printf("host ip: %s\n", inet_ntoa(addr));

    printf("host port: %d\n", ntohs(host->local_port));
    printf("host proto: %d\n", host->protocal);
}

static int ps_get_fd_from_bitmap(void){
    // TODO
    int fd = DEFAULT_FD;

    return fd;
}

t_ps_local_host* ps_get_hostinfo_from_fd(int sockfd){
    t_ps_local_host* host;
    for (host = lhost->head; host != NULL; host = host->next){
        if (sockfd == host->fd){
            return host;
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

int ps_socket(int domain, int type, int protocal){
    // unused
    (void)domain;
    (void)protocal;
    
    int fd = ps_get_fd_from_bitmap();
    t_ps_local_host* host = rte_malloc("local host", sizeof(t_ps_local_host), 0);
    if (host == NULL){
        return -1;
    }
    memset(host, 0, sizeof(t_ps_local_host));

    host->fd = fd;
    if (type == SOCK_DGRAM){
        host->protocal = IPPROTO_UDP;
    }else if (type == SOCK_STREAM){
        host->protocal = IPPROTO_TCP;
    }
    
    host->recv_buffer = rte_ring_create("recv buffer", BUFFER_SIZE, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);
    if (host->recv_buffer == NULL){
        rte_free(host);
        return -1;
    }

    host->send_buffer = rte_ring_create("send buffer", BUFFER_SIZE, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);
    if (host->send_buffer == NULL){
        rte_ring_free(host->recv_buffer);
        rte_free(host);
        return -1;
    }

    pthread_cond_t blank_cond = PTHREAD_COND_INITIALIZER;
    rte_memcpy(&host->cond, &blank_cond, sizeof(pthread_cond_t));

    pthread_mutex_t blank_mutex = PTHREAD_MUTEX_INITIALIZER;
    rte_memcpy(&host->mutex, &blank_mutex, sizeof(pthread_mutex_t));

    LL_ADD(lhost, host);

    return fd;
}

int ps_bind(int sockfd, const struct sockaddr* addr, socklen_t addrlen){
    // unused
    (void)addrlen;

    t_ps_local_host* host = ps_get_hostinfo_from_fd(sockfd);
    if (host == NULL)   return -1;

    const struct sockaddr_in* laddr = (const struct sockaddr_in*)addr;
    host->local_port = laddr->sin_port;
    rte_memcpy(&host->local_ip, &laddr->sin_addr.s_addr, sizeof(uint32_t));
    rte_memcpy(host->local_mac, gSrcMac, RTE_ETHER_ADDR_LEN);
    
    ps_print_host_info(host);

    return 0;
}

ssize_t ps_recvfrom(int sockfd, void* buf, size_t len, int flags, 
                    struct sockaddr* src_addr, socklen_t* addr_len ){
       
    // unused
    (void)flags;
    (void)addr_len;

    t_ps_local_host* host = ps_get_hostinfo_from_fd(sockfd);
    if (host == NULL)  return -1;

    t_ps_offload* offload = NULL;
    
    int nb = -1;
    pthread_mutex_lock(&host->mutex);
    while((nb = rte_ring_mc_dequeue(host->recv_buffer, (void**)&offload)) < 0){
        pthread_cond_wait(&host->cond, &host->mutex);
    }
    pthread_mutex_unlock(&host->mutex);

    // nb = rte_ring_mc_dequeue(host->send_buffer, (void**)&offload);
    // if (nb < 0){
    //     printf("recvfrom rte_ring_mc_dequeue nb = 0\n");
    //     return -1;
    // }

    struct sockaddr_in* saddr = (struct sockaddr_in*)src_addr;
    saddr->sin_port = offload->dport;
    rte_memcpy(&saddr->sin_addr.s_addr, &offload->sip, sizeof(uint32_t));

    uint16_t data_len = offload->total_len - sizeof(struct rte_udp_hdr);

    if (len < offload->total_len - sizeof(struct rte_udp_hdr)){
        unsigned char* ptr = NULL;
        
        rte_memcpy(buf, offload->data, len);
        ptr = rte_malloc("unsigned char", data_len - len, 0);
        memcpy(ptr, offload->data + len, data_len - len);
        offload->total_len -= len;
        rte_free(offload->data);
        offload->data = ptr;

        rte_ring_mp_enqueue(host->recv_buffer, offload);

        return len;
    }else{
        rte_memcpy(buf, offload->data, data_len);
        rte_free(offload->data);
        rte_free(offload);

        return data_len;
    }

    return 0;
}

size_t ps_sendto(int sockfd, const void* buf, size_t len, int flags, 
                    const struct sockaddr* dest_addr, socklen_t addrlen){

    // unused
    (void)flags;
    (void)addrlen;

    t_ps_local_host* host = ps_get_hostinfo_from_fd(sockfd);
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

    offload->data = rte_malloc("send", len, 0);
    if (offload->data == NULL){
        rte_free(offload);
        return -1;
    }
    rte_memcpy(offload->data, buf, len);

    rte_ring_mp_enqueue(host->send_buffer, offload);

    return len;
}

int ps_close(int sockfd){
    t_ps_local_host* host = ps_get_hostinfo_from_fd(sockfd);
    if (host == NULL)   return -1;

    LL_DELETE(lhost, host);

    if (host->recv_buffer != NULL){
        rte_ring_free(host->recv_buffer);
    }
    if (host->send_buffer != NULL){
        rte_ring_free(host->send_buffer);
    }

    rte_free(host);

    return 0;
}
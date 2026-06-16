#include "ps_api.h"
#include "ps_link.h"

#define DEFAULT_FD  3

t_ps_local_host_link* lhost = NULL;

static int ps_get_fd_from_bitmap(void){
    // TODO
    int fd = DEFAULT_FD;

    return fd;
}

static t_ps_local_host* ps_get_hostinfo_from_fd(int sockfd){
    t_ps_local_host* host;
    for (host = lhost->head; host != NULL; host = host->next){
        if (sockfd == host->fd){
            return host;
        }
    }

    return NULL;
}

int ps_socket(int domain, int type, int protocal){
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

    LL_ADD(lhost, host);

    return 0;
}

int ps_bind(int sockfd, const struct sockaddr* addr, socklen_t addrlen){
    t_ps_local_host* host = ps_get_hostinfo_from_fd(sockfd);
    if (host == NULL)   return -1;

    struct sockaddr_in* laddr = (struct sockaddr_in*)addr;
    host->local_port = laddr->sin_port;
    rte_memcpy(&host->local_ip, laddr->sin_addr.s_addr, sizeof(uint32_t));
    rte_memcpy(host->local_mac, gSrcMac, RTE_ETHER_ADDR_LEN);

    return 0;
}

ssize_t ps_recvfrom(int sockfd, void* buf, size_t len, int flags, 
                    struct sockaddr* src_addr, socklen_t* addr_len ){
                
    t_ps_local_host* host = ps_get_hostinfo_from_fd(sockfd);
    if (host == NULL)   return -1;
}

size_t ps_sendto(int sockfd, const void* buf, size_t len, int flags, 
                    const struct sockaddr* dest_addr, socklen_t addrlen){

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
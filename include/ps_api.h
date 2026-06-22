#ifndef __PS_API_H__
#define __PS_API_H__

#include <stdlib.h>
#include <rte_ethdev.h>
#include <rte_ring.h>

#include "ps_link.h"
#include "ps_udp.h"

#define BUFFER_SIZE 4096

typedef struct s_ps_local_host{
    int fd;
    uint8_t protocal;

    uint32_t local_ip;
    uint8_t local_mac[RTE_ETHER_ADDR_LEN];
    uint16_t local_port;

    struct s_ps_local_host* next;
    struct s_ps_local_host* prev;

    struct rte_ring* recv_buffer;
    struct rte_ring* send_buffer;

    pthread_cond_t cond;
    pthread_mutex_t mutex;

} t_ps_local_host;

typedef struct s_ps_local_host_link{
    t_ps_local_host* head;
    t_ps_local_host* tail;
} t_ps_local_host_link;


extern uint8_t gSrcMac[RTE_ETHER_ADDR_LEN];

t_ps_local_host* ps_get_hostinfo_from_fd(int sockfd);
t_ps_local_host* ps_get_hostinfo_from_ip_port(uint32_t ip, uint16_t port, uint8_t protocal);
void ps_print_host_info(t_ps_local_host* host);

int ps_socket(int domain, int type, int protocal);
int ps_bind(int sockfd, const struct sockaddr* addr, socklen_t addrlen);
ssize_t ps_recvfrom(int sockfd, void* buf, size_t len, int flags, 
                    struct sockaddr* src_addr, socklen_t* addr_len );

size_t ps_sendto(int sockfd, const void* buf, size_t len, int flags, 
                    const struct sockaddr* dest_addr, socklen_t addrlen);

int ps_close(int sockfd);

#endif
#ifndef __PS_API_H__
#define __PS_API_H__

#include <stdlib.h>
#include <rte_ethdev.h>
#include <rte_ring.h>
#include <string.h>

#include "ps_link.h"
#include "ps_udp.h"
#include "ps_tcp.h"


#define BUFFER_SIZE 4096

#define MAX_FD  65536

typedef struct s_ps_local_host{
    int non_block;
    int fd;

    uint32_t local_ip;
    uint16_t local_port;
    uint8_t protocal;

    uint8_t local_mac[RTE_ETHER_ADDR_LEN];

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
void* ps_get_hostinfo_from_fd(int sockfd);
t_ps_local_host* ps_get_hostinfo_from_ip_port(uint32_t ip, uint16_t port, uint8_t protocal);
void ps_print_host_info(t_ps_local_host* host);

int ps_socket(int domain, int type, int protocal);
int ps_bind(int sockfd, const struct sockaddr* addr, socklen_t addrlen);
ssize_t ps_recvfrom(int sockfd, void* buf, size_t len, int flags, 
                    struct sockaddr* src_addr, socklen_t* addr_len );

ssize_t ps_sendto(int sockfd, const void* buf, size_t len, int flags, 
                    const struct sockaddr* dest_addr, socklen_t addrlen);

int ps_close(int sockfd);
ssize_t ps_send(int fd, const void* buf, size_t len, int flags);
ssize_t ps_recv(int fd, void* buf, size_t len, int flags);
int ps_accept(int sockfd, struct sockaddr* addr, socklen_t* addr_len);
int ps_listen(int fd, int backlog);
int ps_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
int ps_get_fd_from_bitmap(void);
int ps_set_fd_in_bitmap(int fd);
int ps_to_user_fd(int fd);
int ps_to_inner_fd(int fd);
int ps_is_ustack_fd(int fd);

#endif
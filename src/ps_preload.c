#include "ps_preload.h"


pthread_once_t hook_once = PTHREAD_ONCE_INIT;
pthread_once_t stack_once = PTHREAD_ONCE_INIT;
static __thread int in_ustack_internal;
static volatile int stack_initializing;
static volatile int stack_ready;

int (*libc_socket)(int, int, int);
int (*libc_bind)(int, const struct sockaddr *, socklen_t);
int (*libc_listen)(int, int);
int (*libc_accept)(int, struct sockaddr *, socklen_t *);
int (*libc_connect)(int, const struct sockaddr *, socklen_t);
ssize_t (*libc_send)(int, const void *, size_t, int);
ssize_t (*libc_recv)(int, void *, size_t, int);
ssize_t (*libc_recvfrom)(int, void*, size_t, int, struct sockaddr*, socklen_t*);
int (*libc_close)(int);
int (*libc_epoll_create)(int);
int (*libc_epoll_ctl)(int, int, int, struct epoll_event *);
int (*libc_epoll_wait)(int, struct epoll_event *, int, int);
size_t (*libc_sendto)(int, const void* , size_t, int, const struct sockaddr*, socklen_t);

void ps_hook_init_once(void){
    libc_socket = dlsym(RTLD_NEXT, "socket");
    libc_bind = dlsym(RTLD_NEXT, "bind");
    libc_listen = dlsym(RTLD_NEXT, "listen");
    libc_accept = dlsym(RTLD_NEXT, "accept");
    libc_connect = dlsym(RTLD_NEXT, "connect");
    libc_send = dlsym(RTLD_NEXT, "send");
    libc_recv = dlsym(RTLD_NEXT, "recv");
    libc_close = dlsym(RTLD_NEXT, "close");
    libc_epoll_create = dlsym(RTLD_NEXT, "epoll_create");
    libc_epoll_ctl = dlsym(RTLD_NEXT, "epoll_ctl");
    libc_epoll_wait = dlsym(RTLD_NEXT, "epoll_wait");
}

void ps_stack_init_once(){
    stack_initializing = 1;
    in_ustack_internal = 1;

    ps_stack_runtime();

    in_ustack_internal = 0;
    stack_ready = 1;
    stack_initializing = 0;
}

int socket(int domain, int type, int protocal){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_socket(domain, type, protocal);
    }
    pthread_once(&stack_once, ps_stack_init_once);

    int fd = ps_socket(domain, type, protocal);

    return ps_to_user_fd(fd);
}

int bind(int sockfd, const struct sockaddr* addr, socklen_t addrlen){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_bind(sockfd, addr, addrlen);
    }
    if (!ps_is_ustack_fd(sockfd))   return libc_bind(sockfd, addr, addrlen);

    sockfd = ps_to_inner_fd(sockfd);
    return ps_bind(sockfd, addr, addrlen);
}

int listen(int fd, int backlog){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_listen(fd, backlog);
    }
    if (!ps_is_ustack_fd(fd))   return libc_listen(fd, backlog);

    fd = ps_to_inner_fd(fd);
    return ps_listen(fd, backlog);
}

int accept(int sockfd, struct sockaddr* addr, socklen_t* addr_len){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_accept(sockfd, addr, addr_len);
    }
    if (!ps_is_ustack_fd(sockfd))   return libc_accept(sockfd, addr, addr_len);

    sockfd = ps_to_inner_fd(sockfd);
    return ps_accept(sockfd, addr, addr_len);
}

int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_connect(sockfd, addr, addrlen);
    }
    if (!ps_is_ustack_fd(sockfd))   return libc_connect(sockfd, addr, addrlen);

    sockfd = ps_to_inner_fd(sockfd);
    return ps_connect(sockfd, addr, addrlen);
}

ssize_t recv(int fd, void* buf, size_t len, int flags){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_recv(fd, buf, len, flags);
    }
    if (!ps_is_ustack_fd(fd))   return libc_recv(fd, buf, len, flags);

    fd = ps_to_inner_fd(fd);
    return ps_recv(fd, buf, len, flags);
}

ssize_t send(int fd, const void* buf, size_t len, int flags){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_send(fd, buf, len, flags);
    }
    if (!ps_is_ustack_fd(fd))   return libc_send(fd, buf, len, flags);

    fd = ps_to_inner_fd(fd);
    return ps_send(fd, buf, len, flags);
}

ssize_t recvfrom(int sockfd, void* buf, size_t len, int flags, 
                    struct sockaddr* src_addr, socklen_t* addr_len ){

    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_recvfrom(sockfd, buf, len, flags, src_addr, addr_len);
    }
    if (!ps_is_ustack_fd(sockfd))   return libc_recvfrom(sockfd, buf, len, flags, src_addr, addr_len);

    sockfd = ps_to_inner_fd(sockfd);
    return ps_recvfrom(sockfd, buf, len, flags, src_addr, addr_len);
}

ssize_t sendto(int sockfd, const void* buf, size_t len, int flags, 
                    const struct sockaddr* dest_addr, socklen_t addrlen){

    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_sendto(sockfd, buf, len, flags, dest_addr, addrlen);
    }
    if (!ps_is_ustack_fd(sockfd))   return libc_sendto(sockfd, buf, len, flags, dest_addr, addrlen);

    sockfd = ps_to_inner_fd(sockfd);
    return ps_sendto(sockfd, buf, len, flags, dest_addr, addrlen);
}

int close(int sockfd){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_close(sockfd);
    }
    if (!ps_is_ustack_fd(sockfd))   return libc_close(sockfd);
    
    sockfd = ps_to_inner_fd(sockfd);
    return ps_close(sockfd);
}

int epoll_create(int size){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_epoll_create(size);
    }

    int epfd = ps_epoll_create(size);
    return ps_to_user_fd(epfd);
}

int epoll_ctl(int epfd, int op, int fd, struct epoll_event *event){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_epoll_ctl(epfd, op, fd, event);
    }

    if (!ps_is_ustack_fd(epfd))     return libc_epoll_ctl(epfd, op, fd, event);

    epfd = ps_to_user_fd(epfd);
    return ps_epoll_ctl(epfd, op, fd, event);
}

int epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_epoll_wait(epfd, events, maxevents, timeout);
    }
    if (!ps_is_ustack_fd(epfd))     return libc_epoll_wait(epfd, events, maxevents, timeout);

    epfd = ps_to_user_fd(epfd);
    return ps_epoll_wait(epfd, events, maxevents, timeout);
}

__attribute__((constructor))
static void ps_preload_ctor(void){
    pthread_once(&hook_once, ps_hook_init_once);
}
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
int (*libc_epoll_create1)(int);
int (*libc_eventfd)(unsigned int, int);
int (*libc_epoll_ctl)(int, int, int, struct epoll_event *);
int (*libc_epoll_wait)(int, struct epoll_event *, int, int);
ssize_t (*libc_sendto)(int, const void* , size_t, int, const struct sockaddr*, socklen_t);
ssize_t (*libc_write)(int fd, const void *buf, size_t count);
ssize_t (*libc_read)(int fd, void *buf, size_t count);
int (*libc_accept4)(int, struct sockaddr *, socklen_t *, int);
int (*libc_fcntl64)(int, int, ...);
int (*libc_fcntl)(int, int, ...);
int (*libc_setsockopt)(int, int, int, const void *, socklen_t);
int (*libc_getsockopt)(int, int, int, void *, socklen_t *);
int (*libc_getsockname)(int, struct sockaddr *, socklen_t *);
int (*libc_getpeername)(int, struct sockaddr *, socklen_t *);
int (*libc_shutdown)(int, int);
int (*libc_ioctl)(int fd, unsigned long request, ...);
ssize_t (*libc_writev)(int fd, const struct iovec *iov, int iovcnt);
int (*libc_epoll_pwait)(int, struct epoll_event *, int, int, const sigset_t *);
ssize_t (*libc_recvmsg)(int, struct msghdr*, int);
ssize_t (*libc_readv)(int fd, const struct iovec *iov, int iovcnt);
ssize_t (*libc___read_chk)(int, void *, size_t, size_t);

int (*libc_select)(int, fd_set*, fd_set*, fd_set*, struct timeval *);

void ps_hook_init_once(void){
    libc_socket = dlsym(RTLD_NEXT, "socket");
    libc_bind = dlsym(RTLD_NEXT, "bind");
    libc_listen = dlsym(RTLD_NEXT, "listen");
    libc_accept = dlsym(RTLD_NEXT, "accept");
    libc_accept4 = dlsym(RTLD_NEXT, "accept4");
    libc_connect = dlsym(RTLD_NEXT, "connect");
    libc_send = dlsym(RTLD_NEXT, "send");
    libc_recv = dlsym(RTLD_NEXT, "recv");
    libc_close = dlsym(RTLD_NEXT, "close");
    libc_epoll_create = dlsym(RTLD_NEXT, "epoll_create");
    libc_epoll_ctl = dlsym(RTLD_NEXT, "epoll_ctl");
    libc_epoll_wait = dlsym(RTLD_NEXT, "epoll_wait");
    libc_epoll_create1 = dlsym(RTLD_NEXT, "epoll_create1");
    libc_eventfd = dlsym(RTLD_NEXT, "eventfd");
    libc_write = dlsym(RTLD_NEXT, "write");
    libc_writev = dlsym(RTLD_NEXT, "writev");
    libc_read = dlsym(RTLD_NEXT, "read");
    libc_fcntl = dlsym(RTLD_NEXT, "fcntl");
    libc_fcntl64 = dlsym(RTLD_NEXT, "fcntl64");
    libc_ioctl = dlsym(RTLD_NEXT, "ioctl");
    libc_epoll_pwait = dlsym(RTLD_NEXT, "epoll_pwait");

    libc_setsockopt = dlsym(RTLD_NEXT, "setsockopt");
    libc_getsockopt = dlsym(RTLD_NEXT, "getsockopt");
    libc_getsockname = dlsym(RTLD_NEXT, "getsockname");
    libc_getpeername = dlsym(RTLD_NEXT, "getpeername");
    libc_shutdown = dlsym(RTLD_NEXT, "shutdown");
    
    libc_recvmsg = dlsym(RTLD_NEXT, "recvmsg");
    libc_readv = dlsym(RTLD_NEXT, "readv");
    libc___read_chk = dlsym(RTLD_NEXT, "__read_chk");

    libc_select = dlsym(RTLD_NEXT, "select");
}   

void ps_stack_init_once(){
    stack_initializing = 1;
    in_ustack_internal = 1;

    ps_stack_runtime();

    in_ustack_internal = 0;
    stack_ready = 1;
    stack_initializing = 0;
}


int ioctl(int fd, unsigned long request, ...)
{
    pthread_once(&hook_once, ps_hook_init_once);

    va_list ap;
    void *argp = NULL;

    va_start(ap, request);
    argp = va_arg(ap, void *);
    va_end(ap);

    if (stack_initializing || in_ustack_internal || !ps_is_ustack_fd(fd)) {
        return libc_ioctl(fd, request, argp);
    }

    int inner_fd = ps_to_inner_fd(fd);

    if (request == FIONBIO) {
        int on = 0;
        if (argp)
            on = *(int *)argp;

        t_ps_tcp_ctl_block *block =
            (t_ps_tcp_ctl_block *)ps_get_hostinfo_from_fd(inner_fd);

        if (!block) {
            errno = EBADF;
            return -1;
        }

        block->non_block = !!on;
        errno = 0;

        return 0;
    }

    errno = ENOTTY;
    return -1;
}

int fcntl(int fd, int cmd, ...){
    // printf("[fcntl begin]fd=%d\n", fd);
    pthread_once(&hook_once, ps_hook_init_once);

    va_list ap;
    void *argp = NULL;
    long arg = 0;
    int has_arg = 0;

    va_start(ap, cmd);

    switch (cmd) {
    case F_DUPFD:
    case F_DUPFD_CLOEXEC:
    case F_SETFD:
    case F_SETFL:
    case F_SETOWN:
        arg = va_arg(ap, long);
        has_arg = 1;
        break;

    case F_GETLK:
    case F_SETLK:
    case F_SETLKW:
        argp = va_arg(ap, void *);
        has_arg = 2;
        break;

    default:
        break;
    }

    va_end(ap);

    if (stack_initializing || in_ustack_internal || !ps_is_ustack_fd(fd)) {
        if (has_arg == 1) {
            return libc_fcntl(fd, cmd, arg);
        } else if (has_arg == 2) {
            return libc_fcntl(fd, cmd, argp);
        } else {
            return libc_fcntl(fd, cmd);
        }
    }

    t_ps_tcp_ctl_block* block = (t_ps_tcp_ctl_block *)ps_get_hostinfo_from_fd(ps_to_inner_fd(fd));

    switch (cmd) {
    case F_GETFD:
        return 0;

    case F_SETFD:
        return 0;

    case F_GETFL:
        return O_RDWR | (block && block->non_block ? O_NONBLOCK : 0);

    case F_SETFL:
    {
        int flags = (int)arg;
        block->non_block = !!(flags & O_NONBLOCK);

        return 0;
    }
        

    case F_GETLK:
        if (argp != NULL) {
            struct flock *fl = (struct flock *)argp;
            fl->l_type = F_UNLCK;
            return 0;
        }
        errno = EINVAL;
        int ret = O_RDWR | (block && block->non_block ? O_NONBLOCK : 0);

        return -1;

    case F_SETLK:
    case F_SETLKW:
        return 0;

    default:
        return 0;
    }
}


int fcntl64(int fd, int cmd, ...){
    pthread_once(&hook_once, ps_hook_init_once);

    va_list ap;
    void *argp = NULL;
    long arg = 0;
    int has_arg = 0;

    va_start(ap, cmd);
    switch (cmd) {
    case F_DUPFD:
    case F_DUPFD_CLOEXEC:
    case F_SETFD:
    case F_SETFL:
    case F_SETOWN:
        arg = va_arg(ap, long);
        has_arg = 1;
        break;
    case F_GETLK:
    case F_SETLK:
    case F_SETLKW:
        argp = va_arg(ap, void *);
        has_arg = 2;
        break;
    default:
        break;
    }
    va_end(ap);

    if (stack_initializing || in_ustack_internal || !ps_is_ustack_fd(fd)) {
        if (has_arg == 1) return libc_fcntl64(fd, cmd, arg);
        if (has_arg == 2) return libc_fcntl64(fd, cmd, argp);
        return libc_fcntl64(fd, cmd);
    }

    t_ps_tcp_ctl_block* block = (t_ps_tcp_ctl_block *)ps_get_hostinfo_from_fd(ps_to_inner_fd(fd));

    switch (cmd) {
    case F_GETFD:
        return 0;

    case F_SETFD:
        return 0;

    case F_GETFL:
        return O_RDWR | (block && block->non_block ? O_NONBLOCK : 0);

    case F_SETFL:
    {
        int flags = (int)arg;
        block->non_block = !!(flags & O_NONBLOCK);

        return 0;
    }
        

    case F_GETLK:
        if (argp != NULL) {
            struct flock *fl = (struct flock *)argp;
            fl->l_type = F_UNLCK;
            return 0;
        }
        errno = EINVAL;
        int ret = O_RDWR | (block && block->non_block ? O_NONBLOCK : 0);

        return -1;

    case F_SETLK:
    case F_SETLKW:
        return 0;

    default:
        return 0;
    }
}


int setsockopt(int sockfd, int level, int optname,
               const void *optval, socklen_t optlen)
{
    pthread_once(&hook_once, ps_hook_init_once);

    if (!ps_is_ustack_fd(sockfd)) {
        return libc_setsockopt(sockfd, level, optname, optval, optlen);
    }

    int inner_fd = ps_to_inner_fd(sockfd);
    t_ps_local_host *host = ps_get_hostinfo_from_fd(inner_fd);
    if (host == NULL) {
        errno = EBADF;
        return -1;
    }


    if (level == SOL_SOCKET) {
        switch (optname) {
        case SO_REUSEADDR:
#ifdef SO_REUSEPORT
        case SO_REUSEPORT:
#endif
        case SO_KEEPALIVE:
        case SO_SNDBUF:
        case SO_RCVBUF:
        case SO_LINGER:
        case SO_ERROR:
            return 0;
        default:
            return 0;
        }
    }

    if (level == IPPROTO_TCP) {
        switch (optname) {
        case TCP_NODELAY:
#ifdef TCP_CORK
        case TCP_CORK:
#endif
#ifdef TCP_KEEPIDLE
        case TCP_KEEPIDLE:
#endif
#ifdef TCP_KEEPINTVL
        case TCP_KEEPINTVL:
#endif
#ifdef TCP_KEEPCNT
        case TCP_KEEPCNT:
#endif
            return 0;
        default:
            return 0;
        }
    }

    if (level == IPPROTO_IP) {
        return 0;
    }

    return 0;
}


int getsockopt(int sockfd, int level, int optname,
               void *optval, socklen_t *optlen)
{
    pthread_once(&hook_once, ps_hook_init_once);

    if (!ps_is_ustack_fd(sockfd)) {
        return libc_getsockopt(sockfd, level, optname, optval, optlen);
    }

    int inner_fd = ps_to_inner_fd(sockfd);
    t_ps_local_host *host = ps_get_hostinfo_from_fd(inner_fd);
    if (host == NULL) {
        errno = EBADF;
        return -1;
    }

    if (optval == NULL || optlen == NULL) {
        errno = EFAULT;
        return -1;
    }

    if (level == SOL_SOCKET && optname == SO_ERROR) {
        if (*optlen >= sizeof(int)) {
            int err = 0;
            memcpy(optval, &err, sizeof(int));
            *optlen = sizeof(int);
            return 0;
        }
        errno = EINVAL;
        return -1;
    }

    if (*optlen >= sizeof(int)) {
        int val = 0;
        memcpy(optval, &val, sizeof(int));
        *optlen = sizeof(int);
        return 0;
    }

    errno = EINVAL;
    return -1;
}


int getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen)
{
    pthread_once(&hook_once, ps_hook_init_once);

    if (!ps_is_ustack_fd(sockfd)) {
        return libc_getsockname(sockfd, addr, addrlen);
    }

    int inner_fd = ps_to_inner_fd(sockfd);
    t_ps_local_host *host = ps_get_hostinfo_from_fd(inner_fd);
    if (host == NULL) {
        errno = EBADF;
        return -1;
    }

    if (addr == NULL || addrlen == NULL || *addrlen < sizeof(struct sockaddr_in)) {
        errno = EINVAL;
        return -1;
    }

    struct sockaddr_in *sin = (struct sockaddr_in *)addr;
    memset(sin, 0, sizeof(*sin));

    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = host->local_ip;
    sin->sin_port = host->local_port;

    *addrlen = sizeof(struct sockaddr_in);
    return 0;
}

int getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen)
{
    pthread_once(&hook_once, ps_hook_init_once);

    if (!ps_is_ustack_fd(sockfd)) {
        return libc_getpeername(sockfd, addr, addrlen);
    }

    int inner_fd = ps_to_inner_fd(sockfd);
    t_ps_local_host *host = ps_get_hostinfo_from_fd(inner_fd);
    if (host == NULL) {
        errno = EBADF;
        return -1;
    }

    if (addr == NULL || addrlen == NULL || *addrlen < sizeof(struct sockaddr_in)) {
        errno = EINVAL;
        return -1;
    }

    struct sockaddr_in *sin = (struct sockaddr_in *)addr;
    memset(sin, 0, sizeof(*sin));

    sin->sin_family = AF_INET;

    if (host->protocal == IPPROTO_TCP) {
        t_ps_tcp_ctl_block *block = (t_ps_tcp_ctl_block *)host;
        sin->sin_addr.s_addr = block->sip;
        sin->sin_port = block->sport;
    } else {
        errno = ENOTCONN;
        return -1;
    }

    *addrlen = sizeof(struct sockaddr_in);
    return 0;
}

int shutdown(int sockfd, int how)
{
    pthread_once(&hook_once, ps_hook_init_once);

    if (!ps_is_ustack_fd(sockfd)) {
        return libc_shutdown(sockfd, how);
    }

    int inner_fd = ps_to_inner_fd(sockfd);
    t_ps_local_host *host = ps_get_hostinfo_from_fd(inner_fd);
    if (host == NULL) {
        errno = EBADF;
        return -1;
    }

    /*
     * TODO。
     */
    switch (how) {
    case SHUT_RD:
    case SHUT_WR:
    case SHUT_RDWR:
        return 0;
    default:
        errno = EINVAL;
        return -1;
    }
}


int socket(int domain, int type, int protocol){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_socket(domain, type, protocol);
    }

    int base_type = type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC);

    if (domain != AF_INET ||
        (base_type != SOCK_STREAM && base_type != SOCK_DGRAM)) {
        return libc_socket(domain, type, protocol);
    }

    pthread_once(&stack_once, ps_stack_init_once);

    int fd = ps_socket(domain, base_type, protocol);

    fd = ps_to_user_fd(fd);

    return fd;
}

int bind(int sockfd, const struct sockaddr* addr, socklen_t addrlen){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_bind(sockfd, addr, addrlen);
    }
    if (!ps_is_ustack_fd(sockfd))   return libc_bind(sockfd, addr, addrlen);

    sockfd = ps_to_inner_fd(sockfd);
    int ret = ps_bind(sockfd, addr, addrlen);

    return ret;
}

int listen(int fd, int backlog){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_listen(fd, backlog);
    }
    if (!ps_is_ustack_fd(fd))   return libc_listen(fd, backlog);

    fd = ps_to_inner_fd(fd);

    int ret = ps_listen(fd, backlog);

    return ret;
}

int accept(int sockfd, struct sockaddr* addr, socklen_t* addr_len){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_accept(sockfd, addr, addr_len);
    }
    if (!ps_is_ustack_fd(sockfd))   return libc_accept(sockfd, addr, addr_len);

    sockfd = ps_to_inner_fd(sockfd);
    int clientfd = ps_accept(sockfd, addr, addr_len);
    clientfd = ps_to_user_fd(clientfd);
    
    return clientfd;
}

int accept4(int sockfd, struct sockaddr *addr, socklen_t *addrlen, int flags){
    pthread_once(&hook_once, ps_hook_init_once);

    if (stack_initializing || in_ustack_internal) {
        return libc_accept4(sockfd, addr, addrlen, flags);
    }

    if (!ps_is_ustack_fd(sockfd)) {
        return libc_accept4(sockfd, addr, addrlen, flags);
    }

    int inner_fd = ps_to_inner_fd(sockfd);
    int clientfd = ps_accept(inner_fd, addr, addrlen);
    if (clientfd < 0) {
        return -1;
    }

    int user_fd = ps_to_user_fd(clientfd);

    if (flags & SOCK_NONBLOCK) {
        fcntl(user_fd, F_SETFL, O_NONBLOCK);
    }

    if (flags & SOCK_CLOEXEC) {
        fcntl(user_fd, F_SETFD, FD_CLOEXEC);
    }

    errno = 0;
    return user_fd;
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
    int ret = ps_recvfrom(sockfd, buf, len, flags, src_addr, addr_len);

    return ret;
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

ssize_t read(int fd, void *buf, size_t count){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_read(fd, buf, count);
    }

    if(!ps_is_ustack_fd(fd)){
        return libc_read(fd, buf, count);
    }

    fd = ps_to_inner_fd(fd);
    return ps_recv(fd, buf, count, 0);
}

ssize_t __read_chk(int fd, void *buf, size_t count, size_t buflen){
    pthread_once(&hook_once, ps_hook_init_once);

    if (stack_initializing || in_ustack_internal || !ps_is_ustack_fd(fd)) {
        return libc___read_chk(fd, buf, count, buflen);
    }

    int inner_fd = ps_to_inner_fd(fd);
    return ps_recv(inner_fd, buf, count, 0);
}

ssize_t recvmsg(int fd, struct msghdr *msg, int flags){
    pthread_once(&hook_once, ps_hook_init_once);

    if (!ps_is_ustack_fd(fd))
        return libc_recvmsg(fd, msg, flags);

    // TODO
}

ssize_t write(int fd, const void *buf, size_t count){
    // printf("write\n");
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_write(fd, buf, count);
    }

    if (!ps_is_ustack_fd(fd)){
        return libc_write(fd, buf, count);
    }

    fd = ps_to_inner_fd(fd);
    return ps_send(fd, buf, count, 0);
}

ssize_t writev(int fd, const struct iovec *iov, int iovcnt)
{
    pthread_once(&hook_once, ps_hook_init_once);

    if (stack_initializing || in_ustack_internal ||
        !ps_is_ustack_fd(fd)) {
        return libc_writev(fd, iov, iovcnt);
    }

    if (iovcnt < 0 || (iovcnt > 0 && iov == NULL)) {
        errno = EINVAL;
        return -1;
    }

#ifdef IOV_MAX
    if (iovcnt > IOV_MAX) {
        errno = EINVAL;
        return -1;
    }
#endif

    if (iovcnt == 0) {
        return 0;
    }

    size_t length = 0;
    int nonempty = 0;
    const void *single_buffer = NULL;

    for (int i = 0; i < iovcnt; i++) {
        size_t n = iov[i].iov_len;

        if (n == 0) {
            continue;
        }

        if (n > (size_t)SSIZE_MAX - length) {
            errno = EINVAL;
            return -1;
        }

        if (iov[i].iov_base == NULL) {
            errno = EFAULT;
            return -1;
        }

        length += n;
        nonempty++;
        single_buffer = iov[i].iov_base;
    }

    if (nonempty == 0) {
        return 0;
    }

    int inner_fd = ps_to_inner_fd(fd);

    if (nonempty == 1) {
        return ps_send(inner_fd, single_buffer, length, 0);
    }

    /* 小响应：按原顺序合并，再调用一次 ps_send */
    enum { MERGE_LIMIT = 2048 };

    if (length <= MERGE_LIMIT) {
        unsigned char merged[MERGE_LIMIT];
        size_t offset = 0;

        for (int i = 0; i < iovcnt; i++) {
            if (iov[i].iov_len == 0) {
                continue;
            }

            memcpy(merged + offset,
                   iov[i].iov_base,
                   iov[i].iov_len);

            offset += iov[i].iov_len;
        }

        return ps_send(inner_fd, merged, length, 0);
    }

    /* 大响应：保持原来的逐项发送路径 */
    ssize_t total = 0;

    for (int i = 0; i < iovcnt; i++) {
        if (iov[i].iov_len == 0) {
            continue;
        }

        ssize_t n = ps_send(inner_fd,
                            iov[i].iov_base,
                            iov[i].iov_len,
                            0);

        if (n < 0) {
            return total > 0 ? total : -1;
        }

        total += n;

        if ((size_t)n < iov[i].iov_len) {
            break;
        }
    }

    return total;
}


// ssize_t writev(int fd, const struct iovec *iov, int iovcnt){
//     pthread_once(&hook_once, ps_hook_init_once);
//     if (stack_initializing || in_ustack_internal) {
//         return libc_writev(fd, iov, iovcnt);
//     }

//     if (!ps_is_ustack_fd(fd)) {
//         return libc_writev(fd, iov, iovcnt);
//     }

//     if (iov == NULL || iovcnt < 0) {
//         errno = EINVAL;
//         return -1;
//     }

//     int inner_fd = ps_to_inner_fd(fd);
//     ssize_t total = 0;

//     for (int i = 0; i < iovcnt; i++) {
//         if (iov[i].iov_len == 0) continue;

//         ssize_t n = ps_send(inner_fd, iov[i].iov_base, iov[i].iov_len, 0);

//         if (n < 0) {
//             if (total > 0) return total;
//             return -1;
//         }

//         total += n;

//         if ((size_t)n < iov[i].iov_len) {
//             break;
//         }
//     }

//     return total;
// }

ssize_t readv(int fd, const struct iovec *iov, int iovcnt){
    pthread_once(&hook_once, ps_hook_init_once);

    if (ps_is_ustack_fd(fd)) {
        printf("[HOOK_READV_USTACK] userfd=%d innerfd=%d iovcnt=%d\n",
               fd, ps_to_inner_fd(fd), iovcnt);
    }

    if (!ps_is_ustack_fd(fd))
        return libc_readv(fd, iov, iovcnt);

    // 后面需要你实现按 iovec 拷贝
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

    pthread_once(&stack_once, ps_stack_init_once);

    int epfd = ps_epoll_create(size);
    epfd = ps_to_user_fd(epfd);

    return epfd;
}

int epoll_create1(int flags){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_epoll_create1(flags);
    }

    pthread_once(&stack_once, ps_stack_init_once);

    int epfd = ps_epoll_create(1);
    return ps_to_user_fd(epfd);
}

int epoll_ctl(int epfd, int op, int fd, struct epoll_event* event){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_epoll_ctl(epfd, op, fd, event);
    }

    if (!ps_is_ustack_fd(epfd))     return libc_epoll_ctl(epfd, op, fd, event);

    epfd = ps_to_inner_fd(epfd);
    int ret = ps_epoll_ctl(epfd, op, fd, event);

    return ret;
}

int epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout){
    pthread_once(&hook_once, ps_hook_init_once);
    if (stack_initializing || in_ustack_internal) {
        return libc_epoll_wait(epfd, events, maxevents, timeout);
    }
    if (!ps_is_ustack_fd(epfd)){
        int ret = libc_epoll_wait(epfd, events, maxevents, timeout);

        return ret;
    }

    epfd = ps_to_inner_fd(epfd);
    int ret = ps_epoll_wait(epfd, events, maxevents, timeout);

    return ret;
}

int epoll_pwait(int epfd, struct epoll_event *events,
                int maxevents, int timeout,
                const sigset_t *sigmask){

    pthread_once(&hook_once, ps_hook_init_once);

    if (stack_initializing || in_ustack_internal) {
        return libc_epoll_pwait(epfd, events, maxevents, timeout, sigmask);
    }

    if (!ps_is_ustack_fd(epfd)) {
        return libc_epoll_pwait(epfd, events, maxevents, timeout, sigmask);
    }

    int inner_epfd = ps_to_inner_fd(epfd);
    return ps_epoll_wait(inner_epfd, events, maxevents, timeout);
}



int select(int nfds, fd_set* readfds, fd_set* writefds, fd_set* exceptfds, struct timeval* timeout){
    pthread_once(&hook_once, ps_hook_init_once);

    if (stack_initializing || in_ustack_internal) {
        return libc_select(nfds, readfds, writefds, exceptfds, timeout);
    }

    fd_set orig_read;
    fd_set orig_write;
    fd_set inner_read;
    fd_set inner_write;
    fd_set out_read;
    fd_set out_write;
    fd_set out_except;

    int inner_nfds = 0;
    int has_ustack = 0;

    if (readfds)
        orig_read = *readfds;
    if (writefds)
        orig_write = *writefds;

    FD_ZERO(&inner_read);
    FD_ZERO(&inner_write);
    FD_ZERO(&out_read);
    FD_ZERO(&out_write);
    FD_ZERO(&out_except);

    for (int userfd = 0; userfd < nfds; userfd++) {
        int want_read = readfds && FD_ISSET(userfd, &orig_read);
        int want_write = writefds && FD_ISSET(userfd, &orig_write);

        if (!want_read && !want_write)
            continue;

        if (!ps_is_ustack_fd(userfd))
            continue;

        int innerfd = ps_to_inner_fd(userfd);
        if (innerfd < 0)
            continue;

        has_ustack = 1;

        if (want_read)
            FD_SET(innerfd, &inner_read);

        if (want_write)
            FD_SET(innerfd, &inner_write);

        if (innerfd + 1 > inner_nfds)
            inner_nfds = innerfd + 1;
    }

    if (!has_ustack) {
        return libc_select(nfds, readfds, writefds, exceptfds, timeout);
    }

    int ret = ps_select(inner_nfds,
                        readfds ? &inner_read : NULL,
                        writefds ? &inner_write : NULL,
                        NULL,
                        timeout);

    if (ret <= 0) {
        if (readfds)
            FD_ZERO(readfds);
        if (writefds)
            FD_ZERO(writefds);
        if (exceptfds)
            FD_ZERO(exceptfds);
        return ret;
    }

    int total = 0;

    for (int innerfd = 0; innerfd < inner_nfds; innerfd++) {
        int userfd = ps_to_user_fd(innerfd);
        if (userfd < 0)
            continue;

        if (readfds && FD_ISSET(innerfd, &inner_read)) {
            FD_SET(userfd, &out_read);
            total++;
        }

        if (writefds && FD_ISSET(innerfd, &inner_write)) {
            FD_SET(userfd, &out_write);
            total++;
        }
    }

    if (readfds)
        *readfds = out_read;
    if (writefds)
        *writefds = out_write;
    if (exceptfds)
        *exceptfds = out_except;

    return total;
}

__attribute__((constructor))
static void ps_preload_ctor(void){
    pthread_once(&hook_once, ps_hook_init_once);
}
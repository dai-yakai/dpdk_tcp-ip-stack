#ifndef __PS_PRELOAD_H__
#define __PS_PRELOAD_H__

#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/tcp.h>
#include <sys/ioctl.h>
#include <signal.h>

#include "ps_api.h"
#include "ps_epoll.h"
#include "ps_select.h"

extern pthread_once_t hook_once;
extern int (*libc_socket)(int, int, int);
extern int (*libc_bind)(int, const struct sockaddr *, socklen_t);
extern int (*libc_listen)(int, int);
extern int (*libc_accept)(int, struct sockaddr *, socklen_t *);
extern int (*libc_connect)(int, const struct sockaddr *, socklen_t);
extern ssize_t (*libc_send)(int, const void *, size_t, int);
extern ssize_t (*libc_recv)(int, void *, size_t, int);
extern int (*libc_close)(int);
extern int (*libc_epoll_create)(int);
extern int (*libc_epoll_ctl)(int, int, int, struct epoll_event *);
extern int (*libc_epoll_wait)(int, struct epoll_event *, int, int);
extern ssize_t (*libc_recvfrom)(int, void*, size_t, int, struct sockaddr*, socklen_t*);
extern ssize_t (*libc_sendto)(int, const void* , size_t, int, const struct sockaddr*, socklen_t);
extern int (*libc_ioctl)(int fd, unsigned long request, ...);
extern ssize_t (*libc_writev)(int fd, const struct iovec *iov, int iovcnt);
extern int (*libc_epoll_pwait)(int, struct epoll_event *, int, int, const sigset_t *);

extern int (*libc_epoll_create1)(int);
extern int (*libc_eventfd)(unsigned int, int);
// extern int (*libc_epoll_ctl)(int, int, int, struct epoll_event *);
extern ssize_t (*libc_write)(int fd, const void *buf, size_t count);
extern ssize_t (*libc_read)(int fd, void *buf, size_t count);


extern int ps_stack_runtime();
extern void ps_hook_init_once(void);

#endif
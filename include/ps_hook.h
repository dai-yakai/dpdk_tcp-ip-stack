#ifndef __PS_HOOK_H__
#define __PS_HOOK_H__

#define socket      ps_socket
#define close       ps_close
#define bind        ps_bind
#define recvfrom    ps_recvfrom
#define sendto      ps_sendto
#define send        ps_send
#define recv        ps_recv
#define accept      ps_accept
#define listen      ps_listen
#define connect     ps_connect

#define epoll_create ps_epoll_create
#define epoll_wait   ps_epoll_wait
#define epoll_ctl    ps_epoll_ctl

#endif
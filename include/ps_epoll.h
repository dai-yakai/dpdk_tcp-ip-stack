#ifndef __PS_EPOLL_H__
#define __PS_EPOLL_H__


#include <pthread.h>
#include <time.h>
#include <rte_eal.h>
#include <assert.h>
#include <sys/eventfd.h>

#include "ps_rbtree.h"
#include "ps_api.h"

// extern int (*libc_epoll_create1)(int);
// extern int (*libc_eventfd)(unsigned int, int);
// extern int (*libc_epoll_ctl)(int, int, int, struct epoll_event *);
// extern ssize_t (*write)(int fd, const void *buf, size_t count);

enum EPOLL_EVENTS {
	EPOLLNONE 	= 0x0000,
	EPOLLIN 	= 0x0001,
	EPOLLPRI	= 0x0002,
	EPOLLOUT	= 0x0004,
	EPOLLRDNORM = 0x0040,
	EPOLLRDBAND = 0x0080,
	EPOLLWRNORM = 0x0100,
	EPOLLWRBAND = 0x0200,
	EPOLLMSG	= 0x0400,
	EPOLLERR	= 0x0008,
	EPOLLHUP 	= 0x0010,
	EPOLLRDHUP 	= 0x2000,
	EPOLLONESHOT = (1 << 30),
	EPOLLET 	= (1 << 31)
};

enum
  {
    EPOLL_CLOEXEC = 02000000
#define EPOLL_CLOEXEC EPOLL_CLOEXEC
  };

#define EPOLL_CTL_ADD	1
#define EPOLL_CTL_DEL	2
#define EPOLL_CTL_MOD	3

typedef union epoll_data {
	void *ptr;
	int fd;
	uint32_t u32;
	uint64_t u64;
} epoll_data_t;

struct epoll_event {
	uint32_t events;
	epoll_data_t data;
}__attribute__((__packed__));

struct epitem {
	RB_ENTRY(epitem) rbn;
	LIST_ENTRY(epitem) rdlink;
	int rdy; //exist in list 
	
	int sockfd;	// innerfd
	int userfd;	// userfd
	struct epoll_event event; 

	uint32_t revents;
};

static int sockfd_cmp(struct epitem *ep1, struct epitem *ep2) {
	if (ep1->sockfd < ep2->sockfd) return -1;
	else if (ep1->sockfd == ep2->sockfd) return 0;
	return 1;
}


RB_HEAD(_epoll_rb_socket, epitem);
RB_GENERATE_STATIC(_epoll_rb_socket, epitem, rbn, sockfd_cmp);

typedef struct _epoll_rb_socket ep_rb_tree;


struct eventpoll {
    int fd;					// ustack fd
	int real_epoll_fd;		// linux kernal fd
	int wake_fd;			// eventfd

	ep_rb_tree rbr;
	int rbcnt;
	
	LIST_HEAD( ,epitem) rdlist;
	int rdnum;

	int waiting;

	pthread_mutex_t mtx;        //rbtree update
	pthread_spinlock_t lock;    //rdlist update
	
	pthread_cond_t cond;        //block for event
	pthread_mutex_t cdmtx;      //mutex for cond

    struct eventpoll* next;
    struct eventpoll* prev;
	
};


int ps_epoll_create(int size);
int ps_epoll_wait(int epfd, struct epoll_event *events,
                      int maxevents, int timeout);
int ps_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event);
int epoll_event_cb(struct eventpoll *ep, int sockid, uint32_t event);
int ps_epoll_remove_fd_from_all(int inner_fd);

#endif
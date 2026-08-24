#include "ps_epoll.h"
#include "ps_api.h"

int epoll_event_cb(struct eventpoll *ep, int sockid, uint32_t event){
    /**
     * add ready queue
     */
    struct epitem tmp;
	tmp.sockfd = sockid;
	struct epitem *epi = RB_FIND(_epoll_rb_socket, &ep->rbr, &tmp);
	if (!epi) {
        printf("rbtree not exist: %d, sockfd: %d\n", ep->fd, sockid);
		assert(0);
	}
	if (epi->rdy) {
		epi->event.events |= event;
		return 1;
	} 

	printf("epoll_event_callback --> %d\n", epi->sockfd);
	
	pthread_spin_lock(&ep->lock);
	epi->rdy = 1;
	LIST_INSERT_HEAD(&ep->rdlist, epi, rdlink);
	ep->rdnum ++;
	pthread_spin_unlock(&ep->lock);

	pthread_mutex_lock(&ep->cdmtx);

	pthread_cond_signal(&ep->cond);
	pthread_mutex_unlock(&ep->cdmtx);
	return 0;
}


int ps_epoll_create(int size){
    // create rbtree tree
    if (size <= 0){
        return -1;
    }
    int epfd = ps_get_fd_from_bitmap();

	struct eventpoll *ep = (struct eventpoll*)rte_malloc("eventpoll", sizeof(struct eventpoll), 0);
	if (!ep) {
		return -1;
	}
    memset(ep, 0, sizeof(struct eventpoll));

    t_ps_tcp_table* table = ps_get_tcp_table_instance();
    
    ep->fd = epfd;
	ep->rbcnt = 0;
	RB_INIT(&ep->rbr);
	LIST_INIT(&ep->rdlist);
    printf("epfd add: %d\n", epfd);
    LL_ADD(table->epoll_set, ep);

	if (pthread_mutex_init(&ep->mtx, NULL)) {
		free(ep);
		ps_set_fd_in_bitmap(epfd);
		return -2;
	}

	if (pthread_mutex_init(&ep->cdmtx, NULL)) {
		pthread_mutex_destroy(&ep->mtx);
		free(ep);
		ps_set_fd_in_bitmap(epfd);
		return -2;
	}

	if (pthread_cond_init(&ep->cond, NULL)) {
		pthread_mutex_destroy(&ep->cdmtx);
		pthread_mutex_destroy(&ep->mtx);
		free(ep);
		ps_set_fd_in_bitmap(epfd);
		return -2;
	}

	if (pthread_spin_init(&ep->lock, PTHREAD_PROCESS_SHARED)) {
		pthread_cond_destroy(&ep->cond);
		pthread_mutex_destroy(&ep->cdmtx);
		pthread_mutex_destroy(&ep->mtx);
		free(ep);

		ps_set_fd_in_bitmap(epfd);
		return -2;
	}

	return epfd;
}

static struct eventpoll* ps_search_eventpoll_by_epfd(int epfd){
    epfd = ps_to_inner_fd(epfd);
	
	t_ps_tcp_table* table = ps_get_tcp_table_instance();
    struct eventpoll* event;

    for (event = table->epoll_set->head; event != NULL; event = event->next){
        if (event->fd == epfd){
            return event;
        }
    }

    return NULL;
}


int ps_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event){	
	struct eventpoll* ep = ps_search_eventpoll_by_epfd(epfd);
    if (!ep || (!event && op != EPOLL_CTL_DEL)) {
		rte_errno = -EINVAL;
		return -1;
	}

	if (op == EPOLL_CTL_ADD) {

		pthread_mutex_lock(&ep->mtx);

		struct epitem tmp;
		tmp.sockfd = fd;
		struct epitem *epi = RB_FIND(_epoll_rb_socket, &ep->rbr, &tmp);
		if (epi) {
			pthread_mutex_unlock(&ep->mtx);
			return -1;
		}

		epi = (struct epitem*)rte_malloc("epitem", sizeof(struct epitem), 0);
		if (!epi) {
			pthread_mutex_unlock(&ep->mtx);
			rte_errno = -ENOMEM;
			return -1;
		}
        memset(epi, 0, sizeof(struct epitem));
		
		epi->sockfd = fd;
		memcpy(&epi->event, event, sizeof(struct epoll_event));

		epi = RB_INSERT(_epoll_rb_socket, &ep->rbr, epi);
		assert(epi == NULL);
		ep->rbcnt ++;
		printf("epfd: %d, epi add: %d\n", epfd, fd);
		pthread_mutex_unlock(&ep->mtx);

        t_ps_tcp_ctl_block* block = (t_ps_tcp_ctl_block*)ps_get_hostinfo_from_fd(fd);

        if (block != NULL) {
            uint32_t pending = block->pending_events;

            if (rte_ring_count(block->recv_buffer) > 0)
                pending |= EPOLLIN;

            if (pending != 0) {
                block->pending_events = 0;
                epoll_event_cb(ep, fd, pending);
            }
        }

	} else if (op == EPOLL_CTL_DEL) {

		pthread_mutex_lock(&ep->mtx);

		struct epitem tmp;
		tmp.sockfd = fd;
		struct epitem *epi = RB_FIND(_epoll_rb_socket, &ep->rbr, &tmp);
		if (!epi) {
			pthread_mutex_unlock(&ep->mtx);
			return -1;
		}
		
		epi = RB_REMOVE(_epoll_rb_socket, &ep->rbr, epi);
		
		if (!epi) {
			pthread_mutex_unlock(&ep->mtx);
			return -1;
		}

		ep->rbcnt --;
		printf("ps_epoll_ctl: delete %p\n", epi);
		rte_free(epi);
		
		pthread_mutex_unlock(&ep->mtx);

	} else if (op == EPOLL_CTL_MOD) {

		struct epitem tmp;
		tmp.sockfd = fd;
		struct epitem *epi = RB_FIND(_epoll_rb_socket, &ep->rbr, &tmp);
		if (epi) {
			epi->event.events = event->events;
			epi->event.events |= EPOLLERR | EPOLLHUP;
		} else {
			rte_errno = -ENOENT;
			return -1;
		}

	} else {
		printf("op is no exist\n");
		assert(0);
	}

	return 0;
}

int ps_epoll_wait(int epfd, struct epoll_event *events,
    int maxevents, int timeout){

	epfd = ps_to_inner_fd(epfd);
    // copy from ready dequeue to events
    // nready ++

	struct eventpoll* ep = ps_search_eventpoll_by_epfd(epfd);
	if (!ep || !events || maxevents <= 0) {
		rte_errno = -EINVAL;
		return -1;
	}

	if (pthread_mutex_lock(&ep->cdmtx)) {
		if (rte_errno == EDEADLK) {
			printf("epoll lock blocked\n");
		}
	}

	
	while (ep->rdnum == 0 && timeout != 0) {

		ep->waiting = 1;
		if (timeout > 0) {

			struct timespec deadline;

			clock_gettime(CLOCK_REALTIME, &deadline);
			if (timeout >= 1000) {
				int sec;
				sec = timeout / 1000;
				deadline.tv_sec += sec;
				timeout -= sec * 1000;
			}

			deadline.tv_nsec += timeout * 1000000;

			if (deadline.tv_nsec >= 1000000000) {
				deadline.tv_sec++;
				deadline.tv_nsec -= 1000000000;
			}

			int ret = pthread_cond_timedwait(&ep->cond, &ep->cdmtx, &deadline);
			if (ret && ret != ETIMEDOUT) {
				printf("pthread_cond_timewait\n");
				
				pthread_mutex_unlock(&ep->cdmtx);
				
				return -1;
			}
			timeout = 0;
		} else if (timeout < 0) {

			int ret = pthread_cond_wait(&ep->cond, &ep->cdmtx);
			if (ret) {
				printf("pthread_cond_wait\n");
				pthread_mutex_unlock(&ep->cdmtx);

				return -1;
			}
		}
		ep->waiting = 0; 

	}

	pthread_mutex_unlock(&ep->cdmtx);

	pthread_spin_lock(&ep->lock);

	int cnt = 0;
	int num = (ep->rdnum > maxevents ? maxevents : ep->rdnum);
	int i = 0;
	
	while (num != 0 && !LIST_EMPTY(&ep->rdlist)) { //EPOLLET

		struct epitem *epi = LIST_FIRST(&ep->rdlist);
		LIST_REMOVE(epi, rdlink);
		epi->rdy = 0;

		memcpy(&events[i++], &epi->event, sizeof(struct epoll_event));
		
		num --;
		cnt ++;
		ep->rdnum --;
	}
	
	pthread_spin_unlock(&ep->lock);

	return cnt;
}


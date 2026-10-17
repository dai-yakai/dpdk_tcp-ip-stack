#include "ps_epoll.h"
#include "ps_api.h"
#include "ps_preload.h"

extern t_ps_local_host_link *lhost;

static int ps_epoll_remove_fd_locked(struct eventpoll *ep, int inner_fd)
{
    struct epitem tmp;
    struct epitem *epi;
    struct epitem *removed;

    tmp.sockfd = inner_fd;

    epi = RB_FIND(_epoll_rb_socket, &ep->rbr, &tmp);
    if (epi == NULL) {
        return 0;
    }

    pthread_spin_lock(&ep->lock);

    if (epi->rdy) {
        LIST_REMOVE(epi, rdlink);
        epi->rdy = 0;

        if (ep->rdnum > 0) {
            ep->rdnum--;
        }
    }

    pthread_spin_unlock(&ep->lock);

    removed = RB_REMOVE(_epoll_rb_socket, &ep->rbr, epi);
    if (removed == NULL) {
        errno = ENOENT;
        return -1;
    }

    if (ep->rbcnt > 0) {
        ep->rbcnt--;
    }

    rte_free(removed);
    return 1;
}


int ps_epoll_remove_fd_from_all(int inner_fd){
	t_ps_tcp_table *table;
    struct eventpoll *ep;
    int removed = 0;

    if (inner_fd < 0) {
        errno = EBADF;
        return -1;
    }

    table = ps_get_tcp_table_instance();
    if (table == NULL || table->epoll_set == NULL) {
        return 0;
    }

    for (ep = table->epoll_set->head; ep != NULL; ep = ep->next) {
        int ret;

        pthread_mutex_lock(&ep->mtx);
        ret = ps_epoll_remove_fd_locked(ep, inner_fd);
        pthread_mutex_unlock(&ep->mtx);

        if (ret < 0) {
            return -1;
        }

        removed += ret;
    }

    return removed;
}

int epoll_event_cb(struct eventpoll *ep, int sockid, uint32_t event){
    /**
     * add ready queue
     */
    struct epitem tmp;
	tmp.sockfd = sockid;

	pthread_mutex_lock(&ep->mtx);
	struct epitem *epi = RB_FIND(_epoll_rb_socket, &ep->rbr, &tmp);
	if (!epi) {
		t_ps_tcp_ctl_block *block = (t_ps_tcp_ctl_block *)ps_get_hostinfo_from_fd(sockid);
        if (block->proto == IPPROTO_UDP){
			// printf("[UDP_PROCESS_WAKE] ep=%p fd=%d event=EPOLLIN\n", ep, block->fd);
			pthread_mutex_unlock(&ep->mtx);
			return -1;
		}
		if (block) {
            block->pending_events |= event;
			pthread_mutex_unlock(&ep->mtx);
            return 0;
        }

		return -1;
	}

	uint32_t ready = event & epi->event.events;

    if (event & (EPOLLERR | EPOLLHUP)) {
        ready |= event & (EPOLLERR | EPOLLHUP);
    }

    if (ready == 0) {
        pthread_mutex_unlock(&ep->mtx);
        return 0;
    }

	// pthread_spin_lock(&ep->lock);
	// epi->revents |= ready;

	// if (epi->rdy) {
	// 	// epi->event.events |= event;
	// 	pthread_spin_unlock(&ep->lock);
	// 	pthread_mutex_unlock(&ep->mtx);
		
	// 	uint64_t one = 1;
	// 	libc_write(ep->wake_fd, &one, sizeof(one));
	// 	return 1;
	// } 
	
	// epi->rdy = 1;
	// LIST_INSERT_HEAD(&ep->rdlist, epi, rdlink);
	// ep->rdnum ++;
	// pthread_spin_unlock(&ep->lock);

	// pthread_mutex_unlock(&ep->mtx);

	// uint64_t one = 1;
	// libc_write(ep->wake_fd, &one, sizeof(one));


	int notify = 0;

	pthread_spin_lock(&ep->lock);

	epi->revents |= ready;

	if (!epi->rdy) {
		epi->rdy = 1;
		LIST_INSERT_HEAD(&ep->rdlist, epi, rdlink);
		ep->rdnum++;
		notify = 1;
	}

	pthread_spin_unlock(&ep->lock);
	pthread_mutex_unlock(&ep->mtx);

	if (notify) {
		uint64_t one = 1;
		libc_write(ep->wake_fd, &one, sizeof(one));
	}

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

	ep->real_epoll_fd = libc_epoll_create1(EPOLL_CLOEXEC);
	if (ep->real_epoll_fd < 0) {
        rte_free(ep);
        ps_set_fd_in_bitmap(epfd);
        return -1;
    }
	ep->wake_fd = libc_eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	if (ep->wake_fd < 0) {
        libc_close(ep->real_epoll_fd);
        rte_free(ep);
        ps_set_fd_in_bitmap(epfd);
        return -1;
    }

	struct epoll_event ev;
	memset(&ev, 0, sizeof(struct epoll_event));
	ev.events = EPOLLIN;
	ev.data.fd = ep->wake_fd;
	if (libc_epoll_ctl(ep->real_epoll_fd, EPOLL_CTL_ADD,
                       ep->wake_fd, &ev) < 0) {
        libc_close(ep->wake_fd);
        libc_close(ep->real_epoll_fd);
        rte_free(ep);
        ps_set_fd_in_bitmap(epfd);
        return -1;
    }

    t_ps_tcp_table* table = ps_get_tcp_table_instance();
    
    ep->fd = epfd;
	ep->rbcnt = 0;
	RB_INIT(&ep->rbr);
	LIST_INIT(&ep->rdlist);
    // printf("epfd add: %d\n", epfd);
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

	// printf("[epoll_ctl]epfd=%d, op=%d, fd=%d\n", epfd, op, fd);

	if (!ps_is_ustack_fd(fd)){
		return libc_epoll_ctl(ep->real_epoll_fd, op, fd, event);
	}

	// pstack inner fd
	fd = ps_to_inner_fd(fd);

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
		epi->revents = 0;
		epi->rdy = 0;

		epi = RB_INSERT(_epoll_rb_socket, &ep->rbr, epi);
		assert(epi == NULL);
		ep->rbcnt ++;
		// printf("epfd: %d, epi add: %d\n", epfd, fd);
		pthread_mutex_unlock(&ep->mtx);

        t_ps_tcp_ctl_block* block = (t_ps_tcp_ctl_block*)ps_get_hostinfo_from_fd(fd);
		if (block->proto == IPPROTO_UDP){
			t_ps_local_host* host = (t_ps_local_host*)block;
			epoll_event_cb(ep, fd, EPOLLIN);
		}else{
			if (block != NULL) {
				uint32_t pending = block->pending_events;

				if (rte_ring_count(block->recv_buffer) > 0)
					pending |= EPOLLIN;

				if (pending != 0) {
					block->pending_events = 0;
					epoll_event_cb(ep, fd, pending);
				}
			}
		}
	} else if (op == EPOLL_CTL_DEL) {
		int ret;

		pthread_mutex_lock(&ep->mtx);
		ret = ps_epoll_remove_fd_locked(ep, fd);
		pthread_mutex_unlock(&ep->mtx);

		if (ret == 0) {
			errno = ENOENT;
			return -1;
		}

		if (ret < 0) {
			return -1;
		}
	} else if (op == EPOLL_CTL_MOD) {

		struct epitem tmp;
		tmp.sockfd = fd;
		struct epitem *epi = RB_FIND(_epoll_rb_socket, &ep->rbr, &tmp);
		if (epi) {
			memcpy(&epi->event, event, sizeof(struct epoll_event));

    		epi->revents &= epi->event.events;
		} else {
			rte_errno = -ENOENT;
			return -1;
		}
		t_ps_tcp_ctl_block *block = (t_ps_tcp_ctl_block *)ps_get_hostinfo_from_fd(fd);
		if (block != NULL && block->proto == IPPROTO_TCP) {
			uint32_t ready = block->pending_events;

			if (block->recv_buffer && rte_ring_count(block->recv_buffer) > 0)
				ready |= EPOLLIN;

			if (block->status == PS_STATUS_ESTABLISHED)
				ready |= EPOLLOUT;

			if (ready != 0) {
				block->pending_events = 0;
				epoll_event_cb(ep, fd, ready);
			}
		}

	} else {
		printf("op is no exist\n");
		assert(0);
	}

	return 0;
}

static int ps_epoll_wait_ustack(struct eventpoll *ep, struct epoll_event* events, int maxevents){
	int cnt = 0;

	pthread_spin_lock(&ep->lock);
	while(cnt < maxevents && !LIST_EMPTY(&ep->rdlist)){
		struct epitem* epi = LIST_FIRST(&ep->rdlist);
		LIST_REMOVE(epi, rdlink);

		epi->rdy = 0;

		memcpy(&events[cnt], &epi->event, sizeof(struct epoll_event));
		events[cnt].events = epi->revents;

		epi->revents = 0;

		cnt++;
		ep->rdnum--;
	}
	pthread_spin_unlock(&ep->lock);

	return cnt;
}


int ps_epoll_wait(int epfd, struct epoll_event *events,
    int maxevents, int timeout){

	struct eventpoll* ep = ps_search_eventpoll_by_epfd(epfd);
	if (!ep || !events || maxevents <= 0) {
		rte_errno = -EINVAL;
		return -1;
	}

	int cnt = ps_epoll_wait_ustack(ep, events, maxevents);
    if (cnt > 0) {
        return cnt;
    }

	struct epoll_event real_events[64];
    int real_max = maxevents < 64 ? maxevents : 64;

    int remaining = timeout;
    int64_t deadline_ns = 0;
    if (timeout > 0) {
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) {
            return -1;
        }
        deadline_ns = (int64_t)now.tv_sec * 1000000000LL + now.tv_nsec
                    + (int64_t)timeout * 1000000LL;
    }

    for (;;) {
        int n = libc_epoll_wait(ep->real_epoll_fd, real_events,
                               real_max, remaining);
        if (n < 0) {
            return n;
        }

        cnt = 0;
        for (int i = 0; i < n; i++) {
            if (real_events[i].data.fd == ep->wake_fd) {
                uint64_t val;
                while (libc_read(ep->wake_fd, &val, sizeof(val)) > 0) {
                }
            } else {
                /* Preserve native events before filling from the ready list. */
                events[cnt++] = real_events[i];
            }
        }

        if (cnt < maxevents) {
            cnt += ps_epoll_wait_ustack(ep, &events[cnt], maxevents - cnt);
        }
        if (cnt > 0 || timeout == 0) {
            return cnt;
        }

        /* An internal wakeup is not an application event or a timeout. */
        if (timeout > 0) {
            struct timespec now;
            if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) {
                return -1;
            }
            int64_t left_ns = deadline_ns
                            - ((int64_t)now.tv_sec * 1000000000LL + now.tv_nsec);
            if (left_ns <= 0) {
                return 0;
            }
            /* Round up so a fractional millisecond cannot expire early. */
            remaining = (int)((left_ns + 999999LL) / 1000000LL);
        }
    }
}


// int ps_epoll_wait(int epfd, struct epoll_event *events,
//     int maxevents, int timeout){

// 	struct eventpoll* ep = ps_search_eventpoll_by_epfd(epfd);
// 	if (!ep || !events || maxevents <= 0) {
// 		rte_errno = -EINVAL;
// 		return -1;
// 	}

// 	int cnt = ps_epoll_wait_ustack(ep, events, maxevents);
    
// 		// for debug
// 	for (t_ps_local_host *h = lhost ? lhost->head : NULL; h; h = h->next) {
// 		if (h->protocal != IPPROTO_UDP || !h->recv_buffer) continue;

// 		struct epitem key = {0};
// 		key.sockfd = h->fd;

// 		pthread_mutex_lock(&ep->mtx);
// 		struct epitem *item = RB_FIND(_epoll_rb_socket, &ep->rbr, &key);
// 		int watched = item && (item->event.events & EPOLLIN);
// 		pthread_mutex_unlock(&ep->mtx);

// 		unsigned queued = rte_ring_count(h->recv_buffer);
// 		if (watched && queued > 0)
// 			// fprintf(stderr, "[UDP_QUEUED_NO_READY] fd=%d queued=%u timeout=%d\n",
// 					// h->fd, queued, timeout);
// 		if (queued > 0){
// 			// printf("queue length:%d\n", queued);
// 		}
// 	}
	
// 	if (cnt > 0) {
//         return cnt;
//     }

// 	struct epoll_event real_events[64];
//     int real_max = maxevents < 64 ? maxevents : 64;

// 	int n = libc_epoll_wait(ep->real_epoll_fd, real_events, real_max, timeout);
// 	if (n <= 0) {
//         return n;
//     }

// 	cnt = 0;
// 	for (int i = 0; i < n && cnt < maxevents; i++) {
//         if (real_events[i].data.fd == ep->wake_fd) {
//             uint64_t val;
//             while (libc_read(ep->wake_fd, &val, sizeof(val)) > 0) {
//             }

//             cnt += ps_epoll_wait_ustack(ep, &events[cnt], maxevents - cnt);
//         } else {
//             events[cnt++] = real_events[i];
//         }
//     }

// 	return cnt;
// }




// int ps_epoll_wait(int epfd, struct epoll_event *events,
//     int maxevents, int timeout){

// 	epfd = ps_to_inner_fd(epfd);
//     // copy from ready dequeue to events
//     // nready ++

// 	struct eventpoll* ep = ps_search_eventpoll_by_epfd(epfd);
// 	if (!ep || !events || maxevents <= 0) {
// 		rte_errno = -EINVAL;
// 		return -1;
// 	}

// 	if (pthread_mutex_lock(&ep->cdmtx)) {
// 		if (rte_errno == EDEADLK) {
// 			printf("epoll lock blocked\n");
// 		}
// 	}

	
// 	while (ep->rdnum == 0 && timeout != 0) {

// 		ep->waiting = 1;
// 		if (timeout > 0) {

// 			struct timespec deadline;

// 			clock_gettime(CLOCK_REALTIME, &deadline);
// 			if (timeout >= 1000) {
// 				int sec;
// 				sec = timeout / 1000;
// 				deadline.tv_sec += sec;
// 				timeout -= sec * 1000;
// 			}

// 			deadline.tv_nsec += timeout * 1000000;

// 			if (deadline.tv_nsec >= 1000000000) {
// 				deadline.tv_sec++;
// 				deadline.tv_nsec -= 1000000000;
// 			}

// 			int ret = pthread_cond_timedwait(&ep->cond, &ep->cdmtx, &deadline);
// 			if (ret && ret != ETIMEDOUT) {
// 				printf("pthread_cond_timewait\n");
				
// 				pthread_mutex_unlock(&ep->cdmtx);
				
// 				return -1;
// 			}
// 			timeout = 0;
// 		} else if (timeout < 0) {

// 			int ret = pthread_cond_wait(&ep->cond, &ep->cdmtx);
// 			if (ret) {
// 				printf("pthread_cond_wait\n");
// 				pthread_mutex_unlock(&ep->cdmtx);

// 				return -1;
// 			}
// 		}
// 		ep->waiting = 0; 

// 	}

// 	pthread_mutex_unlock(&ep->cdmtx);

// 	pthread_spin_lock(&ep->lock);

// 	int cnt = 0;
// 	int num = (ep->rdnum > maxevents ? maxevents : ep->rdnum);
// 	int i = 0;
	
// 	while (num != 0 && !LIST_EMPTY(&ep->rdlist)) { //EPOLLET

// 		struct epitem *epi = LIST_FIRST(&ep->rdlist);
// 		LIST_REMOVE(epi, rdlink);
// 		epi->rdy = 0;

// 		memcpy(&events[i++], &epi->event, sizeof(struct epoll_event));
		
// 		num --;
// 		cnt ++;
// 		ep->rdnum --;
// 	}
	
// 	pthread_spin_unlock(&ep->lock);

// 	return cnt;
// }


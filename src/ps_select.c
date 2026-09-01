#include "ps_select.h"
#include "ps_tcp.h"
#include "ps_udp.h"
#include <unistd.h>

static int ps_select_read_ready(t_ps_tcp_ctl_block *block)
{
    if (block->proto == IPPROTO_TCP) {
        if (block->status == PS_STATUS_LISTEN) {
            return !ps_is_accept_queue_empty();
        }

        if (block->recv_buffer &&
            rte_ring_count(block->recv_buffer) > 0) {
            return 1;
        }

        if (block->status == PS_STATUS_CLOSE_WAIT ||
            block->status == PS_STATUS_TIME_WAIT) {
            return 1;
        }
    }

    if (block->proto == IPPROTO_UDP) {
        t_ps_local_host *host = (t_ps_local_host *)block;
        return host->recv_buffer &&
               rte_ring_count(host->recv_buffer) > 0;
    }

    return 0;
}

static int ps_select_write_ready(t_ps_tcp_ctl_block *block)
{
    if (block->proto == IPPROTO_TCP) {
        return block->status == PS_STATUS_ESTABLISHED;
    }

    if (block->proto == IPPROTO_UDP) {
        return 1;
    }

    return 0;
}


int ps_select(int nfds, fd_set* readfds, fd_set* writefds, fd_set* exceptfds,
              struct timeval* timeout)
{
    int waited_us = 0;
    int timeout_us = -1;

    fd_set orig_read;
    fd_set orig_write;

    if (nfds < 0) {
        errno = EINVAL;
        return -1;
    }

    if (readfds)
        orig_read = *readfds;

    if (writefds)
        orig_write = *writefds;

    if (timeout) {
        timeout_us = timeout->tv_sec * 1000000 + timeout->tv_usec;
    }

    for (;;) {
        fd_set out_read;
        fd_set out_write;
        fd_set out_except;
        int ready = 0;

        FD_ZERO(&out_read);
        FD_ZERO(&out_write);
        FD_ZERO(&out_except);

        for (int fd = 0; fd < nfds; fd++) {
            t_ps_tcp_ctl_block *block;

            block = (t_ps_tcp_ctl_block *)ps_get_hostinfo_from_fd(fd);
            if (block == NULL)
                continue;

            if (readfds && FD_ISSET(fd, &orig_read)) {
                if (block->proto == IPPROTO_TCP) {
                    if (ps_select_read_ready(block)) {
                        FD_SET(fd, &out_read);
                        ready++;
                    }
                } else if (block->proto == IPPROTO_UDP) {
                    if (ps_select_read_ready(block)) {
                        FD_SET(fd, &out_read);
                        ready++;
                    }
                }
            }

            if (writefds && FD_ISSET(fd, &orig_write)) {
                if (block->proto == IPPROTO_TCP) {
                    if (ps_select_write_ready(block)) {
                        FD_SET(fd, &out_write);
                        ready++;
                    }
                } else if (block->proto == IPPROTO_UDP) {
                    if (ps_select_write_ready(block)) {
                        FD_SET(fd, &out_write);
                        ready++;
                    }
                }
            }
        }

        if (ready > 0) {
            if (readfds)
                *readfds = out_read;

            if (writefds)
                *writefds = out_write;

            if (exceptfds)
                *exceptfds = out_except;

            return ready;
        }

        if (timeout_us == 0) {
            if (readfds)
                FD_ZERO(readfds);

            if (writefds)
                FD_ZERO(writefds);

            if (exceptfds)
                FD_ZERO(exceptfds);

            return 0;
        }

        usleep(1000);
        waited_us += 1000;

        if (timeout_us > 0 && waited_us >= timeout_us) {
            if (readfds)
                FD_ZERO(readfds);

            if (writefds)
                FD_ZERO(writefds);

            if (exceptfds)
                FD_ZERO(exceptfds);

            return 0;
        }
    }
}
#ifndef PS_SELECT_H
#define PS_SELECT_H

#include <stddef.h>
#include <sys/select.h>

int ps_select(int nfds,
              fd_set *readfds,
              fd_set *writefds,
              fd_set *exceptfds,
              struct timeval *timeout);

#endif
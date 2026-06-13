#ifndef __PS_ARP_H__
#define __PS_ARP_H__

#include <rte_timer.h>
#include <rte_arp.h>

#include "ps_arp.h"
#include "ps_ringbuffer.h"

extern const char* gDPDKListenIp_uint32;
extern uint8_t gSrcMac[RTE_ETHER_ADDR_LEN];
extern int gDpdkPortId;

void arp_request_timer_cb(__attribute__((unused)) struct rte_timer *tim,
	  __attribute__((unused)) void *arg);

#endif
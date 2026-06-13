#ifndef __PS_UDP_H__
#define __PS_UDP_H__

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_ip.h>
#include <rte_udp.h>
#include <rte_ethdev.h>
#include <arpa/inet.h>
#include <stdio.h>



extern uint32_t gSrcIp;
extern uint32_t gDstIp;
extern uint8_t gSrcMac[RTE_ETHER_ADDR_LEN];
extern uint8_t gDstMac[RTE_ETHER_ADDR_LEN];
extern uint16_t gSrcPort;
extern uint16_t gDstPort;


void ps_encode_udp_pkt(uint8_t* msg, unsigned char* data, uint16_t length);
struct rte_mbuf* ps_send_udp(struct rte_mempool* mbuf_pool, unsigned char* data, uint16_t length);

#endif
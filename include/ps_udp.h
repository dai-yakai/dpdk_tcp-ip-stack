#ifndef __PS_UDP_H__
#define __PS_UDP_H__

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_ip.h>
#include <rte_udp.h>
#include <rte_ethdev.h>
// #include <arpa/inet.h>
#include <stdio.h>
#include <rte_malloc.h>

#include "ps_api.h"
#include "ps_arp.h"
#include "ps_ringbuffer.h"



typedef struct s_ps_udp_offload{
    uint32_t dip;
    uint32_t sip;

    uint16_t dport;
    uint16_t sport;

    int protocal;

    unsigned char* data;
    uint16_t total_len;
    
} t_ps_offload;


extern uint32_t gSrcIp;
extern uint32_t gDstIp;
extern uint8_t gSrcMac[RTE_ETHER_ADDR_LEN];
extern uint8_t gDstMac[RTE_ETHER_ADDR_LEN];
extern uint16_t gSrcPort;
extern uint16_t gDstPort;


void ps_encode_udp_pkt(uint8_t* msg, unsigned char* data, uint16_t length, 
    uint32_t sip, uint16_t sport, uint8_t* smac,
    uint32_t dip, uint16_t dport, uint8_t* dmac);

struct rte_mbuf* ps_send_udp(struct rte_mempool* mbuf_pool, unsigned char* data, uint16_t length, 
    uint32_t sip, uint16_t sport, uint8_t* smac,
    uint32_t dip, uint16_t dport, uint8_t* dmac);

int ps_udp_process(void* arg);
int ps_udp_out(struct rte_mempool* mbuf_pool);

#endif
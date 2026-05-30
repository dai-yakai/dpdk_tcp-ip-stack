#ifndef __PS_ARP__
#define __PS_ARP__

#include <stdlib.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_ip.h>
#include <rte_udp.h>
#include <rte_ethdev.h>

struct rte_mbuf* ps_send_arp(struct rte_mempool* mbuf_pool, 
    uint8_t* src_mac, uint8_t* dst_mac, uint32_t sip, uint32_t dip);

int ps_encode_arp_pkt(uint8_t* msg, uint8_t* src_mac, 
    uint8_t* dst_mac, uint32_t sip, uint32_t dip);

#endif
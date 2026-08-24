#ifndef __PS_ICMP__
#define __PS_ICMP__

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_ip.h>
#include <rte_udp.h>
#include <rte_ethdev.h>

#include "ps_malloc.h"
#include "ps_ringbuffer.h"

extern uint8_t gSrcMac[RTE_ETHER_ADDR_LEN];
struct rte_mbuf* ps_send_icmp(struct rte_mempool* mbuf_pool,
    uint8_t* src_mac, uint8_t* dst_mac, uint32_t sip, uint32_t dip, uint16_t icmp_ident, uint16_t icmp_seq_nb);

int ps_encode_icmp_pkt(uint8_t* msg,
    uint8_t* src_mac, uint8_t* dst_mac, uint32_t sip, uint32_t dip, uint16_t icmp_ident, uint16_t icmp_seq_nb);
void ps_icmp_process_pkt(struct rte_mempool* mbuf_pool, struct rte_mbuf* pkt);
#endif
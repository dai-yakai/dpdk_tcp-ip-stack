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
#include <rte_malloc.h>

#include "ps_link.h"
#include "ps_malloc.h"
#include "ps_ringbuffer.h"
#include "ps_time_wheel.h"

#define ARP_ENTRY_STATUS_DYMANIC 1
#define ARP_ENTRY_STATUS_STATIC  2
#define ARP_ENTRY_STATUS_INCOMPLETE 3

#define TIMER_RESOLUTION_CYCLES  2000000000000ULL        // 2ms * 100,000

#define PS_ARP_INTERVAL_MS  2000

extern const char* gDPDKListenIp_uint32;
extern uint8_t gSrcMac[RTE_ETHER_ADDR_LEN];
extern t_ps_timer_wheel arp_timer_wheel;
extern t_ps_timer_node arp_timer_wheel_node;

static const uint8_t broadcast_mac[RTE_ETHER_ADDR_LEN] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff
};

// arp table entry
typedef struct ps_arp_entry{
    uint32_t ip;
    uint8_t mac[RTE_ETHER_ADDR_LEN];

    uint8_t status;
    // align ?

    struct ps_arp_entry* next;
    struct ps_arp_entry* prev;
}t_ps_arp_entry;

// arp table(double link table)
typedef struct ps_arp_table{
    t_ps_arp_entry* head;

    int count;
}t_ps_arp_table;


uint8_t* ps_ip_get_mac(uint32_t ip);
t_ps_arp_table* ps_arp_table_instance(void);
struct rte_mbuf* ps_send_arp(struct rte_mempool* mbuf_pool, int opcode, 
    uint8_t* src_mac, uint8_t* dst_mac, uint32_t sip, uint32_t dip);

int ps_encode_arp_pkt(uint8_t* msg, int opcode, uint8_t* src_mac, 
    uint8_t* dst_mac, uint32_t sip, uint32_t dip);

struct rte_mbuf* ps_send_arp_broadcase(struct rte_mempool* mbuf_pool, int opcode, uint8_t* src_mac, 
    uint32_t sip, uint32_t dip);

int ps_encode_arp_pkt_broadcase(uint8_t* msg, int opcode, uint8_t* src_mac, 
    uint32_t sip, uint32_t dip);

int ps_arp_process(struct rte_mempool* mbuf_pool, struct rte_mbuf* pkt);
void ps_arp_timeout(void *arg);
#endif
#ifndef __PS_TOOL_H__
#define __PS_TOOL_H__

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_ip.h>
#include <rte_udp.h>
#include <rte_ethdev.h>

#define PS_DEBUG  1

void ps_print_mac(const uint8_t* mac);

#endif
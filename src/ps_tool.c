#include "ps_tool.h"

void ps_print_mac(const uint8_t* mac){
#if PS_DEBUG
    char buf[RTE_ETHER_ADDR_FMT_SIZE];
    struct rte_ether_addr mac_addr;
    rte_memcpy(mac_addr.addr_bytes, mac, RTE_ETHER_ADDR_FMT_SIZE);
    rte_ether_format_addr(buf, RTE_ETHER_ADDR_FMT_SIZE, &mac_addr);
    printf("%s\n", buf);
#endif
}
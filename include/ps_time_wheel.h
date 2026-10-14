#ifndef __PS_TIMER_H__
#define __PS_TIMER_H__

#include <stdint.h>
#include <rte_timer.h>

#define PS_TIMER_WHEEL_SIZE 1024
#define PS_TIMER_TICK_MS    10

// keep-alive timer
#define PS_TCP_KEEPALIVE_MAX_PROBES 12
#define PS_TCP_KEEPALIVE_INTERVAL_MS 60000       // 5s
#define PS_TCP_KEEPALIVE_IDLE_MS 60000          // 10s

// retransmit timer
#define PS_TCP_RTO_INIT_MS 1000         // 1s
#define PS_TCP_RTO_MAX_MS           60000
#define PS_TCP_RETRANSMIT_MAX       5

// time_wait timer
#define PS_TCP_TIME_WAIT_MS    60000    // 60s

// persist timer
#define PS_TCP_PERSIST_INIT_MS   1000
#define PS_TCP_PERSIST_MAX_MS    60000

typedef struct s_ps_timer_node {
    void (*cb)(void *arg);
    void *arg;

    uint64_t expires;
    uint32_t slot;
    int active;

    struct s_ps_timer_node* next;
    struct s_ps_timer_node* prev;
} t_ps_timer_node;

typedef struct s_ps_timer_wheel {
    uint64_t current_tick;
    t_ps_timer_node* slots[PS_TIMER_WHEEL_SIZE];
} t_ps_timer_wheel;

void ps_timer_wheel_init(t_ps_timer_wheel *wheel);
void ps_timer_node_init(t_ps_timer_node *node, void (*cb)(void *), void *arg);

void ps_timer_del(t_ps_timer_wheel *wheel, t_ps_timer_node *node);
void ps_timer_add_abs(t_ps_timer_wheel *wheel,
    t_ps_timer_node *node, uint64_t expires);
void ps_timer_mod(t_ps_timer_wheel *wheel,
    t_ps_timer_node *node, uint64_t delay_ms);

void ps_timer_manage(t_ps_timer_wheel *wheel);

uint64_t ps_timer_now_tick(void);
uint64_t ps_timer_ms_to_tick(uint64_t ms);
void ps_timer_clock_init(void);


#endif
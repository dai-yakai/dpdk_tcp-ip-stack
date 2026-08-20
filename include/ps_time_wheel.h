#ifndef __PS_TIMER_H__
#define __PS_TIMER_H__

#include <stdint.h>
#include <rte_timer.h>

#define PS_TIMER_WHEEL_SIZE 1024
#define PS_TIMER_TICK_MS    10

typedef struct s_ps_timer_node {
    void (*cb)(void *arg);
    void *arg;

    uint64_t expires;
    uint32_t slot;
    int active;

    struct s_ps_timer_node *next;
    struct s_ps_timer_node *prev;
} t_ps_timer_node;

typedef struct s_ps_timer_wheel {
    uint64_t current_tick;
    t_ps_timer_node *slots[PS_TIMER_WHEEL_SIZE];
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

#endif
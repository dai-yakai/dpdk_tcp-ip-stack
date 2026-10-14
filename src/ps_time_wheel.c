#include "ps_time_wheel.h"

#include <string.h>


uint64_t g_cycles_per_tick;

void ps_timer_clock_init(void){
    g_cycles_per_tick = rte_get_timer_hz() / (1000 / PS_TIMER_TICK_MS);
}


uint64_t ps_timer_now_tick(void){
    // uint64_t hz = rte_get_timer_hz();
    uint64_t cycles = rte_get_timer_cycles();

    return cycles / g_cycles_per_tick;
}

uint64_t ps_timer_ms_to_tick(uint64_t ms){
    return (ms + PS_TIMER_TICK_MS - 1) / PS_TIMER_TICK_MS;
}

void ps_timer_wheel_init(t_ps_timer_wheel *wheel){
    memset(wheel, 0, sizeof(*wheel));
    wheel->current_tick = ps_timer_now_tick();
}

void ps_timer_node_init(t_ps_timer_node *node, void (*cb)(void *), void *arg){
    memset(node, 0, sizeof(*node));
    node->cb = cb;
    node->arg = arg;
}

void ps_timer_del(t_ps_timer_wheel *wheel, t_ps_timer_node *node){
    if (!node->active) {
        return;
    }

    if (node->prev != NULL) {
        node->prev->next = node->next;
    } else {
        wheel->slots[node->slot] = node->next;
    }

    if (node->next != NULL) {
        node->next->prev = node->prev;
    }

    node->active = 0;
    node->next = NULL;
    node->prev = NULL;
}

void ps_timer_add_abs(t_ps_timer_wheel *wheel, t_ps_timer_node *node, uint64_t expires){
    uint32_t slot = expires % PS_TIMER_WHEEL_SIZE;
    
    if (node->active) {
        ps_timer_del(wheel, node);
    }

    node->expires = expires;
    node->slot = slot;
    node->active = 1;

    node->prev = NULL;
    node->next = wheel->slots[slot];

    if (node->next != NULL) {
        node->next->prev = node;
    }

    wheel->slots[slot] = node;
}

void ps_timer_mod(t_ps_timer_wheel *wheel, t_ps_timer_node *node, uint64_t delay_ms){
    uint64_t expires = ps_timer_now_tick() + ps_timer_ms_to_tick(delay_ms);

    ps_timer_add_abs(wheel, node, expires);
}

void ps_timer_manage(t_ps_timer_wheel *wheel) {
    uint64_t now = ps_timer_now_tick();

    if (wheel->current_tick < now) {
        wheel->current_tick = now;
    }

    uint32_t slot = wheel->current_tick % PS_TIMER_WHEEL_SIZE;

    t_ps_timer_node *node = wheel->slots[slot];
    wheel->slots[slot] = NULL;

    while (node != NULL) {
        t_ps_timer_node *next = node->next;

        node->active = 0;
        node->next = NULL;
        node->prev = NULL;

        if (node->expires > now) {
            ps_timer_add_abs(wheel, node, node->expires);
            node = next;
            continue;
        }

        if (node->cb != NULL) {
            node->cb(node->arg);
        }

        node = next;
    }

    wheel->current_tick = now + 1;
}


#include "ps_ringbuffer.h"
// singleton 
static struct s_ps_inout_ringbuffer* rInst = NULL;

struct s_ps_inout_ringbuffer* ps_get_inout_ringbuffer(void){
    if (rInst == NULL){
        rInst = rte_malloc("inout ringbuffer", sizeof(t_ps_inout_ringbuffer), 0);
        memset(rInst, 0, sizeof(t_ps_inout_ringbuffer));
    }

    return rInst;   
}
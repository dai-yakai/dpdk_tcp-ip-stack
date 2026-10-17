#!/usr/bin/env python3
"""Generate/run bpftrace 0.9.4 TCP path tracing; summarize the resulting log.

No protocol-stack source or binary is modified. Python uses only its standard
library; tracing itself is performed by bpftrace. See --help and --report.
"""
import argparse
import collections
import math
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile


NAMES = {
    1: "PMD_RX", 2: "TCP_ENTRY", 3: "RECV_ENQ", 4: "RECV_DEQ",
    5: "RECV_RETURN", 6: "SEND_ENTRY", 7: "SEND_RETURN",
    8: "TCP_BUILD_ENTRY", 9: "TCP_BUILD_EXIT", 10: "TX_ACCEPT",
    11: "TX_REJECT", 12: "TX_TRY", 20: "EPOLL_NOTIFY",
    21: "EPOLL_WAIT_ENTRY", 22: "EPOLL_WAIT_RETURN", 30: "CLOSE",
    90: "RECV_ENQ_NO_ADVANCE", 91: "RECV_DISCARD",
    92: "UNEXPECTED_RING_DELTA", 93: "BURST_TRUNCATED",
}
EDGES = {
    2: (1, "PMD_RX -> TCP_ENTRY [in_ring + dispatch]"),
    3: (2, "TCP_ENTRY -> RECV_ENQ [TCP/alloc/copy]"),
    4: (3, "RECV_ENQ -> RECV_DEQ [recv_buffer + lock]"),
    5: (4, "RECV_DEQ -> RECV_RETURN [copy/free/notify]"),
    7: (6, "SEND_ENTRY -> SEND_RETURN [ps_send]"),
    8: (6, "SEND_ENTRY -> TCP_BUILD_ENTRY [write + send_buffer/window]"),
    9: (8, "TCP_BUILD_ENTRY -> TCP_BUILD_EXIT [alloc/encode]"),
    12: (9, "TCP_BUILD_EXIT -> TX_TRY [out_ring + dispatch]"),
    10: (12, "TX_TRY -> TX_ACCEPT [PMD call]"),
    22: (21, "EPOLL_WAIT_ENTRY -> RETURN [wall time]"),
}

# All if conditions below are comparisons returning an integer, not !map:
# bpftrace 0.9.4's unary logical-not/if codegen has an i1/i64 mismatch.
CORE = r'''
BEGIN {
    @begin = nsecs;
    // Declare before CORE reads it: old semantic analysis is source-order sensitive.
    @rx_time[(uint64)0] = (uint64)0;
    printf("READY: packet trace active\n");
}

uprobe:__STACK__:ps_tcp_process /pid == (uint64)__PID__/ {
    $m = (uint64)arg0;
    $ts = nsecs;
    @tcp_m[tid] = $m;
    @tcp_ts[tid] = $ts;
    @tcp_hdr[tid] = 0;
    @tcp_ip[tid] = 0;
    @tcp_port[tid] = 0;
    __PARSE_TCP__
    if ($ok != 0) {
        @tcp_hdr[tid] = $tcp;
        @tcp_ip[tid] = $sip;
        @tcp_port[tid] = $sp;
        printf("E %llu 2 -1 %llu %llu %u %lld %u\n",
               $ts, $m, @rx_time[$m], $seq, $data, $flags);
    }
}
uretprobe:__STACK__:ps_tcp_process /pid == (uint64)__PID__/ {
    $m = @tcp_m[tid];
    delete(@rx_time[$m]);
    delete(@tcp_m[tid]); delete(@tcp_ts[tid]);
    delete(@tcp_hdr[tid]);
    delete(@tcp_ip[tid]); delete(@tcp_port[tid]);
}

uprobe:__STACK__:ps_tcp_send_recv_buffer /pid == (uint64)__PID__/ {
    $b = (uint64)arg0;
    $h = (uint64)arg1;
    @in_active[tid] = 1;
    @in_block[tid] = $b;
    @in_ring[tid] = *(uint64 *)($b + __RECV_RING__);
    @in_mutex[tid] = $b + __MUTEX__;
    @in_fd[tid] = (int64)*(int32 *)($b + __FD__);
    @in_locked[tid] = 0;
    @in_parent[tid] = 0;
    if ($h == @tcp_hdr[tid]) {
        @in_parent[tid] = @tcp_ts[tid];
        if (@in_fd[tid] >= 0) {
            @flow_fd[@tcp_ip[tid], @tcp_port[tid]] = @in_fd[tid] + 1;
        }
    }
    @in_seq[tid] = ((uint64)*(uint8 *)($h+4) << 24) |
                  ((uint64)*(uint8 *)($h+5) << 16) |
                  ((uint64)*(uint8 *)($h+6) << 8) |
                   (uint64)*(uint8 *)($h+7);
}
uretprobe:__STACK__:ps_tcp_send_recv_buffer /pid == (uint64)__PID__/ {
    delete(@in_active[tid]); delete(@in_block[tid]);
    delete(@in_ring[tid]); delete(@in_mutex[tid]); delete(@in_fd[tid]);
    delete(@in_locked[tid]); delete(@in_parent[tid]); delete(@in_seq[tid]);
    delete(@in_p[tid]);
}

uprobe:__STACK__:ps_recv /pid == (uint64)__PID__/ {
    @read_active[tid] = 1;
    @read_fd[tid] = (int64)arg0;
    @read_start[tid] = nsecs;
    @read_block[tid] = 0;
    @read_ring[tid] = 0;
    @read_mutex[tid] = 0;
    @read_locked[tid] = 0;
    @read_deq[tid] = 0;
    @read_seq[tid] = 0;
}
uretprobe:__STACK__:ps_get_hostinfo_from_fd
/pid == (uint64)__PID__ && @read_active[tid] != 0 && retval != 0/ {
    if (@read_block[tid] == 0) {
        $b = (uint64)retval;
        @read_block[tid] = $b;
        @read_ring[tid] = *(uint64 *)($b + __RECV_RING__);
        @read_mutex[tid] = $b + __MUTEX__;
    }
}

// Save ring indexes after the target connection mutex has been acquired.
uprobe:__PTHREAD__:pthread_mutex_lock
/pid == (uint64)__PID__ && (@in_active[tid] != 0 || @read_active[tid] != 0)/ {
    @lock_arg[tid] = (uint64)arg0;
}
uretprobe:__PTHREAD__:pthread_mutex_lock
/pid == (uint64)__PID__ && (@in_active[tid] != 0 || @read_active[tid] != 0)/ {
    $a = @lock_arg[tid];
    if ((int64)retval == 0) {
        if (@in_active[tid] != 0 && $a == @in_mutex[tid]) {
            $r = @in_ring[tid];
            @in_p[tid] = (uint64)*(uint32 *)($r + __PROD__);
            @in_locked[tid] = 1;
        }
        if (@read_active[tid] != 0 && $a == @read_mutex[tid]) {
            $r = @read_ring[tid];
            @read_c[tid] = (uint64)*(uint32 *)($r + __CONS__);
            @read_locked[tid] = 1;
        }
    }
    delete(@lock_arg[tid]);
}

// Before unlock, the producer cannot race a consumer on this recv_buffer.
// The timestamps bound the ring operations; they are not instruction timestamps.
uprobe:__PTHREAD__:pthread_mutex_unlock
/pid == (uint64)__PID__ && (@in_active[tid] != 0 || @read_active[tid] != 0)/ {
    $a = (uint64)arg0;
    $ts = nsecs;
    if (@in_active[tid] != 0 && @in_locked[tid] != 0 && $a == @in_mutex[tid]) {
        $r = @in_ring[tid];
        $p = (uint64)*(uint32 *)($r + __PROD__);
        $mask = (uint64)*(uint32 *)($r + __MASK__);
        $delta = ($p - @in_p[tid]) & 4294967295;
        $fd = @in_fd[tid];
        if ($delta == 1 && $mask < 16777216) {
            $slot = ($p - 1) & $mask;
            $f = *(uint64 *)($r + __RING_SIZE__ + $slot * 8);
            if ($f != 0) {
                $n = (int64)*(int32 *)($f + __FRAG_LEN__);
                @frag_enq[$f] = $ts;
                @frag_seq[$f] = @in_seq[tid];
                printf("E %llu 3 %lld %llu %llu %u %lld 0\n",
                       $ts, $fd, $f, @in_parent[tid], @in_seq[tid], $n);
            }
        } else {
            printf("E %llu 90 %lld %llu 0 0 %lld 0\n", $ts, $fd, $r, $delta);
        }
        @in_locked[tid] = 0;
    }
    if (@read_active[tid] != 0 && @read_locked[tid] != 0 && $a == @read_mutex[tid]) {
        $r = @read_ring[tid];
        $c = (uint64)*(uint32 *)($r + __CONS__);
        $mask = (uint64)*(uint32 *)($r + __MASK__);
        $delta = ($c - @read_c[tid]) & 4294967295;
        $fd = @read_fd[tid];
        if ($delta == 1 && $mask < 16777216) {
            $slot = ($c - 1) & $mask;
            $f = *(uint64 *)($r + __RING_SIZE__ + $slot * 8);
            if ($f != 0) {
                $n = (int64)*(int32 *)($f + __FRAG_LEN__);
                @read_deq[tid] = $ts;
                @read_seq[tid] = @frag_seq[$f];
                printf("E %llu 4 %lld %llu %llu %u %lld 0\n",
                       $ts, $fd, $f, @frag_enq[$f], @frag_seq[$f], $n);
                delete(@frag_enq[$f]); delete(@frag_seq[$f]);
            }
        }
        if ($delta > 1) {
            printf("E %llu 92 %lld %llu 0 0 %lld 0\n", $ts, $fd, $r, $delta);
        }
        @read_locked[tid] = 0;
    }
}
uretprobe:__STACK__:ps_recv /pid == (uint64)__PID__ && @read_active[tid] != 0/ {
    printf("E %llu 5 %lld %llu %llu %u %lld 0\n", nsecs, @read_fd[tid],
           @read_start[tid], @read_deq[tid], @read_seq[tid], (int64)retval);
    delete(@read_active[tid]); delete(@read_fd[tid]); delete(@read_start[tid]);
    delete(@read_block[tid]); delete(@read_ring[tid]); delete(@read_mutex[tid]);
    delete(@read_locked[tid]); delete(@read_c[tid]);
    delete(@read_deq[tid]); delete(@read_seq[tid]);
}

uprobe:__STACK__:ps_send /pid == (uint64)__PID__/ {
    @send_start[tid] = nsecs;
    @send_fd[tid] = (int64)arg0;
    @send_allocated[tid] = 0;
    printf("E %llu 6 %lld %llu 0 0 %lld 0\n", @send_start[tid],
           (int64)arg0, tid, (int64)arg2);
}
// Capture the fragment identity before it can be consumed by the other lcore.
uprobe:__EAL__:rte_malloc
/pid == (uint64)__PID__ && @send_start[tid] != 0/ {
    if ((uint64)arg1 == __FRAG_SIZE__ && @send_allocated[tid] == 0) {
        @malloc_send[tid] = 1;
        @send_allocated[tid] = 1;
    }
}
uretprobe:__EAL__:rte_malloc
/pid == (uint64)__PID__ && @malloc_send[tid] != 0/ {
    $f = (uint64)retval;
    if ($f != 0) {
        @tx_origin[$f] = @send_start[tid];
        @tx_fd[$f] = @send_fd[tid] + 1;
    }
    delete(@malloc_send[tid]);
}
uretprobe:__STACK__:ps_send /pid == (uint64)__PID__ && @send_start[tid] != 0/ {
    printf("E %llu 7 %lld %llu %llu 0 %lld 0\n", nsecs, @send_fd[tid],
           tid, @send_start[tid], (int64)retval);
    delete(@send_start[tid]); delete(@send_fd[tid]); delete(@send_allocated[tid]);
}

uprobe:__STACK__:ps_send_tcp /pid == (uint64)__PID__/ {
    $f = (uint64)arg5;
    $port = ((uint64)*(uint8 *)($f + __FRAG_DPORT__) << 8) |
             (uint64)*(uint8 *)($f + __FRAG_DPORT__ + 1);
    $fd = (int64)@tx_fd[$f] - 1;
    if ($fd < 0) { $fd = (int64)@flow_fd[(uint64)arg3, $port] - 1; }
    @build_ts[tid] = nsecs;
    @build_fd[tid] = $fd;
    @build_seq[tid] = (uint64)*(uint32 *)($f + __FRAG_SEQ__);
    @build_len[tid] = (int64)*(int32 *)($f + __FRAG_LEN__);
    @build_flags[tid] = (uint64)*(uint8 *)($f + __FRAG_FLAGS__);
    $sf = ((uint64)@build_seq[tid] << 8) | ((uint64)@build_flags[tid] & 255);
    printf("P %llu 8 %lld %llu %llu %llu %lld\n", @build_ts[tid],
           $fd, $f, @tx_origin[$f], $sf, @build_len[tid]);
}
uretprobe:__STACK__:ps_send_tcp /pid == (uint64)__PID__/ {
    $m = (uint64)retval;
    $ts = nsecs;
    if ($m != 0) {
        @tx_built[$m] = $ts;
        @tx_mfd[$m] = @build_fd[tid] + 1;
        @tx_seq[$m] = @build_seq[tid];
        @tx_len[$m] = @build_len[tid];
        @tx_flags[$m] = @build_flags[tid];
        $sf = ((uint64)@build_seq[tid] << 8) | ((uint64)@build_flags[tid] & 255);
        printf("P %llu 9 %lld %llu %llu %llu %lld\n", $ts,
               @build_fd[tid], $m, @build_ts[tid], $sf, @build_len[tid]);
    }
    delete(@build_ts[tid]); delete(@build_fd[tid]); delete(@build_seq[tid]);
    delete(@build_len[tid]); delete(@build_flags[tid]);
}

uprobe:__EAL__:rte_free /pid == (uint64)__PID__/ {
    $f = (uint64)arg0;
    if (@frag_enq[$f] != 0) {
        printf("E %llu 91 -1 %llu %llu %u 0 0\n", nsecs,
               $f, @frag_enq[$f], @frag_seq[$f]);
        delete(@frag_enq[$f]); delete(@frag_seq[$f]);
    }
    delete(@tx_origin[$f]); delete(@tx_fd[$f]);
}

uprobe:__STACK__:epoll_event_cb /pid == (uint64)__PID__/ {
    printf("E %llu 20 %lld %llu 0 0 0 %u\n", nsecs, (int64)arg1,
           (uint64)arg0, (uint64)arg2);
}
uprobe:__STACK__:ps_epoll_wait /pid == (uint64)__PID__/ {
    @wait_ts[tid] = nsecs;
    @wait_fd[tid] = (int64)arg0;
    printf("E %llu 21 %lld %llu 0 0 %lld 0\n", @wait_ts[tid],
           (int64)arg0, tid, (int64)arg3);
}
uretprobe:__STACK__:ps_epoll_wait /pid == (uint64)__PID__ && @wait_ts[tid] != 0/ {
    printf("E %llu 22 %lld %llu %llu 0 %lld 0\n", nsecs,
           @wait_fd[tid], tid, @wait_ts[tid], (int64)retval);
    delete(@wait_ts[tid]); delete(@wait_fd[tid]);
}
uprobe:__STACK__:ps_close /pid == (uint64)__PID__/ {
    printf("E %llu 30 %lld %llu 0 0 0 0\n", nsecs, (int64)arg0, tid);
}

interval:s:1 {
    printf("T %llu\n", nsecs);
    __STOP__
}
'''

PARSE_TCP = r'''
    $ok = (uint64)0;
    $tcp = (uint64)0;
    $sip = (uint64)0;
    $sp = (uint64)0;
    $dp = (uint64)0;
    $seq = (uint64)0;
    $data = (int64)0;
    $flags = (uint64)0;
    $buf = *(uint64 *)($m + __MBUF_BUF__);
    $off = (uint64)*(uint16 *)($m + __MBUF_OFF__);
    $available = (uint64)*(uint16 *)($m + __MBUF_DLEN__);
    $eth = $buf + $off;
    if ($buf != 0 && $available >= 54) {
        $etype = (uint64)*(uint16 *)($eth + 12);
        if ($etype == 8) {
            $ip = $eth + 14;
            $ihl = ((uint64)*(uint8 *)$ip & 15) * 4;
            $proto = (uint64)*(uint8 *)($ip + 9);
            $fragoff = (((uint64)*(uint8 *)($ip+6) << 8) |
                        (uint64)*(uint8 *)($ip+7)) & 8191;
            if ($ihl >= 20 && $available >= 14+$ihl+20 && $proto == 6 && $fragoff == 0) {
                $tcp = $ip + $ihl;
                $sp = ((uint64)*(uint8 *)$tcp << 8) | (uint64)*(uint8 *)($tcp+1);
                $dp = ((uint64)*(uint8 *)($tcp+2) << 8) | (uint64)*(uint8 *)($tcp+3);
                if ($sp == __PORT__ || $dp == __PORT__) {
                    $sip = (uint64)*(uint32 *)($ip+12);
                    $seq = ((uint64)*(uint8 *)($tcp+4) << 24) |
                           ((uint64)*(uint8 *)($tcp+5) << 16) |
                           ((uint64)*(uint8 *)($tcp+6) << 8) | (uint64)*(uint8 *)($tcp+7);
                    $iplen = ((uint64)*(uint8 *)($ip+2) << 8) | (uint64)*(uint8 *)($ip+3);
                    $hlen = ((uint64)*(uint8 *)($tcp+12) >> 4) * 4;
                    $flags = (uint64)*(uint8 *)($tcp+13);
                    if ($hlen >= 20 && $iplen >= $ihl+$hlen) {
                        $data = (int64)($iplen-$ihl-$hlen);
                        $ok = 1;
                    }
                }
            }
        }
    }
'''

DRIVER = r'''
uprobe:__PMD__:vmxnet3_recv_pkts /pid == (uint64)__PID__/ {
    @rx_array[tid] = (uint64)arg1;
}
uretprobe:__PMD__:vmxnet3_recv_pkts /pid == (uint64)__PID__/ {
    $n = (uint64)retval & 65535;
    $array = @rx_array[tid];
    if ($n > __BURST__) {
        printf("E %llu 93 -1 0 0 0 %lld 1\n", nsecs, $n-__BURST__);
    }
    if ($n > 0) {
        $i = (uint64)0;
        unroll(__BURST_OUTER__) {
        unroll(8) {
            if ($i < $n) {
                $m = *(uint64 *)($array+$i*8);
                $ts = nsecs;
                __PARSE_TCP__
                if ($ok != 0) {
                    @rx_time[$m] = $ts;
                    printf("E %llu 1 -1 %llu 0 %u %lld %u\n", $ts, $m, $seq, $data, $flags);
                    $dip = (uint64)*(uint32 *)($ip+16);
                    printf("F %llu %u %u %u %u\n", $ts, $sip, $dip, $sp, $dp);
                }
            }
            $i = $i+1;
        }
        }
    }
}
uprobe:__PMD__:vmxnet3_xmit_pkts /pid == (uint64)__PID__/ {
    $n = (uint64)arg2 & 65535;
    $array = (uint64)arg1;
    @tx_count[tid] = $n;
    if ($n > __BURST__) {
        printf("E %llu 93 -1 0 0 0 %lld 2\n", nsecs, $n-__BURST__);
    }
    $i = (uint64)0;
    unroll(__BURST_OUTER__) {
    unroll(8) {
        if ($i < $n) {
            $m = *(uint64 *)($array+$i*8);
            @try_m[tid, $i] = $m;
            @try_ts[tid, $i] = 0;
            if (@tx_built[$m] != 0) {
                $ts = nsecs;
                @try_ts[tid, $i] = $ts;
                @try_fd[tid, $i] = (int64)@tx_mfd[$m]-1;
                @try_seq[tid, $i] = @tx_seq[$m];
                @try_len[tid, $i] = @tx_len[$m];
                @try_flags[tid, $i] = @tx_flags[$m];
                $sf = ((uint64)@tx_seq[$m] << 8) | ((uint64)@tx_flags[$m] & 255);
                printf("P %llu 12 %lld %llu %llu %llu %lld\n", $ts,
                       (int64)@tx_mfd[$m]-1, $m, @tx_built[$m],
                       $sf, @tx_len[$m]);
            }
        }
        $i = $i+1;
    }
    }
}
uretprobe:__PMD__:vmxnet3_xmit_pkts /pid == (uint64)__PID__/ {
    $sent = (uint64)retval & 65535;
    $n = @tx_count[tid];
    $i = (uint64)0;
    unroll(__BURST_OUTER__) {
    unroll(8) {
        if ($i < $n) {
            $m = @try_m[tid, $i];
            if (@try_ts[tid, $i] != 0) {
                $sf = ((uint64)@try_seq[tid, $i] << 8) |
                      ((uint64)@try_flags[tid, $i] & 255);
                if ($i < $sent) {
                    printf("P %llu 10 %lld %llu %llu %llu %lld\n", nsecs,
                           @try_fd[tid, $i], $m, @try_ts[tid, $i],
                           $sf, @try_len[tid, $i]);
                } else {
                    printf("P %llu 11 %lld %llu %llu %llu %lld\n", nsecs,
                           @try_fd[tid, $i], $m, @try_ts[tid, $i],
                           $sf, @try_len[tid, $i]);
                }
            }
            delete(@tx_built[$m]); delete(@tx_mfd[$m]); delete(@tx_seq[$m]);
            delete(@tx_len[$m]); delete(@tx_flags[$m]);
            delete(@try_m[tid, $i]); delete(@try_ts[tid, $i]);
            delete(@try_fd[tid, $i]); delete(@try_seq[tid, $i]);
            delete(@try_len[tid, $i]); delete(@try_flags[tid, $i]);
        }
        $i = $i+1;
    }
    }
}
'''

COPY = r'''
uprobe:__STACK__:__COPY_FUNC__ /pid == (uint64)__PID__/ {
    $f = (uint64)arg0;
    @copy_origin___COPY_INDEX__[tid] = @tx_origin[$f];
    @copy_fd___COPY_INDEX__[tid] = @tx_fd[$f];
}
uretprobe:__STACK__:__COPY_FUNC__ /pid == (uint64)__PID__/ {
    $f = (uint64)retval;
    if ($f != 0 && @copy_origin___COPY_INDEX__[tid] != 0) {
        @tx_origin[$f] = @copy_origin___COPY_INDEX__[tid];
        @tx_fd[$f] = @copy_fd___COPY_INDEX__[tid];
    }
    delete(@copy_origin___COPY_INDEX__[tid]); delete(@copy_fd___COPY_INDEX__[tid]);
}
'''

FIELDS = {
    "FD": "(unsigned long)&((t_ps_tcp_ctl_block *)0)->fd",
    "MUTEX": "(unsigned long)&((t_ps_tcp_ctl_block *)0)->mutex",
    "RECV_RING": "(unsigned long)&((t_ps_tcp_ctl_block *)0)->recv_buffer",
    "PROD": "(unsigned long)&((struct rte_ring *)0)->prod.tail",
    "CONS": "(unsigned long)&((struct rte_ring *)0)->cons.tail",
    "MASK": "(unsigned long)&((struct rte_ring *)0)->mask",
    "RING_SIZE": "(unsigned long)sizeof(struct rte_ring)",
    "FRAG_SIZE": "(unsigned long)sizeof(t_ps_tcp_fragment)",
    "FRAG_LEN": "(unsigned long)&((t_ps_tcp_fragment *)0)->data_len",
    "FRAG_SEQ": "(unsigned long)&((t_ps_tcp_fragment *)0)->sent_seq",
    "FRAG_FLAGS": "(unsigned long)&((t_ps_tcp_fragment *)0)->tcp_flags",
    "FRAG_DPORT": "(unsigned long)&((t_ps_tcp_fragment *)0)->dst_port",
    "MBUF_BUF": "(unsigned long)&((struct rte_mbuf *)0)->buf_addr",
    "MBUF_OFF": "(unsigned long)&((struct rte_mbuf *)0)->data_off",
    "MBUF_DLEN": "(unsigned long)&((struct rte_mbuf *)0)->data_len",
    "POINTER_SIZE": "(unsigned long)sizeof(void *)",
}


def printf_arguments(text):
    """Extract calls without treating commas in map keys/casts/strings as args."""
    for match in re.finditer(r"\bprintf\s*\(", text):
        start = match.end()
        stack = ["("]
        quoted = escaped = False
        args = []
        for index in range(start, len(text)):
            char = text[index]
            if quoted:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    quoted = False
                continue
            if char == '"':
                quoted = True
            elif char in "([{":
                stack.append(char)
            elif char in ")]}":
                if not stack or stack[-1] != {")": "(", "]": "[", "}": "{"}[char]:
                    raise RuntimeError("Unbalanced BPF printf expression")
                stack.pop()
                if not stack:
                    args.append(text[start:index].strip())
                    yield args
                    break
            elif char == "," and len(stack) == 1:
                args.append(text[start:index].strip())
                start = index + 1
        else:
            raise RuntimeError("Unterminated BPF printf call")


def validate_printfs(text):
    for args in printf_arguments(text):
        # v0.9.4 counts the format string as one of its seven arguments.
        if len(args) > 7:
            raise RuntimeError("BPF printf has %d arguments; v0.9.4 allows 7 including format" % len(args))
        match = re.fullmatch(r'"((?:\\.|[^"\\])*)"', args[0])
        if match is None:
            raise RuntimeError("BPF printf format must be a literal string")
        literal = bytes(match.group(1), "ascii").decode("unicode_escape")
        if len(literal.encode("ascii")) >= 64:
            raise RuntimeError("BPF printf format exceeds 63 bytes")
        specs = re.findall(r"%(?:%|(?:ll|l)?[diuoxXpsc])", literal)
        if sum(spec != "%%" for spec in specs) != len(args) - 1:
            raise RuntimeError("BPF printf format/value count mismatch: " + args[0])


def generate(values, seconds=10, burst=32, copies=(), driver=True):
    parts = [CORE]
    if driver:
        parts.append(DRIVER)
    for index, name in enumerate(copies):
        parts.append(COPY.replace("__COPY_FUNC__", name).replace("__COPY_INDEX__", str(index)))
    text = "\n".join(parts).replace("__PARSE_TCP__", PARSE_TCP)
    stop = ""
    if seconds > 0:
        stop = "if (nsecs - @begin >= %d) { exit(); }" % (seconds * 1000000000)
    text = text.replace("__STOP__", stop).replace("__BURST__", str(burst))
    # v0.9.4 rejects unroll(n) when n > 20. Nested blocks cover the full burst.
    text = text.replace("__BURST_OUTER__", str(burst // 8))
    for key, value in values.items():
        text = text.replace("__%s__" % key, str(value))
    unresolved = re.findall(r"__[A-Z_]+__", text)
    if unresolved:
        raise RuntimeError("Unresolved template fields: " + repr(sorted(set(unresolved))))
    if re.search(r"if\s*\(\s*!", text):
        raise RuntimeError("bpftrace 0.9.4 incompatible if(!...) generated")
    validate_printfs(text)
    maps = sorted(set(re.findall(r"@([A-Za-z_][A-Za-z0-9_]*)", text)))
    text += "\nEND {\n" + "\n".join("    clear(@%s);" % name for name in maps) + "\n}\n"
    return text


Event = collections.namedtuple("Event", "ts stage fd obj ref seq size flags")


def parse_log(lines):
    events, warnings = [], []
    end = 0
    for line in lines:
        if line.startswith("E "):
            fields = line.split()
            if len(fields) == 9:
                try:
                    event = Event(*(int(x) for x in fields[1:]))
                    events.append(event)
                    end = max(end, event.ts)
                except ValueError:
                    warnings.append("Malformed E record: " + line.rstrip())
            else:
                warnings.append("Malformed E record: " + line.rstrip())
        elif line.startswith("P "):
            # Compact event: seq and flags share one integer to fit old printf.
            fields = line.split()
            try:
                if len(fields) != 8:
                    raise ValueError("wrong field count")
                ts, stage, fd, obj, ref, seqflags, size = (int(x) for x in fields[1:])
                if not 0 <= seqflags < (1 << 40):
                    raise ValueError("seq/flags out of range")
                event = Event(ts, stage, fd, obj, ref, seqflags >> 8, size, seqflags & 255)
                events.append(event)
                end = max(end, event.ts)
            except ValueError:
                warnings.append("Malformed P record: " + line.rstrip())
        elif line.startswith("T "):
            try:
                end = max(end, int(line.split()[1]))
            except (ValueError, IndexError):
                pass
        elif line.startswith("MODE no-driver"):
            warnings.append("Driver probes disabled: in_ring/out_ring edge timing is unavailable.")
        elif re.search(r"lost\s+[0-9]+|[0-9]+\s+events?\s+lost|ERROR|Assertion|BAD_", line, re.I):
            warnings.append(line.rstrip())
    return sorted(events, key=lambda event: event.ts), end, warnings


def event_index(events):
    index = collections.defaultdict(list)
    for event in events:
        index[event.ts].append(event)
    return index


def parent_event(event, index):
    expected = EDGES.get(event.stage, (3 if event.stage == 91 else None, ""))[0]
    candidates = [parent for parent in index.get(event.ref, ()) if parent.stage == expected]
    same_object = {(1, 2), (3, 4), (6, 7), (9, 12), (12, 10), (12, 11), (3, 91)}
    if (expected, event.stage) in same_object:
        candidates = [parent for parent in candidates if parent.obj == event.obj]
    if event.fd >= 0:
        candidates = [parent for parent in candidates if parent.fd < 0 or parent.fd == event.fd]
    # Timestamp collisions across CPUs must never force an arbitrary pairing.
    return candidates[0] if len(candidates) == 1 else None


def analyze(events):
    index = event_index(events)
    durations = collections.defaultdict(list)
    matched = collections.Counter()
    total = collections.Counter(event.stage for event in events)
    used = collections.defaultdict(set)
    last_read = {}
    app_gaps = []
    for event in events:
        if event.stage in EDGES:
            parent_stage = EDGES[event.stage][0]
            parent = parent_event(event, index)
            if parent is not None and parent.stage == parent_stage and event.ts >= parent.ts:
                matched[event.stage] += 1
                durations[event.stage].append((event.ts - parent.ts, event))
                used[parent_stage].add(parent)
        if event.stage == 91:
            parent = parent_event(event, index)
            if parent is not None:
                used[3].add(parent)
        if event.stage == 11:
            # Rejections have the same predecessor as accepted PMD entries.
            parent = parent_event(event._replace(stage=10), index)
            if parent is not None:
                used[12].add(parent)
        if event.stage == 5 and event.size > 0:
            last_read[event.fd] = event
        if event.stage == 6:
            previous = last_read.pop(event.fd, None)
            if previous is not None:
                app_gaps.append((event.ts - previous.ts, event))
        if event.stage == 30:
            last_read.pop(event.fd, None)
    return total, matched, durations, used, app_gaps


def percentile(values, p):
    return values[max(0, int(math.ceil(len(values) * p)) - 1)] / 1000.0


def report(path, path_ts=None):
    with open(path, encoding="utf-8", errors="replace") as handle:
        events, end, warnings = parse_log(handle)
    if not events:
        raise RuntimeError("No E records found. Show the startup/compile output first.")
    total, matched, durations, used, gaps = analyze(events)
    collisions = sum(len(nodes) > 1 for nodes in event_index(events).values())
    if collisions:
        warnings.append("%d timestamp collisions; ambiguous parent matches were skipped." % collisions)
    print("Records: %d; trace span %.3fs" % (len(events), (end - events[0].ts) / 1e9))
    print("Stage counts: " + ", ".join("%s=%d" % (NAMES.get(k, str(k)), v) for k, v in sorted(total.items())))
    for stage in (6, 9, 10):
        lengths = collections.Counter(event.size for event in events if event.stage == stage and event.size > 0)
        print("%s data sizes (bytes:count): %s" % (NAMES[stage], lengths.most_common(10)))
    if warnings:
        print("\nWARNING: log diagnostics; unmatched paths are not proof of packet loss:")
        for warning in warnings[:12]:
            print("  " + warning)
    print("\nPer-edge WALL TIME, microseconds (not exclusive CPU time):")
    print("%-66s %9s %10s %10s %10s %10s %10s" %
          ("EDGE", "MATCHED", "P50_us", "P95_us", "P99_us", "MAX_us", "COVERAGE"))
    for stage, (parent, label) in EDGES.items():
        samples = sorted(value for value, _ in durations[stage])
        coverage = "%d/%d" % (matched[stage], total[stage])
        if samples:
            print("%-66s %9d %10.1f %10.1f %10.1f %10.1f %10s" %
                  (label, len(samples), percentile(samples, .5), percentile(samples, .95),
                   percentile(samples, .99), samples[-1] / 1000.0, coverage))
        else:
            print("%-66s %9d %10s %10s %10s %10s %10s" %
                  (label, 0, "-", "-", "-", "-", coverage))
    if gaps:
        values = sorted(value for value, _ in gaps)
        print("\nAdjacent same-fd positive RECV_RETURN -> next SEND_ENTRY:")
        print("  n=%d p50=%.1fus p95=%.1fus p99=%.1fus max=%.1fus" %
              (len(values), percentile(values, .5), percentile(values, .95),
               percentile(values, .99), values[-1] / 1000.0))
        print("  This is an adjacent-call gap, NOT proven per-request Redis execution time.")
    print("\nSlowest paired packet/fragment edges (up to 10):")
    slow = [(ns, stage, event) for stage in EDGES if stage != 22
            for ns, event in durations[stage]]
    for ns, stage, event in sorted(slow, key=lambda row: row[0], reverse=True)[:10]:
        print("  %.3fms %-20s fd=%d seq=%u bytes=%d obj=0x%x ref=%d ts=%d" %
              (ns / 1e6, NAMES[stage], event.fd, event.seq, event.size,
               event.obj, event.ref, event.ts))
    print("\nUnmatched nodes older than 10ms at trace end (candidates; not proof of loss):")
    for stage in (1, 2, 3, 9, 12):
        pending = [event for event in events if event.stage == stage and event.size > 0
                   and event not in used[stage] and end - event.ts >= 10000000]
        print("  %s: %d" % (NAMES[stage], len(pending)))
        for event in pending[:5]:
            print("    fd=%d seq=%u bytes=%d age=%.3fms obj=0x%x ts=%d" %
                  (event.fd, event.seq, event.size, (end - event.ts) / 1e6, event.obj, event.ts))
    returns = {(event.ref, event.fd): event.size for event in events if event.stage == 7}
    built_origins = {(event.ref, event.fd) for event in events if event.stage == 8 and event.ref}
    pending_writes = [event for event in events if event.stage == 6 and returns.get((event.ts, event.fd), 0) > 0
                      and (event.ts, event.fd) not in built_origins and end - event.ts >= 10000000]
    print("  successful SEND with no linked TCP_BUILD: %d (check origin coverage before drawing conclusions)" % len(pending_writes))
    for event in pending_writes[:5]:
        print("    fd=%d bytes=%d age=%.3fms send_ts=%d" %
              (event.fd, event.size, (end - event.ts) / 1e6, event.ts))
    print("\nPer-second DATA activity (not command QPS):")
    print(" sec      RX     TCP     ENQ     DEQ    READ    SEND      TX")
    buckets = collections.defaultdict(collections.Counter)
    start = events[0].ts
    for event in events:
        if event.size > 0 and event.stage in (1, 2, 3, 4, 5, 6, 10):
            buckets[(event.ts - start) // 1000000000][event.stage] += 1
    for second in range(min(120, (end - start) // 1000000000 + 1)):
        row = buckets[second]
        print("%4d %7d %7d %7d %7d %7d %7d %7d" %
              ((second,) + tuple(row[stage] for stage in (1, 2, 3, 4, 5, 6, 10))))
    if total[5] > 0 and total[4] == 0:
        print("\nWARNING: reads observed but NO RECV_DEQ. Mutex/recv ABI assumptions were not observed;")
        print("do not interpret missing dequeue records as a stuck queue.")
    if total[3] > 0 and total[2] == 0:
        print("WARNING: receive enqueue observed without TCP_ENTRY; check function inlining/ABI.")
    if total[93] > 0:
        print("WARNING: BURST_TRUNCATED exists. Increase --burst and repeat.")
    print("\nBoundaries: PMD RX return is not wire arrival; TX_ACCEPT is not wire transmission.")
    print("Unpaired input can also be TCP retransmission/OOO/drop, trace start/end, or probe/log gaps.")
    if path_ts is not None:
        index = event_index(events)
        nodes = index.get(path_ts, ())
        if len(nodes) != 1:
            raise RuntimeError("Expected one event with ts=%d; found %d" % (path_ts, len(nodes)))
        node = nodes[0]
        chain, visited = [], set()
        while node is not None and node.ts not in visited:
            chain.append(node)
            visited.add(node.ts)
            node = parent_event(node, index)
        print("\nLinked path, ordered from parent to child:")
        previous = None
        for node in reversed(chain):
            delta = "-" if previous is None else "%.3fus" % ((node.ts - previous.ts) / 1000.0)
            print("  ts=%d %-20s fd=%d seq=%u bytes=%d obj=0x%x delta=%s" %
                  (node.ts, NAMES.get(node.stage, str(node.stage)), node.fd,
                   node.seq, node.size, node.obj, delta))
            previous = node


def mapped_files(pid):
    paths = []
    with open("/proc/%d/maps" % pid, encoding="utf-8") as handle:
        for line in handle:
            parts = line.rstrip().split(None, 5)
            if len(parts) == 6 and parts[5].startswith("/") and parts[5] not in paths:
                paths.append(parts[5])
    return paths


def choose(paths, expression, description):
    found = [path for path in paths if re.search(expression, os.path.basename(path))]
    if len(found) != 1:
        raise RuntimeError("Expected one mapped %s, found: %s" % (description, found))
    if not os.path.isfile(found[0]) or any(c in found[0] for c in " \t\n:"):
        raise RuntimeError("Mapped file unavailable/deleted or unsupported path: " + found[0])
    return found[0]


def symbols(path):
    result = subprocess.run(["nm", "-an", "--defined-only", path], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    dynamic = subprocess.run(["nm", "-D", "--defined-only", path], text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode and dynamic.returncode:
        raise RuntimeError("Cannot inspect symbols: " + result.stderr + dynamic.stderr)
    output = result.stdout + "\n" + dynamic.stdout
    return {line.split()[-1].split("@")[0] for line in output.splitlines() if line.split()}


def offsets(pid):
    command = ["gdb", "-q", "-nx", "-batch", "-p", str(pid), "-ex", "set pagination off"]
    for key, expression in FIELDS.items():
        command += ["-ex", 'printf "TP_%s %%lu\\n", %s' % (key, expression)]
    command += ["-ex", "detach"]
    print("Reading running-build types with a brief GDB stop...", flush=True)
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    values = {key: int(value) for key, value in re.findall(r"^TP_(\w+) (\d+)$", result.stdout, re.M)}
    missing = set(FIELDS) - set(values)
    if result.returncode or missing or values.get("POINTER_SIZE") != 8:
        raise RuntimeError("GDB offset discovery failed; missing=%s\n%s" % (sorted(missing), result.stdout))
    return values


def self_test():
    dummy = {key: i * 8 for i, key in enumerate(FIELDS)}
    dummy.update(PID=123, STACK="/tmp/libustack.so", EAL="/tmp/eal.so",
                 PTHREAD="/tmp/pthread.so", PMD="/tmp/vmxnet3.so", PORT=6379)
    source = generate(dummy, copies=("ps_tcp_fragment_cut", "t_ps_tcp_copy_fragment"))
    assert "if (!" not in source and "__PARSE_TCP__" not in source
    assert "@tcp_rx" not in source
    assert source.index("@rx_time[(uint64)0] = (uint64)0") < source.index("@rx_time[$m]")
    assert max(len(args) for args in printf_arguments(source)) == 7
    # Map keys contain commas, but are still a single printf argument.
    validate_printfs('printf("%llu %llu\\n", @v[tid, $i], (uint64)(1 + 2));')
    for bad in (
        'printf("%u %u %u %u %u %u %u\\n", 1, 2, 3, 4, 5, 6, 7);',
        'printf("%u %u\\n", 1);',
        'printf("' + 'a' * 64 + '");',
    ):
        try:
            validate_printfs(bad)
        except RuntimeError:
            pass
        else:
            raise AssertionError("Invalid printf was not rejected: " + bad)
    assert source.count("unroll(4)") == 3 and source.count("unroll(8)") == 3
    for burst in (8, 16, 32, 64):
        rendered = generate(dummy, burst=burst)
        bounds = [int(value) for value in re.findall(r"unroll\((\d+)\)", rendered)]
        assert len(bounds) == 6 and max(bounds) <= 20
        assert all(bounds[i] * bounds[i + 1] == burst for i in (0, 2, 4))
        assert rendered.count("{") == rendered.count("}")
    nodriver = generate(dummy, driver=False)
    assert "vmxnet3_recv_pkts" not in nodriver
    assert "@rx_time[(uint64)0] = (uint64)0" in nodriver
    assert nodriver.index("@rx_time[(uint64)0] = (uint64)0") < nodriver.index("@rx_time[$m]")
    # Out-of-order emission and recycled object pointers must follow timestamp refs.
    rows = [
        "E 1000 1 -1 100 0 10 30 24\n",
        "E 6000 4 11 200 3000 10 30 0\n",
        "E 2000 2 -1 100 1000 10 30 24\n",
        "E 3000 3 11 200 2000 10 30 0\n",
        "E 8000 5 11 500 6000 10 30 0\n",
        "E 9000 6 11 88 0 0 5 0\n",
        "E 12000 7 11 88 9000 0 5 0\n",
        "E 11000 8 11 200 9000 100 5 24\n",
        "E 13000 9 11 100 11000 100 5 24\n",
        "E 15000 12 11 100 13000 100 5 24\n",
        "E 17000 10 11 100 15000 100 5 24\n",
        "E 19000 1 -1 100 0 40 30 24\n",
        "T 20000\n",
    ]
    events, end, warnings = parse_log(rows)
    total, matched, times, used, gaps = analyze(events)
    assert warnings == [] and end == 20000
    assert all(matched[stage] == 1 for stage in (2, 3, 4, 5, 7, 8, 9, 10, 12))
    assert times[4][0][0] == 3000 and times[8][0][0] == 2000
    assert gaps[0][0] == 1000
    assert any(event.ts == 1000 for event in used[1])
    assert all(event.ts != 19000 for event in used[1])
    compact_rows = []
    for row in rows:
        fields = row.split()
        if fields[0] == "E" and int(fields[2]) in (8, 9, 10, 11, 12):
            packed = (int(fields[6]) << 8) | int(fields[8])
            row = "P %s %s %s %s %s %d %s\n" % (*fields[1:6], packed, fields[7])
        compact_rows.append(row)
    mixed, mixed_end, mixed_warnings = parse_log(compact_rows)
    assert (mixed, mixed_end, mixed_warnings) == (events, end, [])
    assert analyze(mixed)[1] == matched
    maximum = (0xffffffff << 8) | 255
    extremes, _, _ = parse_log(["P 1 11 -1 2 3 %d -1\n" % maximum])
    assert extremes == [Event(1, 11, -1, 2, 3, 0xffffffff, -1, 255)]
    for malformed in ("P 1 2\n", "P 1 8 1 2 3 -1 0\n", "P 1 8 1 2 3 %d 0\n" % (1 << 40)):
        assert parse_log([malformed])[2]
    duplicate = events + [Event(1000, 1, -1, 999, 0, 20, 30, 24)]
    assert analyze(sorted(duplicate))[1][2] == 1  # object identity disambiguates
    _, _, warnings = parse_log(["Lost 123 events\n"])
    assert warnings
    print("PASS: map declaration order/printf argument limits/format lengths/burst expansion")
    print("PASS: mixed E/P logs/sequence+flags boundaries/edge pairing/object reuse/loss detection")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pid", nargs="?", type=int, help="PID of DPDK Redis")
    parser.add_argument("--seconds", type=int, default=10, help="trace seconds after READY; 0 waits for Ctrl+C")
    parser.add_argument("--burst", type=int, choices=(8, 16, 32, 64), default=32)
    parser.add_argument("--port", type=int, default=6379)
    parser.add_argument("--output", default="/tmp/tcp-path.log")
    parser.add_argument("--report", metavar="LOG")
    parser.add_argument("--path", type=int, metavar="EVENT_TS", help="with --report, print one linked packet/fragment path")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--render-dummy", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--no-driver", action="store_true", help="omit hot PMD probes; RX/TX edge timing unavailable")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    if args.render_dummy:
        dummy = {key: i * 8 for i, key in enumerate(FIELDS)}
        dummy.update(PID=123, STACK="/tmp/libustack.so", EAL="/tmp/eal.so",
                     PTHREAD="/tmp/pthread.so", PMD="/tmp/vmxnet3.so", PORT=6379)
        sys.stdout.write(generate(dummy, seconds=args.seconds, burst=args.burst))
        return
    if args.report:
        report(args.report, args.path)
        return
    if args.pid is None or args.pid <= 0 or args.seconds < 0 or not 1 <= args.port <= 65535:
        parser.error("Specify the current DPDK Redis PID and nonnegative --seconds")
    if sys.platform != "linux" or os.geteuid() != 0:
        raise RuntimeError("Run tracing as root on the Linux machine running DPDK Redis")
    for dependency in ("gdb", "bpftrace", "nm"):
        if not shutil.which(dependency):
            raise RuntimeError("Missing executable: " + dependency)
    paths = mapped_files(args.pid)
    stack = choose(paths, r"^libustack\.so(?:\..*)?$", "libustack")
    eal = choose(paths, r"^librte_eal\.so(?:\..*)?$", "DPDK EAL")
    pthread_paths = [path for path in paths if re.search(r"^libpthread[-.]", os.path.basename(path))]
    pthread = choose(pthread_paths or paths, r"^libpthread[-.]|^libc[-.]", "pthread/libc")
    pmd = ""
    if not args.no_driver:
        pmd = choose(paths, r"^librte_pmd_vmxnet3.*\.so(?:\..*)?$", "vmxnet3 PMD")
    required = {"ps_tcp_process", "ps_tcp_send_recv_buffer", "ps_recv", "ps_send",
                "ps_get_hostinfo_from_fd", "ps_send_tcp", "ps_close", "epoll_event_cb", "ps_epoll_wait"}
    names = symbols(stack)
    if required - names:
        raise RuntimeError("Exact function symbols missing (possibly inlined/renamed): %s" % sorted(required - names))
    copies = [name for name in ("ps_tcp_fragment_cut", "t_ps_tcp_copy_fragment") if name in names]
    for lib, required_names in ((pthread, {"pthread_mutex_lock", "pthread_mutex_unlock"}),
                                (eal, {"rte_malloc", "rte_free"})):
        missing = required_names - symbols(lib)
        if missing:
            raise RuntimeError("Missing symbols in %s: %s" % (lib, sorted(missing)))
    if pmd and {"vmxnet3_recv_pkts", "vmxnet3_xmit_pkts"} - symbols(pmd):
        raise RuntimeError("Exact vmxnet3 PMD symbols missing")
    values = offsets(args.pid)
    values.update(PID=args.pid, STACK=stack, EAL=eal, PTHREAD=pthread, PMD=pmd, PORT=args.port)
    source = generate(values, args.seconds, args.burst, copies, driver=not args.no_driver)
    env = dict(os.environ)
    env.setdefault("BPFTRACE_MAP_KEYS_MAX", "16384")
    print("bpftrace version: " + subprocess.check_output(["bpftrace", "--version"], text=True).strip())
    print("Pre-compiling with the installed bpftrace...", flush=True)
    dry = subprocess.run(["bpftrace", "-d", "-e", source], text=True, env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if dry.returncode:
        raise RuntimeError("bpftrace compile failed; Redis was detached from GDB:\n" + dry.stdout)
    descriptor, raw_path = tempfile.mkstemp(prefix="tcp-path-%d-" % args.pid, suffix=".bt")
    with os.fdopen(descriptor, "w", encoding="ascii", newline="\n") as handle:
        handle.write(source)
    output = os.path.abspath(args.output)
    if os.path.exists(output):
        raise RuntimeError("Output already exists; choose a new --output filename: " + output)
    print("Generated bpftrace: " + raw_path)
    print("Trace log: " + output)
    print("Full PMD probes instrument empty RX polls too; these measurements are diagnostic, not benchmark scores.")
    print("Wait for READY, then start the original benchmark in another terminal.", flush=True)
    process = subprocess.Popen(["bpftrace", "-B", "line", raw_path], text=True, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=1)
    try:
        with open(output, "x", encoding="utf-8") as handle:
            handle.write("MODE %s burst=%d port=%d\n" %
                         ("no-driver" if args.no_driver else "full", args.burst, args.port))
            try:
                for line in process.stdout:
                    handle.write(line)
                    if line.startswith("READY") or re.search(r"ERROR|Assertion|Attaching|lost", line, re.I):
                        print(line, end="", flush=True)
            except KeyboardInterrupt:
                # Ctrl+C reaches the foreground bpftrace child as well.
                process.wait(timeout=15)
        code = process.wait()
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=15)
    if code not in (0, 130, -2):
        raise RuntimeError("bpftrace exited with %d; see %s" % (code, output))
    print("\nTrace finished. Report command:")
    print("python3 %s --report %s" % (os.path.abspath(__file__), output))


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        print("ERROR: " + str(error), file=sys.stderr)
        sys.exit(1)

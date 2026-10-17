#!/usr/bin/env bash
# Read-only TCP recv_buffer tracing. Requires bash, gdb and bpftrace on Linux.
# Usage: sudo bash trace_tcp_recv_buffer.sh [REDIS_PID [LIBUSTACK_PATH]]
# Start before the first benchmark; keep it running across both benchmark runs.
set -euo pipefail

parse_output() {
    awk '
    /^RB_TIME / { stamp = $2; next }
    /^@(enq|deq|queued|peak|calls|bytes|negative|closed|capacity)\[/ {
        line = $0;
        name = line;
        sub(/^@/, "", name);
        sub(/\[.*/, "", name);
        key = line;
        sub(/^[^[]*\[/, "", key);
        sub(/\].*/, "", key);
        gsub(/ /, "", key);
        value = line;
        sub(/^.*\]:[ ]*/, "", value);
        seen[key] = 1;
        data[name, key] = value + 0;
        next;
    }
    /^RB_DONE/ {
        printf "\nTime %.3fs  (fd,session; rates are ring elements/s)\n", stamp / 1000000000;
        printf "%-14s %10s %10s %8s %8s %8s %10s %12s %9s %s\n", "fd,session", "IN/s", "OUT/s", "QUEUED", "PEAK", "CAPACITY", "READ/s", "READ_B/s", "NEG/s", "STATE";
        for (key in seen) {
            first = !(key in previous_stamp);
            elapsed = (stamp - previous_stamp[key]) / 1000000000;
            if (elapsed <= 0) continue;
            # Counters originate from uint32 ring indexes; handle wrap.
            incoming = data["enq", key] - previous["enq", key];
            outgoing = data["deq", key] - previous["deq", key];
            if (incoming < 0) incoming += 4294967296;
            if (outgoing < 0) outgoing += 4294967296;
            reads = data["calls", key] - previous["calls", key];
            bytes = data["bytes", key] - previous["bytes", key];
            negative = data["negative", key] - previous["negative", key];
            if (!finished[key]) {
                state = data["closed", key] ? "CLOSED" : "OPEN";
                queued = data["queued", key];
                if (!data["capacity", key]) { state = "NO_RING"; queued = -1; }
                if (first) {
                    printf "%-14s %10s %10s %8.0f %8.0f %8.0f %10s %12s %9s %s(BASELINE)\n", key, "-", "-", queued, data["peak", key], data["capacity", key], "-", "-", "-", state;
                } else {
                    printf "%-14s %10.1f %10.1f %8.0f %8.0f %8.0f %10.1f %12.1f %9.1f %s\n", key, incoming / elapsed, outgoing / elapsed, queued, data["peak", key], data["capacity", key], reads / elapsed, bytes / elapsed, negative / elapsed, state;
                }
            }
            if (data["closed", key]) finished[key] = 1;
            previous_stamp[key] = stamp;
            previous["enq", key] = data["enq", key];
            previous["deq", key] = data["deq", key];
            previous["calls", key] = data["calls", key];
            previous["bytes", key] = data["bytes", key];
            previous["negative", key] = data["negative", key];
        }
        fflush();
        next;
    }
    { print; fflush(); }
    '
}

render_program() {
    local trace_pid=$1 trace_library=$2 fd_offset=$3 ring_offset=$4
    local prod_offset=$5 cons_offset=$6 capacity_offset=$7
    local snapshot program
    # The same sampler runs at the producer return and receiver entry/return.
    # Initialize the producer baseline BEFORE the first traced enqueue.
    snapshot=$(cat <<'BPF'
        $p = *(uint32 *)($ring + __PROD_OFFSET__);
        $c = *(uint32 *)($ring + __CONS_OFFSET__);
        $capacity = *(uint32 *)($ring + __CAPACITY_OFFSET__);
        if ($capacity > 0 && $capacity <= 16777216) {
            @capacity[$fd, $generation] = $capacity;
            // v0.9.4 emits i1 for !map, but its if statement expects i64.
            if (@initialized[$fd, $generation] == 0) {
                @base_p[$fd, $generation] = $p;
                @base_c[$fd, $generation] = $c;
                @initialized[$fd, $generation] = 1;
            }
            // max() prevents an older cross-CPU sample overwriting a newer one.
            @enq[$fd, $generation] = max((uint32)($p - @base_p[$fd, $generation]));
            @deq[$fd, $generation] = max((uint32)($c - @base_c[$fd, $generation]));
            $q = (uint32)($p - $c);
            if ($q <= $capacity) {
                @queued[$fd, $generation] = $q;
                @peak[$fd, $generation] = max($q);
            }
        } else {
            if (@bad_ring[$fd, $generation] == 0) {
                printf("BAD_RING fd=%lld ring=%llx cap=%u\n", $fd, $ring, $capacity);
                @bad_ring[$fd, $generation] = 1;
            }
        }
BPF
    )
    program=$(cat <<'BPF'
BEGIN {
    @start_ns = nsecs;
    printf("READY: start benchmark; keep tracing across reruns\n");
}

uprobe:__LIBRARY__:ps_tcp_send_recv_buffer
/pid == (uint32)__PID__/
{
    $block = (uint64)arg0;
    $fd = (int64)*(int32 *)($block + __FD_OFFSET__);
    $ring = *(uint64 *)($block + __RING_OFFSET__);
    if ($fd >= 0 && $ring != 0) {
        $generation = @generation[$fd];
        @rings[$fd, $generation] = $ring;
        @rx_fd[tid] = $fd;
        @rx_generation[tid] = $generation;
        @rx_active[tid] = 1;
        __SNAPSHOT__
    }
}

uretprobe:__LIBRARY__:ps_tcp_send_recv_buffer
/pid == (uint32)__PID__ && @rx_active[tid]/
{
    $fd = @rx_fd[tid];
    $generation = @rx_generation[tid];
    $ring = @rings[$fd, $generation];
    __SNAPSHOT__
    delete(@rx_fd[tid]);
    delete(@rx_generation[tid]);
    delete(@rx_active[tid]);
}

uprobe:__LIBRARY__:ps_recv
/pid == (uint32)__PID__/
{
    $fd = (int64)arg0;
    $generation = @generation[$fd];
    @read_fd[tid] = $fd;
    @read_generation[tid] = $generation;
    @read_active[tid] = 1;
    @calls[$fd, $generation] = count();
    $ring = @rings[$fd, $generation];
    if ($ring != 0) {
        __SNAPSHOT__
    }
}

// Discover the ring even when data arrived before accept assigned its fd.
uretprobe:__LIBRARY__:ps_get_hostinfo_from_fd
/pid == (uint32)__PID__ && @read_active[tid] && retval != 0/
{
    $fd = @read_fd[tid];
    $generation = @read_generation[tid];
    if (@rings[$fd, $generation] == 0) {
        $block = (uint64)retval;
        $ring = *(uint64 *)($block + __RING_OFFSET__);
        if ($ring != 0) {
            @rings[$fd, $generation] = $ring;
            __SNAPSHOT__
        }
    }
}

uretprobe:__LIBRARY__:ps_recv
/pid == (uint32)__PID__ && @read_active[tid]/
{
    $fd = @read_fd[tid];
    $generation = @read_generation[tid];
    $result = (int64)retval;
    if ($result > 0) { @bytes[$fd, $generation] = sum($result); }
    if ($result < 0) { @negative[$fd, $generation] = count(); }
    $ring = @rings[$fd, $generation];
    if ($ring != 0) {
        __SNAPSHOT__
    }
    delete(@read_fd[tid]);
    delete(@read_generation[tid]);
    delete(@read_active[tid]);
}

uprobe:__LIBRARY__:ps_close
/pid == (uint32)__PID__/
{
    $fd = (int64)arg0;
    $generation = @generation[$fd];
    if (@initialized[$fd, $generation]) {
        @closed[$fd, $generation] = 1;
    }
    @generation[$fd] = $generation + 1;
}

interval:s:1 {
    printf("RB_TIME %llu\n", (uint64)(nsecs - @start_ns));
    print(@enq); print(@deq); print(@queued); print(@peak);
    print(@calls); print(@bytes); print(@negative); print(@closed); print(@capacity);
    printf("RB_DONE\n");
}

END {
    clear(@start_ns); clear(@base_p); clear(@base_c);
    clear(@initialized); clear(@rings); clear(@generation); clear(@bad_ring);
    clear(@rx_fd); clear(@rx_generation); clear(@rx_active);
    clear(@read_fd); clear(@read_generation); clear(@read_active);
    clear(@enq); clear(@deq); clear(@queued); clear(@peak);
    clear(@calls); clear(@bytes); clear(@negative); clear(@closed); clear(@capacity);
}
BPF
    )
    program=${program//__SNAPSHOT__/$snapshot}
    program=${program//__LIBRARY__/$trace_library}
    program=${program//__PID__/$trace_pid}
    program=${program//__FD_OFFSET__/$fd_offset}
    program=${program//__RING_OFFSET__/$ring_offset}
    program=${program//__PROD_OFFSET__/$prod_offset}
    program=${program//__CONS_OFFSET__/$cons_offset}
    program=${program//__CAPACITY_OFFSET__/$capacity_offset}
    printf '%s\n' "$program"
}

# These modes allow offline parser and shell validation without attaching.
if [[ ${1:-} == --parse ]]; then parse_output; exit; fi
if [[ ${1:-} == --render ]]; then shift; render_program "$@"; exit; fi

if (( EUID != 0 )); then
    printf 'Run with sudo bash %s [PID [LIBUSTACK_PATH]]\n' "$0" >&2
    exit 1
fi
for dependency in gdb bpftrace awk; do
    command -v "$dependency" >/dev/null || { printf 'Missing: %s\n' "$dependency" >&2; exit 1; }
done

trace_pid=${1:-}
if [[ -z $trace_pid ]]; then
    mapfile -t redis_pids < <(pgrep -x redis-server || true)
    if (( ${#redis_pids[@]} != 1 )); then
        printf 'Specify one PID. Current redis-server processes:\n' >&2
        pgrep -a -x redis-server >&2 || true
        exit 1
    fi
    trace_pid=${redis_pids[0]}
fi
if [[ ! $trace_pid =~ ^[1-9][0-9]*$ || ! -r /proc/$trace_pid/maps ]]; then
    printf 'Invalid or unavailable PID: %s\n' "$trace_pid" >&2
    exit 1
fi
trace_library=${2:-}
if [[ -z $trace_library ]]; then
    trace_library=$(awk '$NF ~ /\/libustack\.so$/ {print $NF; exit}' "/proc/$trace_pid/maps")
fi
if [[ ! -r $trace_library || $trace_library == *[[:space:]:]* ]]; then
    printf 'Pass the loaded libustack.so path as argument 2. Found: %s\n' "$trace_library" >&2
    exit 1
fi

printf 'PID=%s LIB=%s\nReading field offsets from the running process (brief GDB stop)...\n' "$trace_pid" "$trace_library" >&2
offset_output=$(gdb -q -nx -batch -p "$trace_pid" \
    -ex 'set pagination off' \
    -ex 'printf "RB_OFFSETS %lu %lu %lu %lu %lu %lu\n", (unsigned long)&((t_ps_tcp_ctl_block *)0)->fd, (unsigned long)&((t_ps_tcp_ctl_block *)0)->recv_buffer, (unsigned long)&((struct rte_ring *)0)->prod.tail, (unsigned long)&((struct rte_ring *)0)->cons.tail, (unsigned long)&((struct rte_ring *)0)->capacity, (unsigned long)sizeof(void *)' \
    -ex detach) || {
        printf '%s\nCannot read running-build types; tracing was not started.\n' "$offset_output" >&2
        exit 1
    }
offset_line=$(printf '%s\n' "$offset_output" | awk '/^RB_OFFSETS / {print; exit}')
if [[ ! $offset_line =~ ^RB_OFFSETS\ [0-9]+\ [0-9]+\ [0-9]+\ [0-9]+\ [0-9]+\ 8$ ]]; then
    printf '%s\nExpected five offsets and a 64-bit pointer. Tracing was not started.\n' "$offset_output" >&2
    exit 1
fi
read -r _ fd_offset ring_offset prod_offset cons_offset capacity_offset _ <<< "$offset_line"
printf 'Offsets: fd=%s recv_buffer=%s prod.tail=%s cons.tail=%s capacity=%s\n' \
    "$fd_offset" "$ring_offset" "$prod_offset" "$cons_offset" "$capacity_offset" >&2
program=$(render_program "$trace_pid" "$trace_library" "$fd_offset" "$ring_offset" "$prod_offset" "$cons_offset" "$capacity_offset")

# Compile against the installed bpftrace BEFORE the user starts the benchmark.
printf 'Checking installed bpftrace compatibility...\n' >&2
if ! compile_output=$(bpftrace -d -e "$program" 2>&1); then
    printf '%s\n' "$compile_output" >&2
    exit 1
fi
printf 'Compatibility check passed; attaching probes.\n' >&2
bpftrace -e "$program" | parse_output

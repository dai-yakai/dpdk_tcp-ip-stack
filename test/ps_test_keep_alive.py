#!/usr/bin/env python3
"""Industrial-style TCP keepalive robustness tests for the custom DPDK stack.

Run with raw packet privileges. Use a client IP that is NOT configured on the
host OS, otherwise the kernel may send RST packets and disturb the test.

Scenarios:
  ack       Respond to keepalive probes and verify idle spacing.
  noack     Ignore keepalive probes and verify interval retry spacing.
  reset     Send data before idle timeout and verify the first probe is delayed.
  all       Run ack, reset, then noack.
"""

import argparse
import random
import statistics
import threading
import time

from scapy.all import (
    ARP,
    IP,
    TCP,
    Ether,
    conf,
    get_if_hwaddr,
    get_if_list,
    sendp,
    sniff,
)


def now_s():
    return time.monotonic()


class KeepaliveRobustClient:
    def __init__(self, args, scenario):
        self.args = args
        self.scenario = scenario
        self.iface = args.iface
        self.server_ip = args.server_ip
        self.client_ip = args.client_ip
        self.server_mac = args.server_mac
        self.client_mac = args.client_mac or get_if_hwaddr(args.iface)
        self.port = args.port
        self.payload = args.payload.encode()

        self.client_port = random.randint(args.client_port_min, args.client_port_max)
        self.client_isn = random.getrandbits(32)
        self.client_next = (self.client_isn + 1) & 0xFFFFFFFF
        self.server_next = None

        self.established = False
        self.echo_seen = False
        self.closed = False
        self.done = False
        self.failed = None

        self.handshake_time = None
        self.echo_ack_time = None
        self.last_real_activity_time = None
        self.keepalive_times = []
        self.keepalive_acks_sent = 0
        self.unexpected_packets = []
        self.reset_payload_sent = False
        self.reset_payload_time = None
        self.reset_timer = None

    def log(self, message):
        print(f"[{time.strftime('%H:%M:%S')}] [{self.scenario}] {message}", flush=True)

    def fail(self, message):
        if self.failed is None:
            self.failed = message
            self.log(f"FAIL: {message}")
        self.done = True

    @staticmethod
    def segment_end(tcp):
        length = len(bytes(tcp.payload))
        if tcp.flags.S:
            length += 1
        if tcp.flags.F:
            length += 1
        return (int(tcp.seq) + length) & 0xFFFFFFFF

    def send_tcp(self, flags, seq, ack=0, payload=b""):
        pkt = (
            Ether(src=self.client_mac, dst=self.server_mac)
            / IP(src=self.client_ip, dst=self.server_ip, ttl=64)
            / TCP(
                sport=self.client_port,
                dport=self.port,
                flags=flags,
                seq=seq,
                ack=ack,
                window=65535,
            )
            / payload
        )
        sendp(pkt, iface=self.iface, verbose=False)
        self.log(f"TX flags={flags} seq={seq} ack={ack} len={len(payload)}")

    def send_syn(self):
        self.send_tcp("S", self.client_isn)

    def send_payload(self, payload=None):
        data = self.payload if payload is None else payload
        self.send_tcp("PA", self.client_next, self.server_next, data)
        self.client_next = (self.client_next + len(data)) & 0xFFFFFFFF
        self.last_real_activity_time = now_s()

    def start_reset_timer(self):
        if self.scenario != "reset" or self.reset_timer is not None:
            return
        delay_s = self.args.reset_send_at_ms / 1000.0
        self.reset_timer = threading.Timer(delay_s, self.send_reset_payload)
        self.reset_timer.daemon = True
        self.reset_timer.start()

    def send_reset_payload(self):
        if self.done or self.failed or not self.established:
            return
        self.reset_payload_sent = True
        self.reset_payload_time = now_s()
        self.log("Sending reset payload before idle timeout")
        self.send_payload(b"reset-idle")

    def handle_arp(self, pkt):
        if ARP not in pkt:
            return False
        arp = pkt[ARP]
        if arp.op != 1 or arp.pdst != self.client_ip:
            return True

        reply = (
            Ether(src=self.client_mac, dst=pkt[Ether].src)
            / ARP(
                op=2,
                hwsrc=self.client_mac,
                psrc=self.client_ip,
                hwdst=arp.hwsrc,
                pdst=arp.psrc,
            )
        )
        sendp(reply, iface=self.iface, verbose=False)
        self.log(f"ARP reply: {self.client_ip} is-at {self.client_mac}")
        return True

    def handle_syn_ack(self, tcp):
        self.server_next = self.segment_end(tcp)
        self.send_tcp("A", self.client_next, self.server_next)
        self.established = True
        self.handshake_time = now_s()
        self.last_real_activity_time = self.handshake_time
        self.log("Handshake established")
        self.send_payload()
        self.start_reset_timer()

    def handle_data(self, tcp):
        data = bytes(tcp.payload)
        end = self.segment_end(tcp)
        self.server_next = end
        self.send_tcp("A", self.client_next, self.server_next)
        self.last_real_activity_time = now_s()
        self.log(f"RX data len={len(data)} seq={int(tcp.seq)}")

        if data == self.payload and not self.echo_seen:
            self.echo_seen = True
            self.echo_ack_time = now_s()
            self.log("Echo verified")
        elif data != self.payload:
            self.unexpected_packets.append(("data", data))

    def is_keepalive_probe(self, tcp):
        if self.server_next is None:
            return False
        if len(bytes(tcp.payload)) != 0:
            return False
        if not tcp.flags.A or tcp.flags.S or tcp.flags.F or tcp.flags.R:
            return False
        expected_seq = (self.server_next - 1) & 0xFFFFFFFF
        return int(tcp.seq) == expected_seq and int(tcp.ack) == self.client_next

    def handle_keepalive(self, tcp):
        t = now_s()
        self.keepalive_times.append(t)
        index = len(self.keepalive_times)
        self.log(
            f"RX keepalive #{index} seq={int(tcp.seq)} ack={int(tcp.ack)} "
            f"t={t:.3f}"
        )

        if self.scenario in ("ack", "reset"):
            self.send_tcp("A", self.client_next, self.server_next)
            self.keepalive_acks_sent += 1

        self.check_progress()

    def handle_tcp(self, pkt):
        if IP not in pkt or TCP not in pkt or Ether not in pkt:
            return
        ip = pkt[IP]
        tcp = pkt[TCP]
        if ip.src != self.server_ip or ip.dst != self.client_ip:
            return
        if int(tcp.sport) != self.port or int(tcp.dport) != self.client_port:
            return

        if tcp.flags.R:
            self.closed = True
            self.log("RX RST")
            self.check_progress()
            return

        if not self.established:
            if tcp.flags.S and tcp.flags.A:
                self.log(f"RX SYN|ACK seq={int(tcp.seq)} ack={int(tcp.ack)}")
                self.handle_syn_ack(tcp)
            return

        if len(bytes(tcp.payload)) > 0:
            self.handle_data(tcp)
            return

        if self.is_keepalive_probe(tcp):
            self.handle_keepalive(tcp)
            return

        self.log(
            f"RX control flags={tcp.sprintf('%TCP.flags%')} "
            f"seq={int(tcp.seq)} ack={int(tcp.ack)}"
        )

    def handle_packet(self, pkt):
        if self.handle_arp(pkt):
            return
        self.handle_tcp(pkt)

    def check_timing(self):
        idle_s = self.args.idle_ms / 1000.0
        interval_s = self.args.interval_ms / 1000.0
        tol_s = self.args.tolerance_ms / 1000.0

        if not self.keepalive_times:
            return None

        baseline = self.echo_ack_time or self.last_real_activity_time or self.handshake_time
        if self.scenario == "reset" and self.reset_payload_time is not None:
            baseline = self.reset_payload_time

        first_gap = self.keepalive_times[0] - baseline
        if abs(first_gap - idle_s) > tol_s:
            return (
                f"first keepalive gap {first_gap:.3f}s outside expected "
                f"{idle_s:.3f}s +/- {tol_s:.3f}s"
            )

        if self.scenario == "noack" and len(self.keepalive_times) >= 2:
            gaps = [
                self.keepalive_times[i] - self.keepalive_times[i - 1]
                for i in range(1, len(self.keepalive_times))
            ]
            bad = [gap for gap in gaps if abs(gap - interval_s) > tol_s]
            if bad:
                return (
                    f"interval gaps outside expected {interval_s:.3f}s "
                    f"+/- {tol_s:.3f}s: {', '.join(f'{g:.3f}' for g in bad)}"
                )

        if self.scenario in ("ack", "reset") and len(self.keepalive_times) >= 2:
            gaps = [
                self.keepalive_times[i] - self.keepalive_times[i - 1]
                for i in range(1, len(self.keepalive_times))
            ]
            bad = [gap for gap in gaps if abs(gap - idle_s) > tol_s]
            if bad:
                return (
                    f"ACKed keepalive gaps outside idle {idle_s:.3f}s "
                    f"+/- {tol_s:.3f}s: {', '.join(f'{g:.3f}' for g in bad)}"
                )

        return None

    def check_progress(self):
        if self.failed:
            return

        if self.scenario == "ack" and not self.echo_seen:
            return

        if self.scenario == "reset" and not self.reset_payload_sent:
            return

        timing_error = self.check_timing()
        if timing_error:
            self.fail(timing_error)
            return

        if self.scenario == "ack":
            if len(self.keepalive_times) >= self.args.expect_probes:
                self.done = True
        elif self.scenario == "reset":
            if len(self.keepalive_times) >= 1:
                self.done = True
        elif self.scenario == "noack":
            if len(self.keepalive_times) >= self.args.max_probes:
                self.done = True

    def stop_filter(self, _pkt):
        return self.done or now_s() >= self.deadline

    def run(self):
        idle_s = self.args.idle_ms / 1000.0
        interval_s = self.args.interval_ms / 1000.0
        if self.scenario == "noack":
            timeout = idle_s + interval_s * (self.args.max_probes + 2)
        elif self.scenario == "ack":
            timeout = idle_s * (self.args.expect_probes + 1) + 5
        else:
            timeout = idle_s + self.args.reset_send_at_ms / 1000.0 + 8
        timeout = max(timeout, self.args.min_timeout)

        self.deadline = now_s() + timeout
        self.log(f"Client {self.client_ip}:{self.client_port} MAC={self.client_mac}")
        self.log(f"Server {self.server_ip}:{self.port} MAC={self.server_mac}")
        self.log(
            f"idle={self.args.idle_ms}ms interval={self.args.interval_ms}ms "
            f"tolerance={self.args.tolerance_ms}ms timeout={timeout:.1f}s"
        )

        self.send_syn()
        sniff(
            iface=self.iface,
            store=False,
            prn=self.handle_packet,
            stop_filter=self.stop_filter,
            filter=f"arp or (tcp and host {self.server_ip})",
        )

        if not self.established:
            raise AssertionError("handshake was not established")
        if self.scenario == "ack" and not self.echo_seen:
            raise AssertionError("echo payload was not received")
        if self.failed:
            raise AssertionError(self.failed)

        if self.scenario == "ack":
            if len(self.keepalive_times) < self.args.expect_probes:
                raise AssertionError(
                    f"expected {self.args.expect_probes} keepalives, "
                    f"observed {len(self.keepalive_times)}"
                )
        elif self.scenario == "reset":
            if not self.reset_payload_sent:
                raise AssertionError("reset payload was not sent")
            if len(self.keepalive_times) < 1:
                raise AssertionError("no keepalive observed after reset payload")
        elif self.scenario == "noack":
            if len(self.keepalive_times) < self.args.max_probes:
                raise AssertionError(
                    f"expected {self.args.max_probes} no-ACK probes, "
                    f"observed {len(self.keepalive_times)}"
                )

        self.print_summary()

    def print_summary(self):
        gaps = [
            self.keepalive_times[i] - self.keepalive_times[i - 1]
            for i in range(1, len(self.keepalive_times))
        ]
        if gaps:
            gap_text = (
                f"min_gap={min(gaps):.3f}s max_gap={max(gaps):.3f}s "
                f"avg_gap={statistics.mean(gaps):.3f}s"
            )
        else:
            gap_text = "single_probe"
        self.log(
            f"PASS probes={len(self.keepalive_times)} "
            f"acks_sent={self.keepalive_acks_sent} {gap_text}"
        )


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iface")
    parser.add_argument("--list-ifaces", action="store_true")
    parser.add_argument("--server-ip", default="192.168.137.225")
    parser.add_argument("--client-ip", default="192.168.137.1")
    parser.add_argument("--server-mac", required=False)
    parser.add_argument("--client-mac")
    parser.add_argument("--port", type=int, default=8888)
    parser.add_argument("--payload", default="keepalive-robust")
    parser.add_argument("--scenario", choices=("ack", "noack", "reset", "all"), default="all")
    parser.add_argument("--idle-ms", type=int, default=10000)
    parser.add_argument("--interval-ms", type=int, default=5000)
    parser.add_argument("--max-probes", type=int, default=12)
    parser.add_argument("--expect-probes", type=int, default=2)
    parser.add_argument("--tolerance-ms", type=int, default=1200)
    parser.add_argument("--reset-send-at-ms", type=int, default=5000)
    parser.add_argument("--min-timeout", type=float, default=20.0)
    parser.add_argument("--client-port-min", type=int, default=20000)
    parser.add_argument("--client-port-max", type=int, default=60000)
    return parser.parse_args()


def main():
    args = parse_args()
    if args.list_ifaces:
        for iface in get_if_list():
            print(iface)
        return
    if not args.iface:
        raise SystemExit("--iface is required, or use --list-ifaces")
    if not args.server_mac:
        raise SystemExit("--server-mac is required")

    conf.verb = 0
    scenarios = ["ack", "reset", "noack"] if args.scenario == "all" else [args.scenario]
    failures = []

    for scenario in scenarios:
        try:
            client = KeepaliveRobustClient(args, scenario)
            client.run()
        except Exception as exc:
            failures.append((scenario, str(exc)))
            print(f"[{time.strftime('%H:%M:%S')}] [{scenario}] FAIL {exc}", flush=True)

        if scenario != scenarios[-1]:
            time.sleep(1.0)

    if failures:
        raise SystemExit(
            "FAILED: "
            + "; ".join(f"{scenario}: {reason}" for scenario, reason in failures)
        )

    print(f"[{time.strftime('%H:%M:%S')}] ALL REQUESTED KEEPALIVE TESTS PASSED")


if __name__ == "__main__":
    main()

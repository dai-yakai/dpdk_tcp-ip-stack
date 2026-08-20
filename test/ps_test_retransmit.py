#!/usr/bin/env python3
"""TCP retransmission robustness tests for the custom DPDK TCP stack.

Run with raw packet privileges. Use a client IP that is not configured on the
host OS, otherwise the Windows/Linux kernel may send RST packets.

Scenarios:
  synack      Send SYN and do not complete the handshake; expect SYN|ACK retry.
  data        Complete handshake, send payload, do not ACK server data; expect data retry.
  stop        Drop the first server data ACK, then ACK a retransmission; expect retry stops.
  all         Run synack, data, and stop.
"""

import argparse
import random
import statistics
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


class RetransmitTestClient:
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
        self.payload_sent = False
        self.done = False
        self.failed = None

        self.synack_times = []
        self.data_times = []
        self.data_seq = None
        self.data_end = None
        self.last_data_bytes = None
        self.ack_after_retransmit_sent = False
        self.post_ack_data_count = 0
        self.ack_sent_time = None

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

    def send_payload(self):
        self.send_tcp("PA", self.client_next, self.server_next, self.payload)
        self.client_next = (self.client_next + len(self.payload)) & 0xFFFFFFFF
        self.payload_sent = True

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
        t = now_s()
        self.synack_times.append(t)
        self.log(f"RX SYN|ACK #{len(self.synack_times)} seq={int(tcp.seq)} ack={int(tcp.ack)}")

        if self.scenario == "synack":
            self.check_progress()
            return

        if not self.established:
            self.server_next = self.segment_end(tcp)
            self.send_tcp("A", self.client_next, self.server_next)
            self.established = True
            self.log("Handshake established")
            self.send_payload()

    def handle_data(self, tcp):
        data = bytes(tcp.payload)
        if not data:
            return

        t = now_s()
        seq = int(tcp.seq)
        end = self.segment_end(tcp)
        self.log(f"RX data #{len(self.data_times) + 1} seq={seq} end={end} len={len(data)}")

        if self.data_seq is None:
            self.data_seq = seq
            self.data_end = end
            self.last_data_bytes = data
        else:
            if seq != self.data_seq or end != self.data_end or data != self.last_data_bytes:
                self.fail("retransmitted data does not match the original segment")
                return

        self.data_times.append(t)

        if self.scenario == "data":
            self.check_progress()
            return

        if self.scenario == "stop" and len(self.data_times) >= 2 and not self.ack_after_retransmit_sent:
            self.server_next = end
            self.send_tcp("A", self.client_next, self.server_next)
            self.ack_after_retransmit_sent = True
            self.ack_sent_time = now_s()
            self.log("ACKed retransmitted data; watching for unwanted retries")
            return

        if self.scenario == "stop" and self.ack_after_retransmit_sent:
            self.post_ack_data_count += 1
            self.fail("received data retransmission after ACK")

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
            self.log("RX RST")
            return

        if tcp.flags.S and tcp.flags.A:
            self.handle_syn_ack(tcp)
            return

        if len(bytes(tcp.payload)) > 0:
            self.handle_data(tcp)
            return

        self.log(
            f"RX control flags={tcp.sprintf('%TCP.flags%')} "
            f"seq={int(tcp.seq)} ack={int(tcp.ack)}"
        )

    def handle_packet(self, pkt):
        if self.handle_arp(pkt):
            return
        self.handle_tcp(pkt)

    def check_rto_gaps(self, times, label):
        if len(times) < 2:
            return None

        gaps = [times[i] - times[i - 1] for i in range(1, len(times))]
        expected = self.args.rto_ms / 1000.0
        tol = self.args.tolerance_ms / 1000.0

        if self.args.expect_backoff:
            expected_values = [expected * (2 ** i) for i in range(len(gaps))]
        else:
            expected_values = [expected for _ in gaps]

        bad = []
        for gap, exp in zip(gaps, expected_values):
            if abs(gap - exp) > tol:
                bad.append((gap, exp))

        if bad:
            return (
                f"{label} retransmit gaps invalid: "
                + ", ".join(f"gap={gap:.3f}s expected={exp:.3f}s" for gap, exp in bad)
            )
        return None

    def check_progress(self):
        if self.failed:
            return

        if self.scenario == "synack":
            err = self.check_rto_gaps(self.synack_times, "SYN|ACK")
            if err:
                self.fail(err)
            elif len(self.synack_times) >= self.args.expect_retransmits + 1:
                self.done = True
            return

        if self.scenario == "data":
            err = self.check_rto_gaps(self.data_times, "data")
            if err:
                self.fail(err)
            elif len(self.data_times) >= self.args.expect_retransmits + 1:
                self.done = True
            return

    def stop_filter(self, _pkt):
        if self.done:
            return True
        if self.scenario == "stop" and self.ack_after_retransmit_sent:
            if now_s() - self.ack_sent_time >= self.args.post_ack_quiet_ms / 1000.0:
                self.done = True
                return True
        return now_s() >= self.deadline

    def run(self):
        base = self.args.rto_ms / 1000.0
        if self.args.expect_backoff:
            retry_wait = sum(base * (2 ** i) for i in range(self.args.expect_retransmits + 1))
        else:
            retry_wait = base * (self.args.expect_retransmits + 2)
        timeout = max(self.args.min_timeout, retry_wait + 8)
        if self.scenario == "stop":
            timeout += self.args.post_ack_quiet_ms / 1000.0

        self.deadline = now_s() + timeout
        self.log(f"Client {self.client_ip}:{self.client_port} MAC={self.client_mac}")
        self.log(f"Server {self.server_ip}:{self.port} MAC={self.server_mac}")
        self.log(
            f"rto={self.args.rto_ms}ms expected_retx={self.args.expect_retransmits} "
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

        if self.failed:
            raise AssertionError(self.failed)

        if self.scenario == "synack":
            if len(self.synack_times) < self.args.expect_retransmits + 1:
                raise AssertionError(
                    f"expected original SYN|ACK plus {self.args.expect_retransmits} "
                    f"retransmits, observed {len(self.synack_times)}"
                )
        elif self.scenario == "data":
            if not self.established:
                raise AssertionError("handshake was not established")
            if len(self.data_times) < self.args.expect_retransmits + 1:
                raise AssertionError(
                    f"expected original data plus {self.args.expect_retransmits} "
                    f"retransmits, observed {len(self.data_times)}"
                )
        elif self.scenario == "stop":
            if not self.established:
                raise AssertionError("handshake was not established")
            if not self.ack_after_retransmit_sent:
                raise AssertionError("did not receive a retransmission to ACK")
            if self.post_ack_data_count:
                raise AssertionError("server continued retransmitting after ACK")

        self.print_summary()

    def print_summary(self):
        series = self.synack_times if self.scenario == "synack" else self.data_times
        gaps = [series[i] - series[i - 1] for i in range(1, len(series))]
        if gaps:
            gap_text = (
                f"min_gap={min(gaps):.3f}s max_gap={max(gaps):.3f}s "
                f"avg_gap={statistics.mean(gaps):.3f}s"
            )
        else:
            gap_text = "single_segment"
        self.log(
            f"PASS synacks={len(self.synack_times)} data_segments={len(self.data_times)} "
            f"{gap_text}"
        )


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iface")
    parser.add_argument("--list-ifaces", action="store_true")
    parser.add_argument("--server-ip", default="192.168.137.225")
    parser.add_argument("--client-ip", default="192.168.137.100")
    parser.add_argument("--server-mac", required=False)
    parser.add_argument("--client-mac")
    parser.add_argument("--port", type=int, default=8888)
    parser.add_argument("--payload", default="retransmit-test")
    parser.add_argument("--scenario", choices=("synack", "data", "stop", "all"), default="all")
    parser.add_argument("--rto-ms", type=int, default=1000)
    parser.add_argument("--expect-retransmits", type=int, default=2)
    parser.add_argument("--expect-backoff", action="store_true")
    parser.add_argument("--tolerance-ms", type=int, default=500)
    parser.add_argument("--post-ack-quiet-ms", type=int, default=2500)
    parser.add_argument("--min-timeout", type=float, default=12.0)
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
    scenarios = ["synack", "data", "stop"] if args.scenario == "all" else [args.scenario]
    failures = []

    for scenario in scenarios:
        try:
            client = RetransmitTestClient(args, scenario)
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

    print(f"[{time.strftime('%H:%M:%S')}] ALL REQUESTED RETRANSMIT TESTS PASSED")


if __name__ == "__main__":
    main()

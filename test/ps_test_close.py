#!/usr/bin/env python3
"""Scapy peer for testing two TCP close paths in a custom DPDK stack.

Modes:
  direct:  FIN_WAIT_1 -> TIME_WAIT
  closing: FIN_WAIT_1 -> CLOSING -> TIME_WAIT

Run this script as Administrator on the Windows host with Npcap installed.
Use a test server IP that is NOT assigned to Windows, so the Windows TCP stack
does not send RST packets. The script answers ARP for that IP itself.
"""

import argparse
import random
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


class TcpClosePeer:
    def __init__(self, iface, server_ip, client_ip, port, mode, payload, delay):
        self.iface = iface
        self.server_ip = server_ip
        self.client_ip = client_ip
        self.port = port
        self.mode = mode
        self.payload = payload.encode()
        self.delay = delay
        self.server_mac = get_if_hwaddr(iface)

        self.client_mac = None
        self.client_port = None
        self.client_next = None
        self.server_isn = None
        self.server_next = None
        self.established = False
        self.payload_sent = False
        self.close_started = False

    def log(self, message):
        print(f"[{time.strftime('%H:%M:%S')}] {message}", flush=True)

    def send_tcp(self, flags, seq, ack):
        packet = (
            Ether(src=self.server_mac, dst=self.client_mac)
            / IP(src=self.server_ip, dst=self.client_ip, ttl=64)
            / TCP(
                sport=self.port,
                dport=self.client_port,
                flags=flags,
                seq=seq,
                ack=ack,
                window=65535,
            )
        )
        sendp(packet, iface=self.iface, verbose=False)
        self.log(f"TX flags={flags} seq={seq} ack={ack}")

    def handle_arp(self, packet):
        if ARP not in packet:
            return False
        arp = packet[ARP]
        if arp.op != 1 or arp.pdst != self.server_ip:
            return True

        reply = (
            Ether(src=self.server_mac, dst=packet[Ether].src)
            / ARP(
                op=2,
                hwsrc=self.server_mac,
                psrc=self.server_ip,
                hwdst=arp.hwsrc,
                pdst=arp.psrc,
            )
        )
        sendp(reply, iface=self.iface, verbose=False)
        self.log(f"ARP reply: {self.server_ip} is-at {self.server_mac}")
        return True

    @staticmethod
    def segment_end(tcp):
        length = len(bytes(tcp.payload))
        if tcp.flags.S:
            length += 1
        if tcp.flags.F:
            length += 1
        return (int(tcp.seq) + length) & 0xFFFFFFFF

    def reset_connection(self, packet):
        tcp = packet[TCP]
        self.client_mac = packet[Ether].src
        self.client_port = int(tcp.sport)
        self.client_next = self.segment_end(tcp)
        self.server_isn = random.getrandbits(32)
        self.server_next = (self.server_isn + 1) & 0xFFFFFFFF
        self.established = False
        self.payload_sent = False
        self.close_started = False

        self.log(
            f"RX SYN client_port={self.client_port} client_isn={int(tcp.seq)}"
        )
        self.send_tcp("SA", self.server_isn, self.client_next)

    def send_final_ack_for_client_fin(self, client_fin_end):
        self.send_tcp("A", self.server_next, client_fin_end)
        self.log("Expected client transition: CLOSING -> TIME_WAIT")

    def handle_client_fin(self, tcp):
        if self.close_started:
            return
        self.close_started = True

        fin_seq = int(tcp.seq)
        fin_end = self.segment_end(tcp)
        self.log(f"RX client FIN seq={fin_seq} end={fin_end} ack={int(tcp.ack)}")

        if self.mode == "direct":
            # This FIN|ACK acknowledges the client's FIN immediately.
            self.send_tcp("FA", self.server_next, fin_end)
            self.server_next = (self.server_next + 1) & 0xFFFFFFFF
            self.log("Expected client transition: FIN_WAIT1 -> TIME_WAIT")
        else:
            # Deliberately acknowledge only up to the byte before the FIN.
            # The FIN crosses without acknowledging the client's FIN.
            self.send_tcp("FA", self.server_next, fin_seq)
            self.server_next = (self.server_next + 1) & 0xFFFFFFFF
            self.log("Expected client transition: FIN_WAIT1 -> CLOSING")

            timer = threading.Timer(
                self.delay,
                self.send_final_ack_for_client_fin,
                args=(fin_end,),
            )
            timer.daemon = True
            timer.start()

    def handle_tcp(self, packet):
        if IP not in packet or TCP not in packet or Ether not in packet:
            return
        ip = packet[IP]
        tcp = packet[TCP]
        if ip.src != self.client_ip or ip.dst != self.server_ip:
            return
        if int(tcp.dport) != self.port:
            return

        if tcp.flags.S and not tcp.flags.A:
            self.reset_connection(packet)
            return

        if self.client_port is None or int(tcp.sport) != self.client_port:
            return

        if tcp.flags.R:
            self.log("RX RST; Windows kernel interference or client rejection")
            return

        if not self.established:
            expected_ack = self.server_next
            if tcp.flags.A and int(tcp.ack) == expected_ack:
                self.established = True
                self.log("Handshake established")
            return

        data_len = len(bytes(tcp.payload))
        if data_len:
            end = self.segment_end(tcp)
            if self.client_next is None or end > self.client_next:
                self.client_next = end
            self.log(
                f"RX data len={data_len} seq={int(tcp.seq)} ack={int(tcp.ack)}"
            )
            self.send_tcp("A", self.server_next, self.client_next)

            if not self.payload_sent:
                packet_out = (
                    Ether(src=self.server_mac, dst=self.client_mac)
                    / IP(src=self.server_ip, dst=self.client_ip, ttl=64)
                    / TCP(
                        sport=self.port,
                        dport=self.client_port,
                        flags="PA",
                        seq=self.server_next,
                        ack=self.client_next,
                        window=65535,
                    )
                    / self.payload
                )
                sendp(packet_out, iface=self.iface, verbose=False)
                self.log(
                    f"TX data len={len(self.payload)} seq={self.server_next} "
                    f"ack={self.client_next}"
                )
                self.server_next = (
                    self.server_next + len(self.payload)
                ) & 0xFFFFFFFF
                self.payload_sent = True

        if tcp.flags.F:
            self.handle_client_fin(tcp)

    def handle_packet(self, packet):
        if self.handle_arp(packet):
            return
        self.handle_tcp(packet)

    def run(self):
        self.log(f"Interface: {self.iface}")
        self.log(f"Server: {self.server_ip}:{self.port} MAC={self.server_mac}")
        self.log(f"Client: {self.client_ip}")
        self.log(f"Mode: {self.mode}")
        self.log("Waiting for ARP/SYN; press Ctrl+C to stop")

        sniff(
            iface=self.iface,
            store=False,
            prn=self.handle_packet,
            filter=f"arp or (tcp and host {self.client_ip})",
        )


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iface", help="Npcap interface name")
    parser.add_argument("--list-ifaces", action="store_true")
    parser.add_argument("--server-ip", default="192.168.137.22")
    parser.add_argument("--client-ip", default="192.168.137.225")
    parser.add_argument("--port", type=int, default=8888)
    parser.add_argument("--mode", choices=("direct", "closing"), required=False)
    parser.add_argument("--payload", default="hello from scapy")
    parser.add_argument(
        "--closing-ack-delay",
        type=float,
        default=0.25,
        help="seconds before ACKing client FIN in closing mode",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    if args.list_ifaces:
        for iface in get_if_list():
            print(iface)
        return
    if not args.iface or not args.mode:
        raise SystemExit("--iface and --mode are required (or use --list-ifaces)")

    conf.verb = 0
    peer = TcpClosePeer(
        iface=args.iface,
        server_ip=args.server_ip,
        client_ip=args.client_ip,
        port=args.port,
        mode=args.mode,
        payload=args.payload,
        delay=args.closing_ack_delay,
    )
    peer.run()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""HTTP GET benchmark using only the Python 3.8+ standard library.

Examples:
  python3 nginx_qps.py http://192.168.137.225:8080/ -c 100 -p 2 -d 30
  python3 nginx_qps.py http://192.168.137.225:8080/ --connection-close

Each process runs asynchronous connections without HTTP pipelining. Warmup and
in-flight requests at the measurement deadline are excluded. Only completely
received 2xx responses count towards successful QPS. Latency includes connection
setup when a new connection is needed; percentiles are histogram upper bounds.
"""

import argparse
import asyncio
from collections import Counter
from dataclasses import dataclass
import json
import math
import multiprocessing as mp
import queue
import ssl
import sys
import time
from urllib.parse import urlsplit


HISTOGRAM_SIZE = 1024
HEADER_LIMIT = 128 * 1024


class HTTPProtocolError(Exception):
    pass


@dataclass
class Target:
    host: str
    port: int
    https: bool
    request: bytes


def parse_target(url, connection_close):
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL must start with http:// or https:// and include a host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials in the URL are not supported")
    host = parsed.hostname.encode("idna").decode("ascii")
    https = parsed.scheme == "https"
    port = parsed.port if parsed.port is not None else (443 if https else 80)
    if port < 1:
        raise ValueError("Port must be between 1 and 65535")
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    host_header = "[{}]".format(host) if ":" in host else host
    host_header += ":{}".format(port)
    if any(ch in path + host_header for ch in ("\r", "\n")):
        raise ValueError("URL contains a newline")
    mode = "close" if connection_close else "keep-alive"
    try:
        request = (
            "GET {} HTTP/1.1\r\nHost: {}\r\n"
            "User-Agent: nginx-qps-python\r\nAccept-Encoding: identity\r\n"
            "Connection: {}\r\n\r\n".format(path, host_header, mode)
        ).encode("ascii")
    except UnicodeEncodeError:
        raise ValueError("Percent-encode non-ASCII characters in the URL path")
    return Target(host, port, https, request)


async def read_line(reader):
    line = await reader.readline()
    if not line:
        raise EOFError("Server closed the connection before the response completed")
    if not line.endswith(b"\r\n"):
        raise HTTPProtocolError("HTTP line does not end with CRLF")
    return line


async def discard_exactly(reader, size):
    remaining = size
    while remaining:
        await reader.readexactly(min(remaining, 65536))
        remaining -= min(remaining, 65536)


async def read_response(reader):
    header_bytes = 0
    informational_responses = 0
    while True:
        line = await read_line(reader)
        header_bytes += len(line)
        parts = line.split(None, 2)
        if (len(parts) < 2 or parts[0] not in (b"HTTP/1.0", b"HTTP/1.1")
                or len(parts[1]) != 3 or not parts[1].isdigit()):
            raise HTTPProtocolError("Invalid HTTP status line")
        version, status = parts[0], int(parts[1])
        if not 100 <= status <= 599:
            raise HTTPProtocolError("Invalid HTTP status code")
        headers = {}
        while True:
            line = await read_line(reader)
            header_bytes += len(line)
            if header_bytes > HEADER_LIMIT:
                raise HTTPProtocolError("HTTP headers exceed 128 KiB")
            if line == b"\r\n":
                break
            name, separator, value = line.partition(b":")
            if not separator:
                raise HTTPProtocolError("Invalid HTTP header")
            name, value = name.strip().lower(), value.strip().lower()
            if name in headers:
                headers[name] += b"," + value
            else:
                headers[name] = value
        if status == 101:
            raise HTTPProtocolError("Protocol upgrades are not supported")
        if status >= 200:
            break
        informational_responses += 1
        if informational_responses > 10:
            raise HTTPProtocolError("Too many informational responses")

    connection = {part.strip() for part in headers.get(b"connection", b"").split(b",")}
    close = b"close" in connection or (
        version == b"HTTP/1.0" and b"keep-alive" not in connection
    )
    if status in (204, 304):
        return status, 0, close

    transfer = headers.get(b"transfer-encoding")
    if transfer is not None:
        encodings = [part.strip() for part in transfer.split(b",")]
        if not encodings or encodings[-1] != b"chunked":
            raise HTTPProtocolError("Unsupported Transfer-Encoding")
        size = 0
        while True:
            line = await read_line(reader)
            raw_size = line.split(b";", 1)[0].strip()
            if not raw_size or any(ch not in b"0123456789abcdefABCDEF" for ch in raw_size):
                raise HTTPProtocolError("Invalid chunk size")
            chunk_size = int(raw_size, 16)
            if chunk_size == 0:
                trailer_bytes = 0
                while True:
                    line = await read_line(reader)
                    trailer_bytes += len(line)
                    if trailer_bytes > HEADER_LIMIT:
                        raise HTTPProtocolError("HTTP trailers exceed 128 KiB")
                    if line == b"\r\n":
                        return status, size, close
            await discard_exactly(reader, chunk_size)
            if await reader.readexactly(2) != b"\r\n":
                raise HTTPProtocolError("Invalid chunk terminator")
            size += chunk_size

    length = headers.get(b"content-length")
    if length is not None:
        lengths = [part.strip() for part in length.split(b",")]
        if any(not part.isdigit() for part in lengths) or len(set(lengths)) != 1:
            raise HTTPProtocolError("Invalid or conflicting Content-Length")
        size = int(lengths[0])
        await discard_exactly(reader, size)
        return status, size, close

    # No body length: EOF is the only valid end-of-response delimiter.
    size = 0
    while True:
        block = await reader.read(65536)
        if not block:
            return status, size, True
        size += len(block)


class Connection:
    def __init__(self, target, tls_context, connection_close):
        self.target = target
        self.tls_context = tls_context
        self.connection_close = connection_close
        self.reader = None
        self.writer = None
        self.connecting = False

    def close(self):
        if self.writer is not None:
            self.writer.close()
        self.reader = self.writer = None

    async def exchange(self):
        if self.writer is None:
            self.connecting = True
            self.reader, self.writer = await asyncio.open_connection(
                self.target.host, self.target.port, ssl=self.tls_context,
                limit=HEADER_LIMIT,
            )
            self.connecting = False
        self.writer.write(self.target.request)
        await self.writer.drain()
        status, size, close = await read_response(self.reader)
        if close or self.connection_close:
            self.close()
        return status, size


def histogram_index(latency_us):
    value = max(0, int(latency_us))
    if value < 16:
        return value
    power = value.bit_length() - 1
    offset = ((value - (1 << power)) * 16) // (1 << power)
    return min(HISTOGRAM_SIZE - 1, 16 + (power - 4) * 16 + offset)


def histogram_upper_us(index):
    if index < 16:
        return index + 1
    power, offset = divmod(index - 16, 16)
    base = 1 << (power + 4)
    return base + base * (offset + 1) // 16


async def run_process(target, count, settings, start_time):
    tls_context = ssl.create_default_context() if target.https else None
    measure_start = start_time + settings["warmup"]
    deadline = measure_start + settings["duration"]
    stats = {
        "success": 0, "body_bytes": 0, "http_statuses": Counter(),
        "errors": Counter(), "error_examples": [],
        "latency_sum_us": 0.0, "latency_min_us": None, "latency_max_us": 0.0,
        "latency_histogram": [0] * HISTOGRAM_SIZE,
    }

    async def connection_loop():
        conn = Connection(target, tls_context, settings["connection_close"])
        try:
            while True:
                started = time.monotonic()
                if started >= deadline:
                    break
                measured = started >= measure_start
                remaining = deadline - started
                try:
                    status, size = await asyncio.wait_for(
                        conn.exchange(), timeout=min(settings["timeout"], remaining)
                    )
                    finished = time.monotonic()
                    if not measured or finished >= deadline:
                        continue
                    stats["http_statuses"][str(status)] += 1
                    stats["body_bytes"] += size
                    if 200 <= status < 300:
                        latency_us = (finished - started) * 1_000_000
                        stats["success"] += 1
                        stats["latency_sum_us"] += latency_us
                        current_min = stats["latency_min_us"]
                        stats["latency_min_us"] = (
                            latency_us if current_min is None else min(current_min, latency_us)
                        )
                        stats["latency_max_us"] = max(stats["latency_max_us"], latency_us)
                        stats["latency_histogram"][histogram_index(latency_us)] += 1
                except asyncio.TimeoutError as exc:
                    # Cutting off an in-flight request at test end is not a server timeout.
                    if remaining <= settings["timeout"] or time.monotonic() >= deadline:
                        break
                    if measured:
                        record_error("timeout", exc)
                    conn.close()
                    await asyncio.sleep(0.01)
                except (OSError, EOFError, ValueError, HTTPProtocolError,
                        asyncio.IncompleteReadError) as exc:
                    if measured and time.monotonic() < deadline:
                        kind = "connect" if conn.connecting else "read_write_protocol"
                        record_error(kind, exc)
                    conn.close()
                    await asyncio.sleep(0.01)
        finally:
            conn.close()

    def record_error(kind, exc):
        stats["errors"][kind] += 1
        if len(stats["error_examples"]) < 3:
            stats["error_examples"].append("{}: {}: {}".format(kind, type(exc).__name__, exc))

    await asyncio.sleep(max(0.0, start_time - time.monotonic()))
    await asyncio.gather(*(connection_loop() for _ in range(count)))
    # Give the event loop one turn to release closed transports.
    await asyncio.sleep(0)
    return stats


def process_entry(target, count, settings, start_clock, start_event, ready, results):
    try:
        ready.put(True)
        start_event.wait()
        stats = asyncio.run(run_process(target, count, settings, start_clock.value))
        results.put({"stats": stats})
    except BaseException as exc:
        results.put({"fatal": "{}: {}".format(type(exc).__name__, exc)})


def percentile_ms(histogram, total, percentile):
    if total == 0:
        return None
    threshold = math.ceil(total * percentile / 100)
    cumulative = 0
    for index, count in enumerate(histogram):
        cumulative += count
        if cumulative >= threshold:
            return histogram_upper_us(index) / 1000
    return None


def combine(reports, args):
    statuses, errors = Counter(), Counter()
    histogram = [0] * HISTOGRAM_SIZE
    success = body_bytes = 0
    latency_sum = latency_max = 0.0
    latency_min = None
    examples = []
    for stats in reports:
        success += stats["success"]
        body_bytes += stats["body_bytes"]
        statuses.update(stats["http_statuses"])
        errors.update(stats["errors"])
        latency_sum += stats["latency_sum_us"]
        latency_max = max(latency_max, stats["latency_max_us"])
        if stats["latency_min_us"] is not None:
            latency_min = (stats["latency_min_us"] if latency_min is None
                           else min(latency_min, stats["latency_min_us"]))
        histogram = [a + b for a, b in zip(histogram, stats["latency_histogram"])]
        examples.extend(stats["error_examples"])
    completed = sum(statuses.values())
    return {
        "url": args.url, "connections": args.connections, "processes": args.processes,
        "mode": "short-connection" if args.connection_close else "keep-alive",
        "duration_seconds": args.duration, "warmup_seconds": args.warmup,
        "successful_responses": success, "completed_responses": completed,
        "successful_qps": success / args.duration,
        "completed_rps": completed / args.duration,
        "http_failures": completed - success,
        "http_statuses": dict(sorted(statuses.items())),
        "transport_errors": dict(errors), "error_examples": examples[:5],
        "response_body_bytes": body_bytes,
        "response_body_mib_per_second": body_bytes / args.duration / 1024 / 1024,
        "latency_success_ms": {
            "average": latency_sum / success / 1000 if success else None,
            "min": latency_min / 1000 if latency_min is not None else None,
            "max": latency_max / 1000 if success else None,
            "p50_upper_bound": percentile_ms(histogram, success, 50),
            "p90_upper_bound": percentile_ms(histogram, success, 90),
            "p99_upper_bound": percentile_ms(histogram, success, 99),
        },
    }


def print_report(report):
    print("URL:             {}".format(report["url"]))
    print("Mode:            {}".format(report["mode"]))
    print("Processes:       {}   Connections: {}".format(report["processes"], report["connections"]))
    print("Duration:        {:.2f}s   Warmup excluded: {:.2f}s".format(
        report["duration_seconds"], report["warmup_seconds"]))
    print("Successful QPS:  {:.2f}".format(report["successful_qps"]))
    print("Completed RPS:   {:.2f}".format(report["completed_rps"]))
    print("Successful:      {}   HTTP failures: {}".format(
        report["successful_responses"], report["http_failures"]))
    print("HTTP statuses:   {}".format(report["http_statuses"]))
    print("Transport errors:{}".format(report["transport_errors"]))
    print("Body throughput: {:.2f} MiB/s (excludes headers)".format(
        report["response_body_mib_per_second"]))
    latency = report["latency_success_ms"]
    if latency["average"] is not None:
        print("Latency average: {:.3f} ms   min: {:.3f} ms   max: {:.3f} ms".format(
            latency["average"], latency["min"], latency["max"]))
        print("Latency bounds:  p50 <= {:.3f} ms   p90 <= {:.3f} ms   p99 <= {:.3f} ms".format(
            latency["p50_upper_bound"], latency["p90_upper_bound"], latency["p99_upper_bound"]))
    for example in report["error_examples"]:
        print("Error example:   {}".format(example))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("url", help="HTTP(S) URL to benchmark")
    parser.add_argument("-c", "--connections", type=int, default=100, help="total concurrent connections (default: 100)")
    parser.add_argument("-p", "--processes", type=int, default=2, help="load-generator processes (default: 2)")
    parser.add_argument("-d", "--duration", type=float, default=30, help="measurement seconds (default: 30)")
    parser.add_argument("-w", "--warmup", type=float, default=5, help="warmup seconds, excluded from results (default: 5)")
    parser.add_argument("--timeout", type=float, default=2, help="connection plus request timeout in seconds (default: 2)")
    parser.add_argument("--connection-close", action="store_true", help="new TCP connection for every request")
    parser.add_argument("--json", action="store_true", help="print a JSON report")
    args = parser.parse_args()
    if args.connections < 1 or not 1 <= args.processes <= args.connections:
        parser.error("connections >= processes >= 1 is required")
    for name in ("duration", "timeout", "warmup"):
        value = getattr(args, name)
        if not math.isfinite(value) or value < 0 or (name != "warmup" and value == 0):
            parser.error("{} must be finite and {}".format(name, ">= 0" if name == "warmup" else "> 0"))
    try:
        target = parse_target(args.url, args.connection_close)
    except ValueError as exc:
        parser.error(str(exc))

    settings = vars(args).copy()
    context = mp.get_context("spawn")
    ready, results = context.Queue(), context.Queue()
    start_event, start_clock = context.Event(), context.Value("d", 0.0)
    processes = []
    try:
        for index in range(args.processes):
            count = args.connections // args.processes + (index < args.connections % args.processes)
            proc = context.Process(target=process_entry, args=(
                target, count, settings, start_clock, start_event, ready, results))
            proc.start()
            processes.append(proc)
        for _ in processes:
            ready.get(timeout=30)
        start_clock.value = time.monotonic() + 0.2
        start_event.set()
        reports = []
        finish_deadline = start_clock.value + args.warmup + args.duration + args.timeout + 10
        for _ in processes:
            result = results.get(timeout=max(0.1, finish_deadline - time.monotonic()))
            if "fatal" in result:
                raise RuntimeError(result["fatal"])
            reports.append(result["stats"])
        report = combine(reports, args)
        if args.json:
            print(json.dumps(report, indent=2, allow_nan=False))
        else:
            print_report(report)
        failed = report["http_failures"] or sum(report["transport_errors"].values())
        return 1 if failed or not report["successful_responses"] else 0
    except KeyboardInterrupt:
        print("Benchmark interrupted", file=sys.stderr)
        return 130
    except (queue.Empty, RuntimeError, OSError) as exc:
        print("Benchmark failed: {}".format(str(exc) or "worker timed out"), file=sys.stderr)
        return 2
    finally:
        for proc in processes:
            if proc.is_alive():
                proc.terminate()
            proc.join(timeout=2)
        ready.close()
        results.close()


if __name__ == "__main__":
    mp.freeze_support()
    sys.exit(main())

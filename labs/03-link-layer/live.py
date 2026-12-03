"""Exercise a learning bridge while BMv2 stays up. Runs inside the pinned image."""

import argparse
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
import re
import socket
import struct
import subprocess
from tempfile import TemporaryDirectory
import time

import pynng
from bmpy_utils import thrift_connect_standard
from bm_runtime.standard.ttypes import BmAddEntryOptions, BmMatchParam, BmMatchParamExact, BmMatchParamType


HERE = Path(__file__).resolve().parent
THRIFT = 9193
CPU = 4
PACKET = struct.Struct("=iii")  # BMv2 nanomsg packet header: type, port, length.
NOTICE = struct.Struct("=4sQIiQI")  # BMv2 LearnEngine's packed notification header.


def packet(src, dst, payload):
    return (dst + src + b"\x88\xb5" + payload).ljust(60, b"\0")


def receive_packet(wire):
    msg = wire.recv()
    kind, port, length = PACKET.unpack_from(msg)
    frame = msg[PACKET.size:]
    if kind != 4 or len(frame) != length:
        raise ValueError("Invalid BMv2 packet-out record")
    return port, frame


def receive_digest(notices, client):
    msg = notices.recv()
    tag, device, context, list_id, buffer_id, count = NOTICE.unpack_from(msg)
    sample = msg[NOTICE.size:]
    if (tag, device, context, count, len(sample)) != (b"LEA|", 0, 0, 1, 8):
        raise ValueError("Unexpected BMv2 digest batch")
    client.bm_learning_ack_buffer(context, list_id, buffer_id)
    return sample[:6], int.from_bytes(sample[6:], "big")


def learn(client, source, port):
    key = [BmMatchParam(type=BmMatchParamType.EXACT, exact=BmMatchParamExact(source))]
    client.bm_mt_add_entry(0, "Bridge.destinations", key, "Bridge.send_to",
                           [port.to_bytes(2, "big")], BmAddEntryOptions())
    client.bm_mt_add_entry(0, "Bridge.sources", key, "NoAction", [], BmAddEntryOptions())


def quiet(sock, label):
    sock.recv_timeout = 200
    try:
        sock.recv()
    except pynng.Timeout:
        return
    raise ValueError(f"Unexpected extra {label}")


def run(mode, program, out):
    with TemporaryDirectory(prefix="p4p-l2-") as tmp, ExitStack() as stack:
        wire_addr, notices_addr = [f"ipc://{tmp}/{name}.ipc" for name in ("wire", "notices")]
        log = stack.enter_context((out / f"{mode}-switch.log").open("w"))
        switch = subprocess.Popen(
            ["simple_switch", "--packet-in", wire_addr, "--notifications-addr", notices_addr,
             "--thrift-port", str(THRIFT), "--log-console", str(program)],
            stdout=log, stderr=subprocess.STDOUT,
        )
        stack.callback(switch.wait, 5)
        stack.callback(switch.terminate)
        deadline = time.monotonic() + 8
        while True:
            try:
                with socket.create_connection(("127.0.0.1", THRIFT), timeout=0.2):
                    break
            except OSError:
                if switch.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(f"BMv2 did not start; see {log.name}")
                time.sleep(0.05)

        commands = (HERE / "flood.txt").read_text()
        if mode == "clone":
            commands += f"\nmirroring_add 11 {CPU}\n"
        commands += f"\ntable_set_default Bridge.sources Bridge.notify_{mode}\n"
        setup = subprocess.run(["simple_switch_CLI", "--thrift-port", str(THRIFT)],
                               input=commands, capture_output=True, text=True, timeout=8)
        cli_log = setup.stdout + setup.stderr
        (out / f"{mode}-cli.log").write_text(cli_log)
        if setup.returncode or re.search(r"\b(error|invalid|unknown)\b", cli_log, re.I):
            raise RuntimeError(f"Could not configure {mode} mode: {cli_log}")

        wire = stack.enter_context(pynng.Pair0(dial=wire_addr, recv_timeout=2500, send_timeout=2500))
        notes = stack.enter_context(pynng.Sub0(topics=[b"LEA|"], dial=notices_addr, recv_timeout=2500))
        client = thrift_connect_standard("127.0.0.1", THRIFT)
        a, b = (bytes.fromhex(value) for value in ("02000000000a", "02000000000b"))
        steps = [
            (0, packet(a, b, b"first A to B"), [1, 2, 3], True),
            (2, packet(b, a, b"B replies to A"), [0], True),
            (0, packet(a, b, b"A to learned B"), [2], False),
        ]
        results = []
        for port, frame, expected_ports, new_source in steps:
            wire.send(PACKET.pack(3, port, len(frame)) + frame)
            count = len(expected_ports) + (mode == "clone" and new_source)
            outputs = [receive_packet(wire) for _ in range(count)]
            data = [(p, f) for p, f in outputs if p != CPU]
            if Counter(data) != Counter((p, frame) for p in expected_ports):
                raise AssertionError(f"{mode}: got data ports {[p for p, _ in data]}, expected {expected_ports} and unchanged bytes")
            if new_source:
                if mode == "clone":
                    [copy] = [f for p, f in outputs if p == CPU]
                    if copy[2:] != frame:
                        raise AssertionError("CPU clone did not contain the original Ethernet frame")
                    source, learned_port = copy[8:14], int.from_bytes(copy[:2], "big")
                else:
                    source, learned_port = receive_digest(notes, client)
                if (source, learned_port) != (frame[6:12], port):
                    raise AssertionError("Notification did not preserve source MAC and ingress port")
                learn(client, source, learned_port)
            results.append(f"in={port} data_out={expected_ports} learned={new_source}")
        quiet(wire, "data frame or CPU clone")
        quiet(notes, "learning digest")
        for table in ("Bridge.sources", "Bridge.destinations"):
            if len(client.bm_mt_get_entries(0, table)) != 2:
                raise AssertionError(f"Expected exactly two learned entries in {table}")
        (out / f"{mode}-traffic.txt").write_text("\n".join(results) + "\n")
        print(f"PASS {mode}: flood A to B, learn A on 0, learn B on 2, then unicast A to B on 2")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("program", type=Path)
    cli.add_argument("out", type=Path)
    args = cli.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    for method in ("clone", "digest"):
        run(method, args.program.resolve(), args.out.resolve())

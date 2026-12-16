"""Interop check: the reference Sendspin server (aiosendspin, as Music Assistant runs it) using
Vinyl Cast's live input as a source.

Run by SourceInteropHarnessTest. Connects to Vinyl Cast's source endpoint unpaired, pairs with its
pairing token the way an operator would (re-handshake onto the pairing PSK, then the long-term PSK),
asks the source to start, and checks the audio decodes bit-exactly to the harness's test signal. The
server runs strict (allow_noncompliant_clients=False), so any spec deviation fails the run.
Writes a JSON report.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys

import numpy as np
from aiosendspin.models.types import AudioCodec, PairMethod
from aiosendspin.noise.keys import Identity
from aiosendspin.noise.pairing import PairingAttempt
from aiosendspin.noise.pairing_token import decode_psk_token
from aiosendspin.noise.trust_store import InMemoryServerPairingStore
from aiosendspin.server.roles.source.v1 import SourceV1Role
from aiosendspin.server.roles.source.events import (
    SourceSignalChangedEvent,
    SourceStreamEndedEvent,
    SourceStreamStartedEvent,
)
from aiosendspin.server.server import ClientAddedEvent, SendspinServer


def expected_signal(n: int, channels: int) -> np.ndarray:
    """Must match SourceInteropHarnessTest.sample(): integer-only so it is identical across languages."""
    i = np.arange(n, dtype=np.int64)
    out = np.empty((n, channels), dtype=np.int64)
    for ch in range(channels):
        k = i + ch * 7919
        tri = (k * 37) % 20000 - 10000
        noise = (((k * 1103515245 + 12345) & 0x7FFFFFFF) >> 16) % 201 - 100
        out[:, ch] = tri + noise
    return out


async def run(args: argparse.Namespace) -> dict:
    loop = asyncio.get_running_loop()
    report: dict = {"ok": False, "signals": [], "errors": []}
    if args.codec == "pcm":
        # Decoding FLAC needs PyAV; without it, offer only PCM so the source must fall back to it.
        SourceV1Role.accepted_codecs = staticmethod(lambda: [AudioCodec.PCM])
    server = SendspinServer(
        loop,
        Identity.generate(),
        "Interop Server",
        pairing_store=InMemoryServerPairingStore(),
        allow_noncompliant_clients=False,
    )
    started: asyncio.Future = loop.create_future()
    ended = asyncio.Event()

    def on_client_event(_client, event) -> None:
        if isinstance(event, SourceStreamStartedEvent) and not started.done():
            started.set_result(event)
        elif isinstance(event, SourceStreamEndedEvent):
            ended.set()
        elif isinstance(event, SourceSignalChangedEvent):
            report["signals"].append(event.signal.value)

    def on_server_event(srv, event) -> None:
        if isinstance(event, ClientAddedEvent):
            srv.get_client(event.client_id).add_event_listener(on_client_event)

    server.add_event_listener(on_server_event)
    url = f"ws://127.0.0.1:{args.port}/sendspin"
    token = decode_psk_token(args.token)
    client_id = token.client_id

    # 1. Connect unpaired, as Music Assistant does on discovering the client.
    await asyncio.wait_for(server.connect_to_client_and_wait(url), 15)
    for _ in range(100):
        if server.get_client(client_id) is not None and server.get_client(client_id).connection:
            break
        await asyncio.sleep(0.05)
    client = server.get_client(client_id)
    assert client is not None, "client never connected"
    report["security_before_pairing"] = str(client.connection_security)

    # 2. Pair with the token on the existing connection.
    attempt = PairingAttempt(
        method=PairMethod.PAIRING_PSK, pairing_psk=token.pairing_psk, client_id=client_id
    )
    await asyncio.wait_for(server.initiate_pairing(client_id, attempt), 15)
    for _ in range(100):
        role = client.role("source@v1")
        if role is not None and role.can_start:
            break
        await asyncio.sleep(0.05)
    report["security_after_pairing"] = str(client.connection_security)
    role = client.role("source@v1")
    assert role is not None, "source@v1 not active after pairing"
    report["input_name"] = role.name

    # 3. Ask for the audio and check it.
    role.request_start()
    event = await asyncio.wait_for(started, 15)
    fmt = event.audio_format
    report["format"] = {"sample_rate": fmt.sample_rate, "bit_depth": fmt.bit_depth, "channels": fmt.channels}
    report["codec"] = args.codec
    want = int(fmt.sample_rate * args.seconds)
    chunks: list[bytes] = []
    timestamps: list[int] = []
    got = 0
    async def collect() -> None:
        nonlocal got
        async for pcm, ts in event.handle:
            chunks.append(pcm)
            timestamps.append(ts)
            got += len(pcm) // (fmt.channels * fmt.bit_depth // 8)
            if got >= want:
                return
    await asyncio.wait_for(collect(), args.seconds + 15)
    pcm = np.frombuffer(b"".join(chunks), dtype="<i2" if fmt.bit_depth == 16 else "<i4")
    pcm = pcm.reshape(-1, fmt.channels).astype(np.int64)
    if fmt.bit_depth == 32:
        pcm >>= 16
    ref = expected_signal(int(args.max_offset_s * fmt.sample_rate) + len(pcm), fmt.channels)
    # The stream starts mid-signal: find where.
    first = pcm[:8]
    offset = None
    for k in np.flatnonzero(ref[:, 0] == first[0, 0]):
        if k + len(pcm) <= len(ref) and np.array_equal(ref[k : k + 8], first):
            offset = int(k)
            break
    report["samples"] = int(len(pcm))
    report["offset"] = offset
    report["bit_exact"] = offset is not None and bool(np.array_equal(ref[offset : offset + len(pcm)], pcm))
    now = server.clock.now_us()
    report["timestamps_monotonic"] = all(b > a for a, b in zip(timestamps, timestamps[1:]))
    report["last_timestamp_lag_ms"] = (now - timestamps[-1]) / 1000 if timestamps else None

    # 4. Stop.
    role.request_stop()
    await asyncio.wait_for(ended.wait(), 10)
    report["stopped"] = True
    report["ok"] = True
    await server.close()
    return report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--token", required=True)
    parser.add_argument("--seconds", type=float, default=2.0)
    parser.add_argument("--codec", choices=["flac", "pcm"], default="flac", help="pcm runs without PyAV")
    parser.add_argument("--max-offset-s", type=float, default=60.0)
    parser.add_argument("--report", required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
    try:
        report = asyncio.run(run(args))
    except Exception as err:  # noqa: BLE001
        report = {"ok": False, "error": f"{type(err).__name__}: {err}"}
    with open(args.report, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(json.dumps(report))


if __name__ == "__main__":
    main()

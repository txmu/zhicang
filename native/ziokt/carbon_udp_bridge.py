#!/usr/bin/env python3
"""Preserve UDP datagram boundaries over Quantum Shield streams."""
import argparse
import asyncio
import ipaddress
import os
import socket
import struct
import time

MAX_DATAGRAM = 65_507  # Valid on both IPv4 and IPv6 without jumbograms.
PREFACE = b"ZIU1\0"
MULTI_PREFACE = b"ZIU2\0"
HEADER = struct.Struct("!H")


def endpoint(value):
    address, _, port = value.rpartition(":")
    address = address.strip("[]")
    try:
        ip = ipaddress.ip_address(address)
        number = int(port)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected numeric loopback IP and port") from exc
    if not ip.is_loopback or not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError("plain UDP and Shield stream endpoints must be loopback")
    return str(ip), number


def udp_socket(local, remote):
    family = socket.AF_INET6 if ":" in local[0] else socket.AF_INET
    if (":" in local[0]) != (":" in remote[0]):
        raise ValueError("both UDP endpoints must use the same address family")
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.bind(local)
        sock.connect(remote)
        sock.setblocking(False)
        return sock
    except BaseException:
        sock.close()
        raise


async def pump(reader, writer, udp, remote, idle, initiate, *, ingress=None, preface=PREFACE, send_lock=None):
    loop = asyncio.get_running_loop()
    if initiate:
        writer.write(preface)
        await asyncio.wait_for(writer.drain(), 6)
    elif await asyncio.wait_for(reader.readexactly(len(preface)), 6) != preface:
        raise ValueError("wrong UDP stream protocol")
    activity = time.monotonic()

    async def from_udp():
        nonlocal activity
        while True:
            packet = (await ingress.get() if ingress is not None
                      else await loop.sock_recv(udp, MAX_DATAGRAM + 1))
            if len(packet) > MAX_DATAGRAM:
                continue
            writer.write(HEADER.pack(len(packet)) + packet)
            await writer.drain()
            activity = time.monotonic()

    async def to_udp():
        nonlocal activity
        while True:
            size = HEADER.unpack(await reader.readexactly(HEADER.size))[0]
            if size > MAX_DATAGRAM:
                raise ValueError("UDP length exceeds the route budget")
            packet = await reader.readexactly(size)
            if send_lock is None:
                await loop.sock_sendto(udp, packet, remote)
            else:
                async with send_lock:
                    await loop.sock_sendto(udp, packet, remote)
            activity = time.monotonic()

    async def watchdog():
        while True:
            remaining = idle - (time.monotonic() - activity)
            if remaining <= 0:
                return
            await asyncio.sleep(remaining)

    tasks = [asyncio.create_task(fn()) for fn in (from_udp, to_udp, watchdog)]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def close(writer):
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 2)
    except (OSError, TimeoutError):
        writer.transport.abort()


async def client(options):
    with udp_socket(options.udp_bind, options.udp_peer) as udp:
        notify(options)
        print("shield UDP client listening", flush=True)
        while True:
            writer = None
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(*options.stream), 6)
                await pump(reader, writer, udp, options.udp_peer, options.idle, True)
            except (OSError, asyncio.IncompleteReadError, ValueError, TimeoutError):
                pass
            finally:
                if writer:
                    await close(writer)
            await asyncio.sleep(0.25)


async def multi_client(options):
    loop = asyncio.get_running_loop()
    family = socket.AF_INET6 if ":" in options.udp_bind[0] else socket.AF_INET
    sessions = {}
    send_lock = asyncio.Lock()
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.bind(options.udp_bind)
        udp.setblocking(False)

        async def relay(peer, ingress):
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(*options.stream), 6)
                try:
                    await pump(reader, writer, udp, peer, options.idle, True,
                               ingress=ingress, preface=MULTI_PREFACE, send_lock=send_lock)
                finally:
                    await close(writer)
            except (OSError, asyncio.IncompleteReadError, ValueError, TimeoutError):
                pass
            finally:
                sessions.pop(peer)

        notify(options)
        print("shield UDP multi-client listening", flush=True)
        try:
            while True:
                packet, peer = await loop.sock_recvfrom(udp, MAX_DATAGRAM + 1)
                if (len(packet) > MAX_DATAGRAM or peer[0] != options.udp_bind[0]
                        or peer[1] == options.udp_bind[1]):
                    continue
                if peer not in sessions:
                    if len(sessions) >= options.sessions:
                        continue
                    ingress = asyncio.Queue(maxsize=16)
                    sessions[peer] = ingress, asyncio.create_task(relay(peer, ingress))
                ingress, _ = sessions[peer]
                if not ingress.full():
                    ingress.put_nowait(packet)
        finally:
            tasks = [task for _, task in sessions.values()]
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)


async def server(options):
    active = 0

    async def session(reader, writer):
        nonlocal active
        if active >= (options.sessions or 1):
            await close(writer)
            return
        active += 1
        try:
            local = (options.udp_bind[0], 0) if options.sessions else options.udp_bind
            with udp_socket(local, options.udp_peer) as udp:
                await pump(reader, writer, udp, options.udp_peer, options.idle, False,
                           preface=MULTI_PREFACE if options.sessions else PREFACE)
        except (OSError, asyncio.IncompleteReadError, ValueError, TimeoutError):
            pass
        finally:
            active -= 1
            await close(writer)

    async with await asyncio.start_server(session, *options.stream, backlog=4) as listener:
        notify(options)
        print("shield UDP server listening", flush=True)
        await listener.serve_forever()


def notify(options):
    if options.ready_fd is not None:
        with os.fdopen(options.ready_fd, "wb") as ready:
            ready.write(b"\xa5")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("client", "server"))
    parser.add_argument("--stream", type=endpoint, required=True)
    parser.add_argument("--udp-bind", type=endpoint)
    parser.add_argument("--udp-peer", type=endpoint)
    parser.add_argument("--sessions", type=int, default=0)
    parser.add_argument("--idle", type=int, default=120)
    parser.add_argument("--ready-fd", type=int, help=argparse.SUPPRESS)
    options = parser.parse_args()
    if not 5 <= options.idle <= 3600 or not 0 <= options.sessions <= 64:
        parser.error("invalid idle or session policy")
    if options.sessions:
        if options.role == "client":
            if options.udp_bind is None or options.udp_peer is not None:
                parser.error("multi-client requires only --udp-bind")
            asyncio.run(multi_client(options))
            return
        if options.udp_bind is not None or options.udp_peer is None:
            parser.error("multi-server requires only --udp-peer")
        options.udp_bind = (options.udp_peer[0], 0)
    elif (options.udp_bind is None or options.udp_peer is None
          or options.udp_bind == options.udp_peer
          or (":" in options.udp_bind[0]) != (":" in options.udp_peer[0])):
        parser.error("invalid fixed UDP endpoint pair")
    asyncio.run(client(options) if options.role == "client" else server(options))


if __name__ == "__main__":
    main()

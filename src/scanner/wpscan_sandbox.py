"""Bridge a sandboxed WPScan process to its parent's guarded Unix SOCKS socket.

This module must only be launched inside a freshly created network namespace. The
parent starts it with ``unshare --user --map-root-user --net``; it enables that
namespace's loopback and bridges its local TCP socket to a private Unix socket.
"""
import asyncio
import fcntl
import os
import socket
import struct
import sys


def _loopback_up():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        flags = struct.unpack('16sH14s', fcntl.ioctl(sock, 0x8913, struct.pack('16sH14s', b'lo', 0, b'')))[1]
        fcntl.ioctl(sock, 0x8914, struct.pack('16sH14s', b'lo', flags | 1, b''))


async def _pipe(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
    except (OSError, ConnectionError):
        pass


async def _bridge(reader, writer, path):
    other = None
    try:
        upstream, other = await asyncio.open_unix_connection(path)
        await asyncio.gather(_pipe(reader, other), _pipe(upstream, writer))
    except (OSError, ConnectionError):
        pass
    finally:
        writer.close()
        if other is not None:
            other.close()


async def _run(path, argv):
    _loopback_up()
    server = await asyncio.start_server(lambda r, w: _bridge(r, w, path), '127.0.0.1', 0)
    port = server.sockets[0].getsockname()[1]
    try:
        proc = await asyncio.create_subprocess_exec(*argv, '--proxy', f'socks5h://127.0.0.1:{port}')
        return await proc.wait()
    finally:
        server.close()
        await server.wait_closed()


if __name__ == '__main__':
    if len(sys.argv) < 3 or not os.path.isabs(sys.argv[1]):
        sys.exit(2)
    sys.exit(asyncio.run(_run(sys.argv[1], sys.argv[2:])))

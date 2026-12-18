import asyncio
import tempfile

import pytest


@pytest.mark.asyncio
async def test_bridge_relays_through_the_unix_socket():
    from mandacaru.src.scanner.wpscan_sandbox import _bridge

    async def echo(reader, writer):
        data = await reader.read(32)
        writer.write(data.upper())
        await writer.drain()
        writer.close()

    temporary = tempfile.TemporaryDirectory(dir='/tmp', prefix='wp-')
    path = temporary.name + '/proxy.sock'
    remote = await asyncio.start_unix_server(echo, path)
    bridge = await asyncio.start_server(lambda r, w: _bridge(r, w, path), '127.0.0.1', 0)
    try:
        reader, writer = await asyncio.open_connection('127.0.0.1', bridge.sockets[0].getsockname()[1])
        writer.write(b'hello')
        await writer.drain()
        assert await asyncio.wait_for(reader.read(32), 2) == b'HELLO'
        writer.close()
        await writer.wait_closed()
    finally:
        bridge.close()
        remote.close()
        await bridge.wait_closed()
        await remote.wait_closed()
        temporary.cleanup()

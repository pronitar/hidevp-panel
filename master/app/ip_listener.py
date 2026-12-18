"""HTTP and optional TLS on the original IPv4 sockets, without a proxy."""
import asyncio
import logging
import socket

import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol

log = logging.getLogger("uvicorn.error")
PEEK_TIMEOUT = 5
HANDSHAKE_TIMEOUT = 10
MAX_PENDING = 64
MAX_CONNECTIONS = 256
LOCAL_RESERVE = 8
HEADER_TIMEOUT = 15


class HeaderProtocol(H11Protocol):
    """Bound incomplete HTTP headers, including subsequent keep-alive requests."""
    _timer = None

    def _expire_headers(self):
        # A cycle starts once the request headers are complete. No upload deadline.
        if self.cycle is None or self.cycle.response_complete:
            self.transport.abort()

    def connection_made(self, transport):
        super().connection_made(transport)
        self._timer = self.loop.call_later(HEADER_TIMEOUT, self._expire_headers)

    def on_response_complete(self):
        super().on_response_complete()
        self._timer.cancel()
        if not self.transport.is_closing():
            self._timer = self.loop.call_later(HEADER_TIMEOUT, self._expire_headers)

    def connection_lost(self, exc):
        if self._timer:
            self._timer.cancel()
        super().connection_lost(exc)


async def _first_byte(client):
    """Wait for readability without consuming any bytes needed by asyncio's TLS stack."""
    loop = asyncio.get_running_loop()
    ready = loop.create_future()
    fd = client.fileno()

    def readable():
        if not ready.done():
            ready.set_result(None)

    loop.add_reader(fd, readable)
    try:
        await asyncio.wait_for(ready, PEEK_TIMEOUT)
        return client.recv(1, socket.MSG_PEEK)
    finally:
        loop.remove_reader(fd)


class IpServer(uvicorn.Server):
    async def startup(self, sockets=None):
        # Uvicorn manages lifespan, HTTP protocols, connections and graceful shutdown.
        # Only the accept step differs. Passing [] stops it binding another socket.
        await super().startup(sockets=[])
        if self.should_exit:
            return
        self.pending = set()
        self.acceptors = []
        for listener in sockets:
            listener.setblocking(False)
            self.acceptors.append(asyncio.create_task(self._accept(listener)))

    def _protocol(self):
        return self.config.http_protocol_class(config=self.config, server_state=self.server_state,
                                               app_state=self.lifespan.state)

    async def _accept(self, listener):
        loop = asyncio.get_running_loop()
        while True:
            try:
                client, peer = await loop.sock_accept(listener)
            except OSError:
                await asyncio.sleep(0.25)
                continue
            local = peer[0] == "127.0.0.1" and client.getsockname()[0] == "127.0.0.1"
            reserve = LOCAL_RESERVE if local else 0
            pending = len(self.pending)
            if (pending >= MAX_PENDING + reserve or
                    pending + len(self.server_state.connections) >= MAX_CONNECTIONS + reserve):
                client.close()
                await asyncio.sleep(0)
                continue
            task = asyncio.create_task(self._attach(client))
            self.pending.add(task)
            task.add_done_callback(self.pending.discard)
            # A task cancelled before its first step never executes its finally block.
            task.add_done_callback(lambda t, s=client: s.close() if t.cancelled() else None)

    async def _attach(self, client):
        try:
            first = await _first_byte(client)
            if not first:
                return
            options = {}
            if first == b"\x16":
                from .ip_https import get_context
                context = get_context(probe=client.getsockname()[0] == "127.0.0.1"
                                      and client.getpeername()[0] == "127.0.0.1")
                if context is None:
                    return
                options = {"ssl": context, "ssl_handshake_timeout": HANDSHAKE_TIMEOUT}
            elif not b"A" <= first <= b"Z":
                return
            await asyncio.get_running_loop().connect_accepted_socket(self._protocol, client, **options)
            client = None  # Ownership has moved to the asyncio transport.
        except (OSError, asyncio.TimeoutError):
            pass
        except Exception:
            log.exception("IP listener failed to initialize a connection")
        finally:
            if client is not None:
                client.close()

    async def shutdown(self, sockets=None):
        tasks = [*self.acceptors, *self.pending]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await super().shutdown(sockets=sockets)

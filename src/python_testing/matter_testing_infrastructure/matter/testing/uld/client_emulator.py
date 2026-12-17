# Copyright (c) 2026 Project CHIP Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""A ULD client that tests use in place of a real one: it sends SRP Updates and DNS queries to a server."""

import asyncio
from typing import Optional, Sequence, Union

import dns.message
from cryptography.hazmat.primitives.asymmetric import ec

from . import sig0, srp


class _Exchange(asyncio.DatagramProtocol):
    def __init__(self):
        self.response: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()

    def datagram_received(self, data, addr):
        if not self.response.done():
            self.response.set_result(data)


async def exchange(wire: bytes, address: str, port: int, timeout: float = 2.0) -> Optional[bytes]:
    """Sends one UDP datagram and returns the reply, or None if there is no reply within the timeout.

    `address` can have a scope, for example `fe80::1%eth0`.
    """
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(_Exchange, remote_addr=(address, port))
    try:
        transport.sendto(wire)
        return await asyncio.wait_for(protocol.response, timeout)
    except asyncio.TimeoutError:
        return None
    finally:
        transport.close()


class UldClientEmulator:
    """Sends requests to the ULD server at `server_address`, signing SRP Updates with its own key."""

    def __init__(self, server_address: str, server_port: int = 53, zone: str = "local.",
                 private_key: Optional[ec.EllipticCurvePrivateKey] = None, timeout: float = 2.0):
        self.server_address = server_address
        self.server_port = server_port
        self.zone = zone
        self.private_key = private_key or sig0.generate_private_key()
        self.timeout = timeout

    @property
    def key_rdata(self) -> bytes:
        return sig0.key_rdata(self.private_key.public_key())

    async def send(self, wire: bytes) -> Optional[dns.message.Message]:
        """Sends a message built by the caller. Returns None if the server does not answer."""
        reply = await exchange(wire, self.server_address, self.server_port, self.timeout)
        return None if reply is None else dns.message.from_wire(reply)

    async def register(self, host_name: str, addresses: Sequence[str], services: Sequence[srp.SrpService],
                       lease: int = srp.DEFAULT_LEASE, key_lease: int = srp.DEFAULT_KEY_LEASE,
                       removed_services: Sequence[srp.SrpService] = ()) -> Optional[dns.message.Message]:
        return await self.send(srp.build_srp_update(self.zone, host_name, addresses, services, self.private_key,
                                                    lease, key_lease, removed_services=removed_services))

    async def remove_host(self, host_name: str, key_lease: int = srp.DEFAULT_KEY_LEASE) -> Optional[dns.message.Message]:
        return await self.send(srp.build_srp_host_removal(self.zone, host_name, self.private_key, key_lease))

    async def query(self, name: str, rdtype: Union[int, str]) -> Optional[dns.message.Message]:
        return await self.send(dns.message.make_query(name, rdtype).to_wire())

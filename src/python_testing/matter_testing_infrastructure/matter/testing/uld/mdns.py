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

"""Multicast DNS helpers for ULD tests: advertising, browsing for ULD servers, and capturing raw messages.

Raw capture is needed because the TSR option is an EDNS(0) option that mDNS libraries drop.
"""

import asyncio
import socket
import struct
import time
from dataclasses import dataclass
from typing import Mapping, Optional, Sequence, Union

import dns.exception
import dns.message
from zeroconf import ServiceBrowser, ServiceInfo
from zeroconf.asyncio import AsyncServiceInfo, AsyncZeroconf

ULD_SERVICE_TYPE = "_uld._tcp.local."
MDNS_GROUP = "ff02::fb"
MDNS_PORT = 5353


def uld_properties(version: Optional[int] = 1, priority: Optional[int] = 8, seq: Optional[int] = 1) -> dict[str, str]:
    """TXT keys of a `_uld._tcp` advertisement. A value of None leaves the key out, to build invalid ads."""
    properties = {"v": version, "pri": priority, "seq": seq}
    return {key: str(value) for key, value in properties.items() if value is not None}


class MdnsAdvertiser:
    """Publishes one service instance using mDNS."""

    def __init__(self, service_type: str, instance_name: str, port: int, addresses: Sequence[str],
                 properties: Mapping[str, str], interfaces: Optional[Sequence[str]] = None):
        self._service_type = service_type
        self._instance_name = instance_name
        self._port = port
        self._addresses = list(addresses)
        self._properties = dict(properties)
        self._zeroconf = AsyncZeroconf(interfaces=list(interfaces)) if interfaces else AsyncZeroconf()
        self._info: Optional[ServiceInfo] = None

    def _service_info(self) -> ServiceInfo:
        return ServiceInfo(self._service_type, f"{self._instance_name}.{self._service_type}", port=self._port,
                           properties=self._properties, server=f"{self._instance_name}.local.",
                           parsed_addresses=self._addresses)

    async def start(self):
        self._info = self._service_info()
        await self._zeroconf.async_register_service(self._info)

    async def update(self, properties: Mapping[str, str]):
        """Replaces the TXT record of the advertised instance."""
        self._properties = dict(properties)
        self._info = self._service_info()
        await self._zeroconf.async_update_service(self._info)

    async def stop(self):
        """Withdraws the instance with a goodbye record and closes the mDNS socket."""
        if self._info is not None:
            await self._zeroconf.async_unregister_service(self._info)
            self._info = None
        await self._zeroconf.async_close()


@dataclass(frozen=True)
class AdvertisedUldServer:
    instance_name: str
    port: int
    addresses: tuple[str, ...]
    properties: Mapping[str, Optional[str]]


async def discover_uld_servers(timeout: float = 5.0, interfaces: Optional[Sequence[str]] = None) -> list[AdvertisedUldServer]:
    """Browses for `_uld._tcp` instances for `timeout` seconds and resolves each one that is found."""
    azc = AsyncZeroconf(interfaces=list(interfaces)) if interfaces else AsyncZeroconf()
    names: set[str] = set()

    def on_change(zeroconf, service_type, name, state_change):
        names.add(name)

    browser = ServiceBrowser(azc.zeroconf, ULD_SERVICE_TYPE, handlers=[on_change])
    try:
        await asyncio.sleep(timeout)
        servers = []
        for name in sorted(names):
            info = AsyncServiceInfo(ULD_SERVICE_TYPE, name)
            if await info.async_request(azc.zeroconf, 3000):
                properties = {k.decode(): None if v is None else v.decode() for k, v in info.properties.items()}
                servers.append(AdvertisedUldServer(name, info.port, tuple(info.parsed_addresses()), properties))
        return servers
    finally:
        browser.cancel()
        await azc.async_close()


@dataclass(frozen=True)
class CapturedMessage:
    received_at: float
    source: str
    message: dns.message.Message


class MdnsSniffer(asyncio.DatagramProtocol):
    """Captures the mDNS messages on one interface and sends mDNS queries.

    Messages that do not parse as DNS are dropped.
    """

    def __init__(self, interface: str):
        self._interface_index = socket.if_nametoindex(interface)
        self.messages: list[CapturedMessage] = []
        self._transport: Optional[asyncio.DatagramTransport] = None

    async def start(self):
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        sock.bind(("::", MDNS_PORT))
        membership = socket.inet_pton(socket.AF_INET6, MDNS_GROUP) + struct.pack("@I", self._interface_index)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, membership)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, self._interface_index)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        loop = asyncio.get_running_loop()
        self._transport, _ = await loop.create_datagram_endpoint(lambda: self, sock=sock)

    def stop(self):
        if self._transport is not None:
            self._transport.close()
            self._transport = None

    def datagram_received(self, data, addr):
        try:
            message = dns.message.from_wire(data, ignore_trailing=True)
        except dns.exception.DNSException:
            return
        self.messages.append(CapturedMessage(time.monotonic(), addr[0].split("%")[0], message))

    def send_query(self, name: str, rdtype: Union[int, str]):
        wire = dns.message.make_query(name, rdtype, want_dnssec=False, use_edns=False).to_wire()
        self._transport.sendto(wire, (MDNS_GROUP, MDNS_PORT, 0, self._interface_index))

    def messages_from(self, source: str) -> list[CapturedMessage]:
        return [m for m in self.messages if m.source == source]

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

"""A ULD server that tests use in place of a real one: SRP registrar, authoritative DNS and mDNS advertisement.

The emulator answers on UDP only. It keeps every message it receives so that tests can inspect what the
device under test sent. It does not implement the Advertising Proxy or the Discovery Proxy.
"""

import asyncio
import logging
import struct
import time
from dataclasses import dataclass, field
from typing import Callable, Mapping, Optional, Sequence

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.ANY.TXT
import dns.rrset
from zeroconf import ServiceInfo
from zeroconf.asyncio import AsyncZeroconf

from . import srp

LOGGER = logging.getLogger(__name__)

ULD_SERVICE_TYPE = "_uld._tcp.local."
DEFAULT_ZONE = "local."
SUBTYPE_SEPARATOR = "._sub."


def uld_properties(version: Optional[int] = 1, priority: Optional[int] = 8, seq: Optional[int] = 1) -> dict[str, str]:
    """TXT keys of a `_uld._tcp` advertisement. A value of None leaves the key out, to build invalid ads."""
    properties = {"v": version, "pri": priority, "seq": seq}
    return {key: str(value) for key, value in properties.items() if value is not None}


class UldAdvertiser:
    """Publishes a `_uld._tcp` service instance using mDNS."""

    def __init__(self, instance_name: str, port: int, addresses: Sequence[str], properties: Mapping[str, str],
                 interfaces: Optional[Sequence[str]] = None):
        self._instance_name = instance_name
        self._port = port
        self._addresses = list(addresses)
        self._properties = dict(properties)
        self._zeroconf = AsyncZeroconf(interfaces=list(interfaces)) if interfaces else AsyncZeroconf()
        self._info: Optional[ServiceInfo] = None

    def _service_info(self) -> ServiceInfo:
        return ServiceInfo(ULD_SERVICE_TYPE, f"{self._instance_name}.{ULD_SERVICE_TYPE}", port=self._port,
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


@dataclass
class _Registration:
    host_name: dns.name.Name
    key_rdata: bytes
    addresses: tuple[str, ...]
    services: dict[dns.name.Name, srp.SrpService] = field(default_factory=dict)
    lease_expires: float = 0.0
    key_lease_expires: float = 0.0


class UldServerEmulator(asyncio.DatagramProtocol):
    """SRP registrar and authoritative DNS server for one zone on a UDP socket.

    Attributes tests can use:
        received_messages: raw messages in arrival order.
        received_updates: the SRP Updates among them, including ones whose signature is invalid.
        granted_lease / granted_key_lease: if set, the lease values in every response instead of the requested ones.
        respond: if False, requests are recorded but not answered.
    """

    def __init__(self, zone: str = DEFAULT_ZONE, granted_lease: Optional[int] = None,
                 granted_key_lease: Optional[int] = None, clock: Callable[[], float] = time.monotonic):
        self.zone = dns.name.from_text(zone)
        self.granted_lease = granted_lease
        self.granted_key_lease = granted_key_lease
        self.respond = True
        self.received_messages: list[bytes] = []
        self.received_updates: list[srp.ParsedSrpUpdate] = []
        self._clock = clock
        self._registrations: dict[dns.name.Name, _Registration] = {}
        self._transport: Optional[asyncio.DatagramTransport] = None

    async def start(self, address: str = "::1", port: int = 0):
        """Binds the socket. `address` can have a scope, for example `fe80::1%eth0`."""
        loop = asyncio.get_running_loop()
        self._transport, _ = await loop.create_datagram_endpoint(lambda: self, local_addr=(address, port))

    @property
    def port(self) -> int:
        return self._transport.get_extra_info("sockname")[1]

    def stop(self):
        if self._transport is not None:
            self._transport.close()
            self._transport = None

    def restart(self):
        """Forgets all registrations, as a server that restarts without persistent storage does."""
        self._registrations.clear()

    def registrations(self) -> dict[dns.name.Name, tuple[str, ...]]:
        """Returns the host names with unexpired services, mapped to their addresses."""
        self._expire()
        return {name: reg.addresses for name, reg in self._registrations.items() if reg.services}

    def services(self) -> list[srp.SrpService]:
        self._expire()
        return [service for reg in self._registrations.values() for service in reg.services.values()]

    def connection_made(self, transport):
        self._transport = transport

    def datagram_received(self, data: bytes, addr):
        self.received_messages.append(data)
        response = self.handle_message(data)
        if response is not None and self.respond:
            self._transport.sendto(response, addr)

    def handle_message(self, wire: bytes) -> Optional[bytes]:
        """Returns the response to a request, or None if the message is not a request that gets a response."""
        try:
            opcode = dns.opcode.from_flags(int.from_bytes(wire[2:4], "big"))
            if opcode == dns.opcode.UPDATE:
                return self._handle_update(wire)
            if opcode == dns.opcode.QUERY:
                return self._handle_query(dns.message.from_wire(wire))
        except (dns.exception.DNSException, IndexError):
            LOGGER.exception("Ignoring a malformed message")
        return None

    def _expire(self):
        now = self._clock()
        for host, reg in list(self._registrations.items()):
            if reg.lease_expires <= now:
                reg.services.clear()
                reg.addresses = ()
            if reg.key_lease_expires <= now:
                del self._registrations[host]

    @staticmethod
    def _error_response(wire: bytes, rcode: int) -> bytes:
        """Answers with an RCODE and the zone section of the request, which is all a failed update needs."""
        message_id, _, zone_count = struct.unpack_from("!HHH", wire)
        zone_section = wire[12:]
        offset = 0
        for _ in range(zone_count):
            offset = zone_section.index(b"\x00", offset) + 5
        flags = dns.opcode.to_flags(dns.opcode.UPDATE) | dns.flags.QR | rcode
        return struct.pack("!HHHHHH", message_id, flags, zone_count, 0, 0, 0) + zone_section[:offset]

    def _handle_update(self, wire: bytes) -> bytes:
        parsed = srp.parse_srp_update(wire)
        if parsed is None:
            return self._error_response(wire, dns.rcode.REFUSED)
        self.received_updates.append(parsed)
        if parsed.zone != self.zone:
            return self._error_response(wire, dns.rcode.NOTZONE)
        if not parsed.signature_valid:
            return self._error_response(wire, dns.rcode.REFUSED)

        self._expire()
        names = (parsed.host_name, *(dns.name.from_text(s.instance_name) for s in parsed.services), *parsed.removed_instances)
        for reg in self._registrations.values():
            owned = {reg.host_name, *reg.services}
            if reg.key_rdata != parsed.key_rdata and owned & set(names):
                return self._error_response(wire, dns.rcode.YXDOMAIN)

        lease = parsed.lease if self.granted_lease is None else self.granted_lease
        key_lease = parsed.key_lease if self.granted_key_lease is None else self.granted_key_lease
        self._apply(parsed, lease, key_lease)

        response = dns.message.make_response(parsed.message)
        response.use_edns(0, 0, srp.EDNS_PAYLOAD_SIZE, options=[srp.update_lease_option(lease, key_lease)])
        return response.to_wire()

    def _apply(self, parsed: srp.ParsedSrpUpdate, lease: int, key_lease: int):
        now = self._clock()
        reg = self._registrations.get(parsed.host_name)
        if reg is None:
            reg = self._registrations[parsed.host_name] = _Registration(parsed.host_name, parsed.key_rdata, parsed.addresses)
        reg.addresses = parsed.addresses
        for instance in parsed.removed_instances:
            reg.services.pop(instance, None)
        if lease == 0:
            reg.services.clear()
            reg.addresses = ()
        else:
            for service in parsed.services:
                reg.services[dns.name.from_text(service.instance_name)] = service
        reg.lease_expires = now + lease
        reg.key_lease_expires = now + key_lease

    def _handle_query(self, query: dns.message.Message) -> bytes:
        self._expire()
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA
        for question in query.question:
            answers, additional = self._answers(question.name, question.rdtype)
            response.answer.extend(answers)
            response.additional.extend(additional)
        return response.to_wire()

    def _answers(self, name: dns.name.Name, rdtype: int) -> tuple[list[dns.rrset.RRset], list[dns.rrset.RRset]]:
        ttl = 120
        instances = [(reg, service) for reg in self._registrations.values() for service in reg.services.values()]
        answers, additional = [], []

        def instance_records(reg: _Registration, service: srp.SrpService) -> list[dns.rrset.RRset]:
            instance = dns.name.from_text(service.instance_name)
            records = [
                dns.rrset.from_text(instance, ttl, "IN", "SRV", f"0 0 {service.port} {reg.host_name}"),
                dns.rrset.from_rdata_list(instance, ttl, [dns.rdtypes.ANY.TXT.TXT(
                    dns.rdataclass.IN, dns.rdatatype.TXT, service.txt)]),
            ]
            for address in reg.addresses:
                records.append(dns.rrset.from_text(reg.host_name, ttl, "IN", "AAAA" if ":" in address else "A", address))
            return records

        if rdtype == dns.rdatatype.PTR:
            matches = [(reg, s) for reg, s in instances
                       if name.to_text() == s.service_type or name.to_text() in s.subtypes]
            if matches:
                answers.append(dns.rrset.from_text_list(
                    name, ttl, "IN", "PTR", [s.instance_name for _, s in matches]))
            for reg, service in matches:
                additional.extend(instance_records(reg, service))
        elif rdtype in (dns.rdatatype.SRV, dns.rdatatype.TXT):
            for reg, service in instances:
                if dns.name.from_text(service.instance_name) == name:
                    answers.extend(r for r in instance_records(reg, service) if r.rdtype == rdtype)
        elif rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            reg = self._registrations.get(name)
            if reg is not None:
                wanted = [a for a in reg.addresses if (":" in a) == (rdtype == dns.rdatatype.AAAA)]
                if wanted:
                    answers.append(dns.rrset.from_text_list(name, ttl, "IN", dns.rdatatype.to_text(rdtype), wanted))
        return answers, additional

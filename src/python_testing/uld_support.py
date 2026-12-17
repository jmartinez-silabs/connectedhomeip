#
#    Copyright (c) 2026 Project CHIP Authors
#    All rights reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License");
#    you may not use this file except in compliance with the License.
#    You may obtain a copy of the License at
#
#        http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS,
#    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#    See the License for the specific language governing permissions and
#    limitations under the License.
#

"""Shared set-up for the ULD test cases (TC_ULD_*).

Client test cases (DUT is a ULD client) run emulated ULD servers on this host. Server test cases (DUT is a ULD
server) discover the DUT using mDNS and send requests to it from this host. Both need an interface that is on the
same link as the DUT; its name is the `uld_interface` PIXIT.
"""

import asyncio
import contextlib
import ipaddress
from typing import AsyncIterator, Callable, Optional

import dns.message
import dns.name
import ifaddr
from mobly import asserts

from matter.testing.pixit import pixit
from matter.testing.uld import srp, tsr
from matter.testing.uld.client_emulator import UldClientEmulator
from matter.testing.uld.mdns import AdvertisedUldServer, discover_uld_servers
from matter.testing.uld.server_emulator import UldServer

PIXIT_INTERFACE = "uld_interface"
PIXIT_SERVER_PORT = "uld_server_port"
PIXIT_WAIT_SEC = "uld_wait_sec"
PIXIT_TSR_OPTION_CODE = "uld_tsr_option_code"
PIXIT_DUT_INSTANCE = "uld_dut_instance_name"


def uld_pixits(test_method):
    """Declares the PIXITs that every ULD test case uses."""
    test_method = pixit(PIXIT_INTERFACE, str, "Name of the network interface on the link of the DUT")(test_method)
    test_method = pixit(PIXIT_SERVER_PORT, int, "UDP port of the first emulated ULD server; the next ones use the next ports",
                        required=False, default=53)(test_method)
    test_method = pixit(PIXIT_WAIT_SEC, int, "Seconds to wait for a message from the DUT, or to show that none is sent",
                        required=False, default=60)(test_method)
    test_method = pixit(PIXIT_TSR_OPTION_CODE, int, "EDNS(0) option code of the TSR option used by the DUT",
                        required=False, default=tsr.EXPERIMENTAL_OPTION_CODE)(test_method)
    test_method = pixit(PIXIT_DUT_INSTANCE, str, "Instance name of the DUT _uld._tcp advertisement, if there is more than one",
                        required=False, default="")(test_method)
    return test_method


def link_local_address(interface: str) -> str:
    """Returns the IPv6 link-local address of the interface, with the scope, for example `fe80::1%eth0`."""
    for adapter in ifaddr.get_adapters():
        if adapter.name != interface:
            continue
        for ip in adapter.ips:
            if ip.is_IPv6 and ipaddress.ip_address(ip.ip[0].split("%")[0]).is_link_local:
                return f"{ip.ip[0].split('%')[0]}%{interface}"
    raise AssertionError(f"Interface {interface} has no IPv6 link-local address")


async def wait_until(predicate: Callable[[], bool], timeout_sec: float, interval_sec: float = 0.2) -> bool:
    """Returns True as soon as the predicate is true, or False if it is still false after the timeout."""
    deadline = asyncio.get_running_loop().time() + timeout_sec
    while not predicate():
        if asyncio.get_running_loop().time() >= deadline:
            return False
        await asyncio.sleep(interval_sec)
    return True


class UldTestSupport:
    """Mixin for MatterBaseTest subclasses of the ULD test cases."""

    @property
    def uld_interface(self) -> str:
        return self.pixit(PIXIT_INTERFACE)

    @property
    def uld_wait_sec(self) -> int:
        return self.pixit(PIXIT_WAIT_SEC)

    @property
    def tsr_option_code(self) -> int:
        return self.pixit(PIXIT_TSR_OPTION_CODE)

    @contextlib.asynccontextmanager
    async def emulated_servers(self) -> AsyncIterator["EmulatedServers"]:
        servers = EmulatedServers(link_local_address(self.uld_interface), self.pixit(PIXIT_SERVER_PORT))
        try:
            yield servers
        finally:
            await servers.stop()

    async def wait_for_update(self, server: UldServer, previous_count: int,
                              timeout_sec: Optional[float] = None) -> Optional[srp.ParsedSrpUpdate]:
        """Returns the first update that the server received after `previous_count` updates, or None if none arrives."""
        timeout_sec = self.uld_wait_sec if timeout_sec is None else timeout_sec
        if await wait_until(lambda: len(server.emulator.received_updates) > previous_count, timeout_sec):
            return server.emulator.received_updates[previous_count]
        return None

    async def find_dut_uld_server(self) -> tuple[AdvertisedUldServer, str]:
        """Returns the `_uld._tcp` advertisement of the DUT and its address with the scope."""
        instance = self.pixit(PIXIT_DUT_INSTANCE)
        servers = await discover_uld_servers(timeout=10.0)
        if instance:
            servers = [s for s in servers if s.instance_name.lower().startswith(instance.lower())]
        asserts.assert_equal(len(servers), 1, f"Expected one _uld._tcp advertisement from the DUT, found {servers}")
        server = servers[0]
        link_local = [a for a in server.addresses if ipaddress.ip_address(a).is_link_local]
        asserts.assert_true(link_local, "The DUT advertisement has no link-local address")
        return server, f"{link_local[0]}%{self.uld_interface}"

    def new_uld_client(self, dut_address: str, dut_port: int) -> UldClientEmulator:
        return UldClientEmulator(dut_address, dut_port, timeout=5.0)


class EmulatedServers:
    """Creates emulated ULD servers on the link-local address of the test interface, one UDP port each."""

    def __init__(self, address: str, first_port: int):
        self._address = address
        self._next_port = first_port
        self._servers: list[UldServer] = []

    async def create(self, instance_name: str, **emulator_args) -> UldServer:
        server = UldServer(instance_name, self._address, self._next_port, **emulator_args)
        self._next_port += 1
        await server.start()
        self._servers.append(server)
        return server

    async def stop(self):
        for server in self._servers:
            await server.stop()


def assert_tsr_options(message: dns.message.Message, owner_names: set[dns.name.Name], key_checksum: int, option_code: int) -> bool:
    """Asserts that the TSR options of an mDNS message are correct for the records whose owner name is in `owner_names`.

    Returns False without asserting anything if the message has no record with such an owner name.
    """
    problems = tsr.find_problems(message, owner_names, key_checksum, option_code)
    if problems is None:
        return False
    asserts.assert_false(problems, "; ".join(problems))
    return True

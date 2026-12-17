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

# This test case needs a DUT that implements ULD client functionality and a link on which this host can run
# emulated ULD servers, so it is listed in test_metadata.yaml until the CI can provide both.

import asyncio
import logging

import dns.name
from mobly import asserts
from uld_support import UldTestSupport, assert_tsr_options, uld_pixits

from matter.testing.decorators import async_test_body
from matter.testing.matter_testing import MatterTestCommissionedDevice
from matter.testing.runner import TestStep, default_matter_test_main
from matter.testing.uld import sig0, tsr
from matter.testing.uld.mdns import MdnsSniffer, uld_properties

log = logging.getLogger(__name__)

'''
Purpose
Verify that the DUT renews its registration, recovers when the ULD server loses its state, moves to another ULD
server when the current one goes away, and falls back to mDNS with TSR information when no ULD server is available.

Test Plan
https://github.com/CHIP-Specifications/chip-test-plans/blob/master/src/uld.adoc
'''

LEASE_SEC = 120
LEASE_MARGIN_SEC = 30
MDNS_QUERY_INTERVAL_SEC = 5


class TC_ULD_1_3(UldTestSupport, MatterTestCommissionedDevice):

    def desc_TC_ULD_1_3(self) -> str:
        return "[TC-ULD-1.3] ULD client: Registration lifecycle and fallback to mDNS [DUT - ULD client]"

    def pics_TC_ULD_1_3(self) -> list[str]:
        return ["MCORE.ULD.CLIENT"]

    def steps_TC_ULD_1_3(self) -> list[TestStep]:
        return [
            TestStep("precondition", "DUT is commissioned, its commissioning window is open, and it registered with TH_ULD1."),
            TestStep(1, "TH_ULD1 waits for the lease to approach expiry without sending any message.",
                     "TH_ULD1 receives a refresh SRP Update with the same KEY, host and service names."),
            TestStep(2, "TH_ULD1 discards all registrations and advertises a different seq.",
                     "TH_ULD1 receives an SRP Update with the complete set of Host and Service Descriptions."),
            TestStep(3, "TH_ULD2 advertises a valid _uld._tcp instance with pri=12. "
                     "TH_ULD1 stops answering updates and withdraws its advertisement.",
                     "TH_ULD2 receives an SRP Update from the DUT."),
            TestStep(4, "TH_ULD2 stops answering updates and withdraws its advertisement. "
                     "TH2 queries for _matter._tcp and _matterc._udp using mDNS.",
                     "DUT publishes its services using mDNS with the owner names it registered using SRP."),
            TestStep(5, "TH inspects the mDNS messages that the DUT sent in step 4.",
                     "Each owner name has one TSR option with the key checksum of the DUT KEY."),
            TestStep(6, "TH_ULD1 advertises a valid _uld._tcp instance again and answers updates.",
                     "TH_ULD1 receives an SRP Update from the DUT."),
        ]

    @uld_pixits
    @async_test_body
    async def test_TC_ULD_1_3(self):
        self.step("precondition")
        await self.open_commissioning_window()
        refresh_timeout_sec = LEASE_SEC + LEASE_MARGIN_SEC

        async with self.emulated_servers() as servers:
            th_uld1 = await servers.create("th-uld1", granted_lease=LEASE_SEC, granted_key_lease=LEASE_SEC)
            th_uld2 = await servers.create("th-uld2", granted_lease=LEASE_SEC, granted_key_lease=LEASE_SEC)
            await th_uld1.advertise(uld_properties(version=1, priority=8, seq=1))
            registration = await self.wait_for_update(th_uld1, 0)
            asserts.assert_is_not_none(registration, "DUT did not register with TH_ULD1")

            self.step(1)
            refresh = await self.wait_for_update(th_uld1, 1, refresh_timeout_sec)
            asserts.assert_is_not_none(refresh, "DUT did not refresh its registration before the lease expired")
            asserts.assert_equal(refresh.key_rdata, registration.key_rdata, "The KEY changed")
            asserts.assert_equal(refresh.host_name, registration.host_name, "The host name changed")
            asserts.assert_equal({s.instance_name for s in refresh.services}, {s.instance_name for s in registration.services},
                                 "The service names changed")

            self.step(2)
            updates_before = len(th_uld1.emulator.received_updates)
            th_uld1.emulator.restart()
            await th_uld1.advertise(uld_properties(version=1, priority=8, seq=2))
            reregistration = await self.wait_for_update(th_uld1, updates_before, refresh_timeout_sec)
            asserts.assert_is_not_none(reregistration, "DUT did not register again after the server restarted")
            asserts.assert_equal(set(reregistration.services), set(registration.services),
                                 "The update after the server restart does not have all services")
            asserts.assert_equal(reregistration.addresses, registration.addresses)

            self.step(3)
            await th_uld2.advertise(uld_properties(version=1, priority=12, seq=1))
            th_uld1.emulator.respond = False
            await th_uld1.withdraw()
            moved = await self.wait_for_update(th_uld2, 0, refresh_timeout_sec)
            asserts.assert_is_not_none(moved, "DUT did not register with TH_ULD2 after TH_ULD1 went away")

            self.step(4)
            th_uld2.emulator.respond = False
            await th_uld2.withdraw()
            owner_names = {registration.host_name, *(dns.name.from_text(s.instance_name) for s in registration.services)}
            instance_names = {dns.name.from_text(s.instance_name) for s in registration.services}
            dut_sources = {a for a in registration.addresses if ":" in a}
            sniffer = MdnsSniffer(self.uld_interface)
            await sniffer.start()
            try:
                def dut_messages():
                    return [m for m in sniffer.messages if m.source in dut_sources]

                def published(captured) -> set:
                    return {rrset.name for section in (captured.message.answer, captured.message.additional) for rrset in section}

                deadline = asyncio.get_running_loop().time() + self.uld_wait_sec
                while not any(instance_names <= published(m) for m in dut_messages()):
                    asserts.assert_less(asyncio.get_running_loop().time(), deadline,
                                        "DUT did not publish its services using mDNS after the ULD servers went away")
                    sniffer.send_query("_matter._tcp.local.", "PTR")
                    sniffer.send_query("_matterc._udp.local.", "PTR")
                    await asyncio.sleep(MDNS_QUERY_INTERVAL_SEC)

                self.step(5)
                checksum = tsr.key_checksum(registration.key_rdata[4:])
                checked = [assert_tsr_options(m.message, owner_names, checksum, self.tsr_option_code) for m in dut_messages()]
                asserts.assert_true(any(checked), "None of the DUT mDNS messages has records of the registered names")
            finally:
                sniffer.stop()

            self.step(6)
            updates_before = len(th_uld1.emulator.received_updates)
            th_uld1.emulator.respond = True
            await th_uld1.advertise(uld_properties(version=1, priority=8, seq=3))
            returned = await self.wait_for_update(th_uld1, updates_before, refresh_timeout_sec)
            asserts.assert_is_not_none(returned, "DUT did not register with TH_ULD1 when it came back")
            asserts.assert_true(sig0.verify_message(returned.wire, sig0.public_key_from_key_rdata(returned.key_rdata)))


if __name__ == "__main__":
    default_matter_test_main()

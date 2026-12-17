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

import logging

from mobly import asserts
from uld_support import UldTestSupport, uld_pixits

from matter.testing.decorators import async_test_body
from matter.testing.matter_testing import MatterTestCommissionedDevice
from matter.testing.runner import TestStep, default_matter_test_main
from matter.testing.uld.mdns import uld_properties

log = logging.getLogger(__name__)

'''
Purpose
Verify that the DUT discovers ULD servers using the _uld._tcp mDNS advertisement, ignores invalid
advertisements, selects the most preferred server, and moves its registration when a more preferred
server appears.

Test Plan
https://github.com/CHIP-Specifications/chip-test-plans/blob/master/src/uld.adoc
'''

# Each invalid advertisement leaves out or breaks one thing that a valid _uld._tcp advertisement has.
INVALID_ADVERTISEMENTS = {
    "no seq key": dict(properties=uld_properties(seq=None)),
    "pri=16": dict(properties=uld_properties(priority=16)),
    "v=0": dict(properties=uld_properties(version=0)),
    "no v key": dict(properties=uld_properties(version=None)),
    "no link-local AAAA record": dict(properties=uld_properties(), with_address=False),
}


class TC_ULD_1_1(UldTestSupport, MatterTestCommissionedDevice):

    def desc_TC_ULD_1_1(self) -> str:
        return "[TC-ULD-1.1] ULD client: Server discovery and selection [DUT - ULD client]"

    def pics_TC_ULD_1_1(self) -> list[str]:
        return ["MCORE.ULD.CLIENT"]

    def steps_TC_ULD_1_1(self) -> list[TestStep]:
        return [
            TestStep("precondition", "DUT is commissioned and no ULD server is on the link."),
            TestStep(1, "TH_ULD1 advertises one _uld._tcp instance with an invalid TXT record or address. "
                     "Steps 1 and 2 are repeated for each invalid variant.",
                     "TH_ULD1 advertisement is visible."),
            TestStep(2, "TH_ULD1 waits and then withdraws the advertisement.",
                     "TH_ULD1 receives no DNS Update from the DUT."),
            TestStep(3, "TH_ULD1 advertises a valid _uld._tcp instance with v=1, pri=8, seq=1000.",
                     "TH_ULD1 receives an SRP Update from the DUT and answers NOERROR."),
            TestStep(4, "TH_ULD2 advertises a valid _uld._tcp instance with v=1, pri=4, seq=1.",
                     "TH_ULD2 receives an SRP Update from the DUT with the same Host and Service Descriptions."),
            TestStep(5, "TH_ULD1 replaces its advertisement with v=2, pri=8, seq=1000.",
                     "TH_ULD1 receives an SRP Update from the DUT (a higher v is preferred over a lower pri)."),
        ]

    @uld_pixits
    @async_test_body
    async def test_TC_ULD_1_1(self):
        self.step("precondition")
        async with self.emulated_servers() as servers:
            th_uld1 = await servers.create("th-uld1")
            th_uld2 = await servers.create("th-uld2")

            first_variant = True
            for variant, advertisement in INVALID_ADVERTISEMENTS.items():
                if first_variant:
                    self.step(1)
                log.info("Invalid advertisement variant: %s", variant)
                await th_uld1.advertise(**advertisement)

                if first_variant:
                    self.step(2)
                update = await self.wait_for_update(th_uld1, 0)
                asserts.assert_is_none(update, f"DUT registered with a server that has an invalid advertisement ({variant})")
                await th_uld1.withdraw()
                first_variant = False

            self.step(3)
            await th_uld1.advertise(uld_properties(version=1, priority=8, seq=1000))
            first = await self.wait_for_update(th_uld1, 0)
            asserts.assert_is_not_none(first, "DUT did not register with a valid ULD server")
            asserts.assert_true(first.signature_valid, "The SIG(0) signature of the SRP Update is not valid")

            self.step(4)
            await th_uld2.advertise(uld_properties(version=1, priority=4, seq=1))
            second = await self.wait_for_update(th_uld2, 0)
            asserts.assert_is_not_none(second, "DUT did not move to the server with the lower pri")
            asserts.assert_equal(second.host_name, first.host_name, "Host name differs between the two registrations")
            asserts.assert_equal(second.addresses, first.addresses, "Addresses differ between the two registrations")
            asserts.assert_equal(set(second.services), set(first.services),
                                 "Service Descriptions differ between the two registrations")

            self.step(5)
            updates_before = len(th_uld1.emulator.received_updates)
            await th_uld1.advertise(uld_properties(version=2, priority=8, seq=1000))
            third = await self.wait_for_update(th_uld1, updates_before)
            asserts.assert_is_not_none(third, "DUT did not move to the server with the higher v")


if __name__ == "__main__":
    default_matter_test_main()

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
# an emulated ULD server, so it is listed in test_metadata.yaml until the CI can provide both.

import ipaddress
import logging
import re

import dns.name
from mobly import asserts
from uld_support import UldTestSupport, uld_pixits

from matter.testing.decorators import async_test_body
from matter.testing.matter_testing import MatterTestCommissionedDevice
from matter.testing.runner import TestStep, default_matter_test_main
from matter.testing.uld import sig0
from matter.testing.uld.mdns import uld_properties

log = logging.getLogger(__name__)

'''
Purpose
Verify that the DUT registers its Matter DNS-SD services with a ULD server using a valid, signed SRP
Update that contains the records the DUT would otherwise publish using mDNS.

Test Plan
https://github.com/CHIP-Specifications/chip-test-plans/blob/master/src/uld.adoc
'''

COMMISSIONABLE_INSTANCE = re.compile(r"^[0-9a-f]{16}\._matterc\._udp\.local\.$")
LEASE_GRANTED_SEC = 600


class TC_ULD_1_2(UldTestSupport, MatterTestCommissionedDevice):

    def desc_TC_ULD_1_2(self) -> str:
        return "[TC-ULD-1.2] ULD client: Service registration [DUT - ULD client]"

    def pics_TC_ULD_1_2(self) -> list[str]:
        return ["MCORE.ULD.CLIENT"]

    def steps_TC_ULD_1_2(self) -> list[TestStep]:
        return [
            TestStep("precondition", "DUT is commissioned, its commissioning window is open, and no ULD server is on the link."),
            TestStep(1, "TH_ULD1 advertises a valid _uld._tcp instance with v=1, pri=8, seq=1.",
                     "TH_ULD1 receives an SRP Update for the zone local. and answers NOERROR with a lease of 600 seconds."),
            TestStep(2, "TH_ULD1 inspects the KEY and SIG(0) records of the update.",
                     "KEY is ECDSAP256SHA256 and SIG(0) is the last record and is valid for the KEY."),
            TestStep(3, "TH_ULD1 inspects the Host Description.",
                     "AAAA and A records of the DUT are addresses that are valid on the link."),
            TestStep(4, "TH_ULD1 inspects the Service Descriptions.",
                     "Operational and commissionable service instances with SRV, TXT, PTR and subtype PTR records."),
            TestStep(5, "If the DUT is an ICD, TH_ULD1 inspects the TXT records.", "The TXT records have the ICD key."),
            TestStep(6, "TH_ULD1 inspects the OPT record of the update.",
                     "OPT contains an Update Lease option with a non-zero LEASE."),
        ]

    @uld_pixits
    @async_test_body
    async def test_TC_ULD_1_2(self):
        self.step("precondition")
        await self.open_commissioning_window()
        compressed_fabric_id = self.default_controller.GetCompressedFabricId()
        operational_instance = f"{compressed_fabric_id:016x}-{self.dut_node_id:016x}._matter._tcp.local."
        operational_subtype = f"_i{compressed_fabric_id:016x}._sub._matter._tcp.local."

        async with self.emulated_servers() as servers:
            th_uld1 = await servers.create("th-uld1", granted_lease=LEASE_GRANTED_SEC)

            self.step(1)
            await th_uld1.advertise(uld_properties(version=1, priority=8, seq=1))
            update = await self.wait_for_update(th_uld1, 0)
            asserts.assert_is_not_none(update, "DUT did not send an SRP Update to the ULD server")
            asserts.assert_equal(update.zone, dns.name.from_text("local."), "The update is not for the zone local.")

            self.step(2)
            public_key = sig0.public_key_from_key_rdata(update.key_rdata)  # Raises if the key is not ECDSAP256SHA256
            asserts.assert_equal(update.key_rdata[:2], b"\x00\x00", "The flags of the KEY record are not zero")
            asserts.assert_true(sig0.verify_message(update.wire, public_key), "The SIG(0) signature is not valid for the KEY")

            self.step(3)
            asserts.assert_true(update.addresses, "The Host Description has no address")
            for text in update.addresses:
                address = ipaddress.ip_address(text)
                asserts.assert_false(address.is_loopback or address.is_unspecified or address.is_multicast,
                                     f"Address {text} cannot be reached on the link")

            self.step(4)
            by_name = {dns.name.from_text(s.instance_name): s for s in update.services}
            operational = by_name.get(dns.name.from_text(operational_instance))
            asserts.assert_is_not_none(operational, f"No Service Description for {operational_instance}")
            asserts.assert_equal(operational.service_type, "_matter._tcp.local.")
            asserts.assert_in(operational_subtype, [s.lower() for s in operational.subtypes],
                              "The operational service has no compressed fabric ID subtype")
            commissionable = [s for s in update.services if COMMISSIONABLE_INSTANCE.match(s.instance_name.lower())]
            asserts.assert_equal(len(commissionable), 1, "Expected one commissionable service instance")
            asserts.assert_equal(commissionable[0].service_type, "_matterc._udp.local.")
            asserts.assert_true(commissionable[0].subtypes, "The commissionable service has no subtype")
            for service in update.services:
                for entry in service.txt:
                    asserts.assert_in(b"=", entry, f"TXT entry {entry!r} of {service.instance_name} is not a key=value pair")

            self.step(5)
            if self.check_pics("MCORE.ICD"):
                for service in update.services:
                    asserts.assert_true(any(entry.startswith(b"ICD=") for entry in service.txt),
                                        f"{service.instance_name} has no ICD key in its TXT record")
            else:
                self.mark_current_step_skipped()

            self.step(6)
            asserts.assert_greater(update.lease, 0, "The LEASE of the Update Lease option is zero")
            asserts.assert_equal(update.message.edns, 0, "The update has no EDNS(0) OPT record")


if __name__ == "__main__":
    default_matter_test_main()

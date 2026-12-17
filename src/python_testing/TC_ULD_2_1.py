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

# This test case needs a DUT that implements ULD server functionality, so it is listed in test_metadata.yaml
# until the CI can provide one.

import logging

import dns.rcode
import dns.update
from mobly import asserts
from uld_support import UldTestSupport, uld_pixits

from matter.testing.decorators import async_test_body
from matter.testing.matter_testing import MatterTestCommissionedDevice
from matter.testing.runner import TestStep, default_matter_test_main
from matter.testing.uld import srp
from matter.testing.uld.client_emulator import UldClientEmulator

log = logging.getLogger(__name__)

'''
Purpose
Verify that the DUT advertises itself as a ULD server and processes SRP Update messages, including rejecting
conflicting and non-SRP updates.

Test Plan
https://github.com/CHIP-Specifications/chip-test-plans/blob/master/src/uld.adoc
'''

HOST = "th-host.local."
SERVICE = srp.SrpService("th-svc._test._tcp.local.", "_test._tcp.local.", 8080, (b"a=1",))
CHANGED_SERVICE = srp.SrpService("th-svc._test._tcp.local.", "_test._tcp.local.", 8080, (b"a=2",))
LEASE_SEC = 600
KEY_LEASE_SEC = 1200


class TC_ULD_2_1(UldTestSupport, MatterTestCommissionedDevice):

    def desc_TC_ULD_2_1(self) -> str:
        return "[TC-ULD-2.1] ULD server: Advertisement and SRP registration [DUT - ULD server]"

    def pics_TC_ULD_2_1(self) -> list[str]:
        return ["MCORE.ULD.SERVER"]

    def steps_TC_ULD_2_1(self) -> list[TestStep]:
        return [
            TestStep("precondition", "DUT is commissioned and its ULD server is running."),
            TestStep(1, "TH browses for _uld._tcp.local. using mDNS and resolves the DUT instance.",
                     "SRV port 53, v=1, pri 0 to 15, seq 0 to 4294967295 and a link-local AAAA record."),
            TestStep(2, "TH sends a valid SRP Update with an Update Lease option to the DUT.",
                     "NOERROR with an Update Lease option that is not zero and not larger than requested."),
            TestStep(3, "TH sends a valid SRP Update with a changed TXT record, then queries the TXT record.",
                     "NOERROR, and the query response has the changed TXT record."),
            TestStep(4, "TH2 sends a valid SRP Update using key K2 for the same host name.", "YXDOMAIN."),
            TestStep(5, "TH sends a plain RFC 2136 update to the zone local. without KEY, SIG(0) or Update Lease option.",
                     "REFUSED."),
            TestStep(6, "TH sends an SRP Update that removes the host and with it the service, then queries the PTR record.",
                     "NOERROR, and the query response does not have the service instance."),
        ]

    @uld_pixits
    @async_test_body
    async def test_TC_ULD_2_1(self):
        self.step("precondition")
        advertisement, dut_address = await self.find_dut_uld_server()

        self.step(1)
        properties = advertisement.properties
        asserts.assert_equal(advertisement.port, 53, "The SRV port of the advertisement is not 53")
        asserts.assert_equal(properties.get("v"), "1", "The v key is not 1")
        asserts.assert_true(properties.get("pri", "").isdecimal() and 0 <= int(properties["pri"]) <= 15,
                            "The pri key is not a number from 0 to 15")
        asserts.assert_true(properties.get("seq", "").isdecimal() and int(properties["seq"]) <= 0xFFFFFFFF,
                            "The seq key is not a number from 0 to 4294967295")

        th = self.new_uld_client(dut_address, advertisement.port)
        th2 = UldClientEmulator(dut_address, advertisement.port, timeout=5.0)

        self.step(2)
        response = await th.register(HOST, ["fe80::1234"], [SERVICE], lease=LEASE_SEC, key_lease=KEY_LEASE_SEC)
        asserts.assert_is_not_none(response, "DUT did not answer the SRP Update")
        asserts.assert_equal(response.rcode(), dns.rcode.NOERROR, "The SRP Update was not accepted")
        granted = srp.get_update_lease(response)
        asserts.assert_is_not_none(granted, "The response has no Update Lease option")
        lease, key_lease = granted
        asserts.assert_true(0 < lease <= LEASE_SEC, f"Granted LEASE {lease} is zero or larger than requested")
        asserts.assert_true(0 < key_lease <= KEY_LEASE_SEC, f"Granted KEY-LEASE {key_lease} is zero or larger than requested")

        self.step(3)
        response = await th.register(HOST, ["fe80::1234"], [CHANGED_SERVICE], lease=LEASE_SEC, key_lease=KEY_LEASE_SEC)
        asserts.assert_equal(response.rcode(), dns.rcode.NOERROR, "The SRP Update with a changed TXT record was not accepted")
        answer = await th.query(CHANGED_SERVICE.instance_name, "TXT")
        asserts.assert_is_not_none(answer, "DUT did not answer the TXT query")
        asserts.assert_equal([tuple(r.strings) for rrset in answer.answer for r in rrset], [CHANGED_SERVICE.txt],
                             "The TXT record is not the changed one")

        self.step(4)
        response = await th2.register(HOST, ["fe80::5678"], [], lease=LEASE_SEC, key_lease=KEY_LEASE_SEC)
        asserts.assert_is_not_none(response, "DUT did not answer the conflicting SRP Update")
        asserts.assert_equal(response.rcode(), dns.rcode.YXDOMAIN, "A host name owned by another key was not rejected")

        self.step(5)
        update = dns.update.UpdateMessage("local.")
        update.add("plain-host.local.", 120, "AAAA", "fe80::9999")
        response = await th.send(update.to_wire())
        asserts.assert_is_not_none(response, "DUT did not answer the plain update")
        asserts.assert_equal(response.rcode(), dns.rcode.REFUSED, "A plain update for local. was not refused")

        self.step(6)
        response = await th.remove_host(HOST)
        asserts.assert_equal(response.rcode(), dns.rcode.NOERROR, "The removal of the service and the host was not accepted")
        answer = await th.query(CHANGED_SERVICE.service_type, "PTR")
        asserts.assert_is_not_none(answer, "DUT did not answer the PTR query")
        targets = [r.target.to_text() for rrset in answer.answer for r in rrset]
        asserts.assert_not_in(CHANGED_SERVICE.instance_name, targets, "The removed service is still registered")


if __name__ == "__main__":
    default_matter_test_main()

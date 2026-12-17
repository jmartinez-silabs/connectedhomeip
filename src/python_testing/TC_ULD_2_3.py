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

import asyncio
import logging

import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
from mobly import asserts
from uld_support import UldTestSupport, link_local_address, uld_pixits

from matter.testing.decorators import async_test_body
from matter.testing.matter_testing import MatterTestCommissionedDevice
from matter.testing.runner import TestStep, default_matter_test_main
from matter.testing.uld import srp
from matter.testing.uld.mdns import ULD_SERVICE_TYPE, MdnsAdvertiser, uld_properties

log = logging.getLogger(__name__)

'''
Purpose
Verify that the DUT answers unicast DNS queries for .local. using the union of the services registered using SRP
and the services published by other Nodes using mDNS, including the list of ULD servers on the link.

Test Plan
https://github.com/CHIP-Specifications/chip-test-plans/blob/master/src/uld.adoc
'''

HOST = "th-host.local."
SERVICE = srp.SrpService("th-svc._test._tcp.local.", "_test._tcp.local.", 8080, (b"a=1",))
MDNS_SERVICE_TYPE = "_test._tcp.local."
MDNS_INSTANCE = "th2-svc"
MDNS_PORT = 9090
MDNS_ULD_INSTANCE = "th2-uld"
MAX_MDNS_TTL_SEC = 10
MDNS_SETTLE_SEC = 5


def records_of(response: dns.message.Message, rdtype: int) -> list:
    """Returns (owner name, TTL, rdata) of the records of the type in the answer and additional sections."""
    return [(rrset.name, rrset.ttl, rdata) for section in (response.answer, response.additional)
            for rrset in section if rrset.rdtype == rdtype for rdata in rrset]


class TC_ULD_2_3(UldTestSupport, MatterTestCommissionedDevice):

    def desc_TC_ULD_2_3(self) -> str:
        return "[TC-ULD-2.3] ULD server: Discovery Proxy [DUT - ULD server]"

    def pics_TC_ULD_2_3(self) -> list[str]:
        return ["MCORE.ULD.SERVER"]

    def steps_TC_ULD_2_3(self) -> list[TestStep]:
        return [
            TestStep("precondition", "DUT is commissioned and its ULD server is running."),
            TestStep(1, "TH registers a service using SRP. TH2 publishes a service and a _uld._tcp instance using mDNS.",
                     "DUT accepts the registration."),
            TestStep(2, "TH sends a unicast DNS query for the PTR record of the service type to the DUT.",
                     "One PTR record for each instance, no duplicates, with SRV, TXT and AAAA records for both."),
            TestStep(3, "TH queries the SRV and TXT records of both instances.",
                     "NOERROR, matching data, and a TTL of at most 10 seconds for the instance that TH2 published."),
            TestStep(4, "TH queries the PTR record of _uld._tcp.local.",
                     "PTR records for the DUT and TH2 _uld._tcp instances, with SRV, TXT and AAAA records for both."),
        ]

    @uld_pixits
    @async_test_body
    async def test_TC_ULD_2_3(self):
        self.step("precondition")
        advertisement, dut_address = await self.find_dut_uld_server()
        th2_address = link_local_address(self.uld_interface).split("%")[0]

        th2_service = MdnsAdvertiser(MDNS_SERVICE_TYPE, MDNS_INSTANCE, MDNS_PORT, [th2_address], {"b": "2"})
        th2_uld = MdnsAdvertiser(ULD_SERVICE_TYPE, MDNS_ULD_INSTANCE, 53, [th2_address], uld_properties(1, 8, 1))
        try:
            self.step(1)
            th = self.new_uld_client(dut_address, advertisement.port)
            response = await th.register(HOST, ["fe80::1234"], [SERVICE])
            asserts.assert_is_not_none(response, "DUT did not answer the SRP Update")
            asserts.assert_equal(response.rcode(), dns.rcode.NOERROR, "The SRP Update was not accepted")
            await th2_service.start()
            await th2_uld.start()
            await asyncio.sleep(MDNS_SETTLE_SEC)

            self.step(2)
            response = await th.query(MDNS_SERVICE_TYPE, "PTR")
            asserts.assert_is_not_none(response, "DUT did not answer the PTR query")
            asserts.assert_equal(response.rcode(), dns.rcode.NOERROR)
            targets = sorted(rdata.target.to_text().lower() for _, _, rdata in records_of(response, dns.rdatatype.PTR))
            asserts.assert_equal(targets, sorted([SERVICE.instance_name, f"{MDNS_INSTANCE}.{MDNS_SERVICE_TYPE}"]),
                                 "The PTR records are not one for each instance")
            for rdtype in (dns.rdatatype.SRV, dns.rdatatype.TXT):
                asserts.assert_equal(len({name for name, _, _ in records_of(response, rdtype)}), 2,
                                     f"Expected {dns.rdatatype.to_text(rdtype)} records for both instances")

            self.step(3)
            ttls = {}
            for instance in (SERVICE.instance_name, f"{MDNS_INSTANCE}.{MDNS_SERVICE_TYPE}"):
                for rdtype in ("SRV", "TXT"):
                    answer = await th.query(instance, rdtype)
                    asserts.assert_is_not_none(answer, f"DUT did not answer the {rdtype} query for {instance}")
                    asserts.assert_equal(answer.rcode(), dns.rcode.NOERROR, f"{rdtype} query for {instance} failed")
                    asserts.assert_true(answer.answer, f"No {rdtype} record for {instance}")
                    ttls[(instance, rdtype)] = answer.answer[0].ttl
                    if rdtype == "SRV" and instance.startswith(MDNS_INSTANCE):
                        asserts.assert_equal(answer.answer[0][0].port, MDNS_PORT, "The SRV port differs from the published one")
                    if rdtype == "SRV" and instance == SERVICE.instance_name:
                        asserts.assert_equal(answer.answer[0][0].port, SERVICE.port, "The SRV port differs from the registered one")
            for (instance, rdtype), ttl in ttls.items():
                if instance.startswith(MDNS_INSTANCE):
                    asserts.assert_less_equal(ttl, MAX_MDNS_TTL_SEC, f"TTL of the mDNS {rdtype} record is larger than 10 seconds")

            self.step(4)
            response = await th.query(ULD_SERVICE_TYPE, "PTR")
            asserts.assert_is_not_none(response, "DUT did not answer the _uld._tcp PTR query")
            instances = {rdata.target.to_text().lower() for _, _, rdata in records_of(response, dns.rdatatype.PTR)}
            asserts.assert_in(f"{MDNS_ULD_INSTANCE}.{ULD_SERVICE_TYPE}", instances, "The TH2 _uld._tcp instance is missing")
            asserts.assert_in(advertisement.instance_name.lower(), instances, "The DUT _uld._tcp instance is missing")
            for rdtype in (dns.rdatatype.SRV, dns.rdatatype.TXT):
                asserts.assert_greater_equal(len({name for name, _, _ in records_of(response, rdtype)}), 2,
                                             f"Expected {dns.rdatatype.to_text(rdtype)} records for both instances")
            asserts.assert_true(records_of(response, dns.rdatatype.AAAA), "The response has no AAAA record")

            await th.remove_host(HOST)
        finally:
            await th2_service.stop()
            await th2_uld.stop()


if __name__ == "__main__":
    default_matter_test_main()

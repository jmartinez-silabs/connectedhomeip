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

import dns.name
import dns.rcode
import dns.rdatatype
from mobly import asserts
from uld_support import UldTestSupport, assert_tsr_options, uld_pixits, wait_until

from matter.testing.decorators import async_test_body
from matter.testing.matter_testing import MatterTestCommissionedDevice
from matter.testing.runner import TestStep, default_matter_test_main
from matter.testing.uld import srp, tsr
from matter.testing.uld.mdns import MdnsSniffer

log = logging.getLogger(__name__)

'''
Purpose
Verify that the DUT publishes the services registered using SRP on the link using mDNS, so that a Node that
supports only mDNS can discover them.

Test Plan
https://github.com/CHIP-Specifications/chip-test-plans/blob/master/src/uld.adoc
'''

HOST = "th-host.local."
SERVICE = srp.SrpService("th-svc._test._tcp.local.", "_test._tcp.local.", 8080, (b"a=1",))
ADMIN_SERVICES = ("_dnssd-srp._tcp.local.", "_dnssd-srp-tls._tcp.local.", "_dns-push-tls._tcp.local.")
MDNS_QUERY_INTERVAL_SEC = 3
QUIET_PERIOD_SEC = 10


class TC_ULD_2_2(UldTestSupport, MatterTestCommissionedDevice):

    def desc_TC_ULD_2_2(self) -> str:
        return "[TC-ULD-2.2] ULD server: Advertising Proxy [DUT - ULD server]"

    def pics_TC_ULD_2_2(self) -> list[str]:
        return ["MCORE.ULD.SERVER"]

    def steps_TC_ULD_2_2(self) -> list[TestStep]:
        return [
            TestStep("precondition", "DUT is commissioned and its ULD server is running."),
            TestStep(1, "TH registers the host and the service instance using a valid SRP Update.",
                     "DUT accepts the registration."),
            TestStep(2, "TH2 queries for the service using mDNS and resolves the instance.",
                     "TH2 discovers the instance, and the SRV, TXT and AAAA records match the registration."),
            TestStep(3, "TH inspects the mDNS messages that the DUT sent in step 2.",
                     "Each owner name has one TSR option with the key checksum of the TH key."),
            TestStep(4, "TH2 queries using mDNS for the SRP, SRP TLS and DNS Push services.",
                     "DUT does not answer these queries."),
            TestStep(5, "TH removes the host and the service. TH2 queries for the service using mDNS.",
                     "DUT sends goodbye records, and TH2 does not discover the instance."),
        ]

    @uld_pixits
    @async_test_body
    async def test_TC_ULD_2_2(self):
        self.step("precondition")
        advertisement, dut_address = await self.find_dut_uld_server()
        dut_source = dut_address.split("%")[0]
        instance = dns.name.from_text(SERVICE.instance_name)
        owner_names = {dns.name.from_text(HOST), instance}

        sniffer = MdnsSniffer(self.uld_interface)
        await sniffer.start()
        try:
            def dut_messages():
                return sniffer.messages_from(dut_source)

            def dut_published(name: dns.name.Name, rdtype: str) -> bool:
                return any(rrset.name == name and dns.rdatatype.to_text(rrset.rdtype) == rdtype
                           for m in dut_messages() for section in (m.message.answer, m.message.additional) for rrset in section)

            async def query_until(predicate, queries: list[tuple[str, str]], timeout_sec: float) -> bool:
                deadline = asyncio.get_running_loop().time() + timeout_sec
                while not predicate():
                    if asyncio.get_running_loop().time() >= deadline:
                        return False
                    for name, rdtype in queries:
                        sniffer.send_query(name, rdtype)
                    await asyncio.sleep(MDNS_QUERY_INTERVAL_SEC)
                return True

            self.step(1)
            th = self.new_uld_client(dut_address, advertisement.port)
            response = await th.register(HOST, ["fe80::1234"], [SERVICE])
            asserts.assert_is_not_none(response, "DUT did not answer the SRP Update")
            asserts.assert_equal(response.rcode(), dns.rcode.NOERROR, "The SRP Update was not accepted")

            self.step(2)
            service_type = dns.name.from_text(SERVICE.service_type)
            expected = [(service_type, "PTR"), (instance, "SRV"), (instance, "TXT"), (dns.name.from_text(HOST), "AAAA")]
            found = await query_until(lambda: all(dut_published(name, rdtype) for name, rdtype in expected),
                                      [(name.to_text(), rdtype) for name, rdtype in expected], self.uld_wait_sec)
            asserts.assert_true(found, "DUT did not publish the registered service using mDNS")
            srv = [r for m in dut_messages() for s in (m.message.answer, m.message.additional) for rrset in s
                   if rrset.name == instance and rrset.rdtype == dns.rdatatype.SRV for r in rrset][0]
            asserts.assert_equal((srv.port, srv.target), (SERVICE.port, dns.name.from_text(HOST)), "The SRV record differs")

            self.step(3)
            checksum = tsr.key_checksum(th.key_rdata[4:])
            checked = [assert_tsr_options(m.message, owner_names, checksum, self.tsr_option_code) for m in dut_messages()]
            asserts.assert_true(any(checked), "None of the DUT mDNS messages has records of the registered names")

            self.step(4)
            messages_before = len(dut_messages())
            for name in ADMIN_SERVICES:
                sniffer.send_query(name, "PTR")
            await asyncio.sleep(QUIET_PERIOD_SEC)
            admin_names = {dns.name.from_text(n) for n in ADMIN_SERVICES}
            for captured in dut_messages()[messages_before:]:
                published = {rrset.name for s in (captured.message.answer, captured.message.additional) for rrset in s}
                asserts.assert_false(published & admin_names, "DUT published an administrative service using mDNS")

            self.step(5)
            response = await th.remove_host(HOST)
            asserts.assert_equal(response.rcode(), dns.rcode.NOERROR, "The removal was not accepted")

            def goodbye_seen() -> bool:
                return any(rrset.name == instance and rrset.ttl == 0 for m in dut_messages()
                           for s in (m.message.answer, m.message.additional) for rrset in s)

            asserts.assert_true(await wait_until(goodbye_seen, self.uld_wait_sec), "DUT did not send goodbye records")
            messages_before = len(dut_messages())
            sniffer.send_query(SERVICE.service_type, "PTR")
            await asyncio.sleep(QUIET_PERIOD_SEC)
            for captured in dut_messages()[messages_before:]:
                for rrset in captured.message.answer:
                    asserts.assert_false(rrset.name == dns.name.from_text(SERVICE.service_type) and rrset.ttl > 0,
                                         "DUT still publishes the removed service")
        finally:
            sniffer.stop()


if __name__ == "__main__":
    default_matter_test_main()

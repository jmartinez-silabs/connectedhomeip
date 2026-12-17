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

"""Unit tests for the ULD test harness (matter.testing.uld).

The harness stands in for devices under test, so its own behavior has to be pinned down here:
a harness that accepts a malformed SRP Update would hide bugs in the device under test.
"""

import unittest

import dns.edns
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdatatype
import dns.rrset
import dns.update

from matter.testing.uld import sig0, srp, tsr
from matter.testing.uld.client_emulator import UldClientEmulator
from matter.testing.uld.server_emulator import UldServerEmulator

HOST = "th-host.local."
SERVICE = srp.SrpService(
    instance_name="th-svc._test._tcp.local.", service_type="_test._tcp.local.", port=8080, txt=(b"a=1", b"b=2"),
    subtypes=("_I1234._sub._test._tcp.local.",))


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class TestSig0(unittest.TestCase):

    def setUp(self):
        self.key = sig0.generate_private_key()

    def _update(self, **kwargs) -> bytes:
        return srp.build_srp_update("local.", HOST, ["fe80::1"], [SERVICE], self.key, **kwargs)

    def test_signed_update_verifies(self):
        self.assertTrue(sig0.verify_message(self._update(), self.key.public_key()))

    def test_signature_is_last_record_and_raw_p256(self):
        wire = self._update()
        sig = sig0.parse_sig0(wire)
        self.assertIsNotNone(sig)
        self.assertEqual(len(sig.signature), 64)
        self.assertEqual(sig.key_tag, sig0.key_tag(sig0.key_rdata(self.key.public_key())))
        self.assertEqual(sig.signer_name.to_text(), HOST)

    def test_other_key_does_not_verify(self):
        self.assertFalse(sig0.verify_message(self._update(), sig0.generate_private_key().public_key()))

    def test_modified_message_does_not_verify(self):
        wire = bytearray(self._update())
        wire[40] ^= 0x01
        self.assertFalse(sig0.verify_message(bytes(wire), self.key.public_key()))

    def test_unsigned_message_has_no_sig0(self):
        wire = self._update(sign=False)
        self.assertIsNone(sig0.parse_sig0(wire))
        self.assertFalse(sig0.verify_message(wire, self.key.public_key()))

    def test_validity_period_is_checked_only_when_requested(self):
        wire = sig0.sign_message(self._update(sign=False), dns.name.from_text(HOST), self.key, inception=100, expiration=200)
        self.assertTrue(sig0.verify_message(wire, self.key.public_key()))
        self.assertTrue(sig0.verify_message(wire, self.key.public_key(), now=150))
        self.assertFalse(sig0.verify_message(wire, self.key.public_key(), now=201))

    def test_key_record_round_trip(self):
        rdata = sig0.key_rdata(self.key.public_key())
        self.assertEqual(rdata[:4], bytes([0, 0, 3, 13]))
        self.assertEqual(sig0.public_key_bytes(sig0.public_key_from_key_rdata(rdata)), rdata[4:])
        with self.assertRaises(ValueError):
            sig0.public_key_from_key_rdata(rdata[:-1])


class TestSrpParsing(unittest.TestCase):

    def setUp(self):
        self.key = sig0.generate_private_key()

    def test_update_round_trip(self):
        wire = srp.build_srp_update("local.", HOST, ["fe80::1", "192.0.2.1"], [SERVICE], self.key, lease=120, key_lease=300)
        parsed = srp.parse_srp_update(wire)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.host_name.to_text(), HOST)
        self.assertEqual(parsed.addresses, ("fe80::1", "192.0.2.1"))
        self.assertEqual((parsed.lease, parsed.key_lease), (120, 300))
        self.assertEqual(parsed.services, (SERVICE,))
        self.assertTrue(parsed.signature_valid)

    def test_host_removal(self):
        parsed = srp.parse_srp_update(srp.build_srp_host_removal("local.", HOST, self.key, key_lease=300))
        self.assertIsNotNone(parsed)
        self.assertEqual((parsed.lease, parsed.key_lease, parsed.addresses, parsed.services), (0, 300, (), ()))

    def test_service_removal(self):
        wire = srp.build_srp_update("local.", HOST, ["fe80::1"], [], self.key, removed_services=[SERVICE])
        parsed = srp.parse_srp_update(wire)
        self.assertEqual([name.to_text() for name in parsed.removed_instances], [SERVICE.instance_name])

    def test_update_without_lease_option_is_not_srp(self):
        update = dns.update.UpdateMessage("local.")
        update.delete(HOST)
        update.add(HOST, 120, "AAAA", "fe80::1")
        self.assertIsNone(srp.parse_srp_update(update.to_wire()))

    def test_plain_update_with_lease_option_is_not_srp(self):
        update = dns.update.UpdateMessage("local.")
        update.add(HOST, 120, "AAAA", "fe80::1")
        update.use_edns(0, 0, 1232, options=[srp.update_lease_option(120, 300)])
        self.assertIsNone(srp.parse_srp_update(update.to_wire()))

    def test_key_lease_shorter_than_lease_is_not_srp(self):
        wire = srp.build_srp_update("local.", HOST, ["fe80::1"], [SERVICE], self.key, lease=300, key_lease=120)
        self.assertIsNone(srp.parse_srp_update(wire))

    def test_srv_target_must_be_the_host(self):
        update = dns.update.UpdateMessage("local.")
        update.add(SERVICE.service_type, 120, "PTR", SERVICE.instance_name)
        update.delete(SERVICE.instance_name)
        update.add(SERVICE.instance_name, 120, "SRV", "0 0 80 other.local.")
        update.add(SERVICE.instance_name, 120, "TXT", "a=1")
        update.delete(HOST)
        update.add(HOST, 120, "AAAA", "fe80::1")
        update.use_edns(0, 0, 1232, options=[srp.update_lease_option(120, 300)])
        self.assertIsNone(srp.parse_srp_update(update.to_wire()))

    def test_update_lease_option_with_four_bytes_applies_to_keys(self):
        update = dns.update.UpdateMessage("local.")
        update.use_edns(0, 0, 1232, options=[srp.update_lease_option(120)])
        self.assertEqual(srp.get_update_lease(dns.message.from_wire(update.to_wire())), (120, 120))


class TestTsr(unittest.TestCase):

    def test_key_checksum_adds_32_bit_words(self):
        self.assertEqual(tsr.key_checksum(bytes.fromhex("00000001 00000002 ffffffff 00000003".replace(" ", ""))), 5)

    def test_key_checksum_requires_whole_words(self):
        with self.assertRaises(ValueError):
            tsr.key_checksum(b"\x00\x01\x02")

    def test_option_round_trip(self):
        option = tsr.TsrOption(rr_index=3, key_checksum=0xDEADBEEF, time_offset=42)
        message = dns.message.make_query("host.local.", "AAAA")
        message.use_edns(0, 0, 1232, options=[tsr.to_option(option), dns.edns.GenericOption(2, b"\x00" * 4)])
        self.assertEqual(tsr.from_message(dns.message.from_wire(message.to_wire())), [option])

    def _mdns_response(self, options: list[tsr.TsrOption]) -> dns.message.Message:
        response = dns.message.make_response(dns.message.make_query("_test._tcp.local.", "PTR"))
        response.answer.append(dns.rrset.from_text("_test._tcp.local.", 120, "IN", "PTR", SERVICE.instance_name))
        response.additional.append(dns.rrset.from_text(SERVICE.instance_name, 120, "IN", "SRV", f"0 0 8080 {HOST}"))
        response.additional.append(dns.rrset.from_text(HOST, 120, "IN", "AAAA", "fe80::1"))
        response.use_edns(0, 0, 1232, options=[tsr.to_option(option) for option in options])
        return dns.message.from_wire(response.to_wire())

    def test_find_problems_accepts_one_correct_option_per_owner_name(self):
        # Records in message order: PTR (0), SRV (1), AAAA (2)
        message = self._mdns_response([tsr.TsrOption(1, 0x1234, 5), tsr.TsrOption(2, 0x1234, 5)])
        names = {dns.name.from_text(SERVICE.instance_name), dns.name.from_text(HOST)}
        self.assertEqual(tsr.find_problems(message, names, 0x1234), [])

    def test_find_problems_reports_missing_and_wrong_options(self):
        message = self._mdns_response([tsr.TsrOption(1, 0x9999, 5)])
        names = {dns.name.from_text(SERVICE.instance_name), dns.name.from_text(HOST)}
        problems = tsr.find_problems(message, names, 0x1234)
        self.assertEqual(len(problems), 2)

    def test_find_problems_reports_two_options_for_one_name(self):
        message = self._mdns_response([tsr.TsrOption(1, 0x1234, 5), tsr.TsrOption(1, 0x1234, 6)])
        self.assertEqual(len(tsr.find_problems(message, {dns.name.from_text(SERVICE.instance_name)}, 0x1234)), 1)

    def test_find_problems_ignores_messages_without_the_names(self):
        message = self._mdns_response([])
        self.assertIsNone(tsr.find_problems(message, {dns.name.from_text("other.local.")}, 0x1234))


class TestUldServerEmulator(unittest.IsolatedAsyncioTestCase):

    async def asyncSetUp(self):
        self.clock = FakeClock()
        self.server = UldServerEmulator(clock=self.clock)
        await self.server.start("127.0.0.1")
        self.client = UldClientEmulator("127.0.0.1", self.server.port, timeout=1.0)
        self.addCleanup(self.server.stop)

    async def _register(self, **kwargs) -> dns.message.Message:
        response = await self.client.register(HOST, ["fe80::1"], [SERVICE], **kwargs)
        self.assertIsNotNone(response)
        return response

    async def test_registration_is_granted_and_visible(self):
        response = await self._register(lease=120, key_lease=300)
        self.assertEqual(response.rcode(), dns.rcode.NOERROR)
        self.assertEqual(srp.get_update_lease(response), (120, 300))
        self.assertEqual([s.instance_name for s in self.server.services()], [SERVICE.instance_name])

        ptr = await self.client.query(SERVICE.service_type, "PTR")
        self.assertEqual([r.target.to_text() for r in ptr.answer[0]], [SERVICE.instance_name])
        subtype = await self.client.query(SERVICE.subtypes[0], "PTR")
        self.assertEqual(len(subtype.answer), 1)
        srv = await self.client.query(SERVICE.instance_name, "SRV")
        self.assertEqual((srv.answer[0][0].port, srv.answer[0][0].target.to_text()), (8080, HOST))
        txt = await self.client.query(SERVICE.instance_name, "TXT")
        self.assertEqual(tuple(txt.answer[0][0].strings), SERVICE.txt)
        aaaa = await self.client.query(HOST, "AAAA")
        self.assertEqual(aaaa.answer[0][0].address, "fe80::1")

    async def test_granted_lease_overrides_requested(self):
        self.server.granted_lease = 60
        self.server.granted_key_lease = 90
        self.assertEqual(srp.get_update_lease(await self._register(lease=120, key_lease=300)), (60, 90))

    async def test_registration_expires_with_lease(self):
        await self._register(lease=120, key_lease=300)
        self.clock.now += 121
        self.assertEqual(self.server.services(), [])
        ptr = await self.client.query(SERVICE.service_type, "PTR")
        self.assertEqual(ptr.answer, [])

    async def test_refresh_extends_lease(self):
        await self._register(lease=120, key_lease=300)
        self.clock.now += 100
        await self._register(lease=120, key_lease=300)
        self.clock.now += 100
        self.assertEqual(len(self.server.services()), 1)

    async def test_invalid_signature_is_refused(self):
        wire = bytearray(srp.build_srp_update("local.", HOST, ["fe80::1"], [SERVICE], self.client.private_key))
        wire[-1] ^= 0x01
        response = await self.client.send(bytes(wire))
        self.assertEqual(response.rcode(), dns.rcode.REFUSED)
        self.assertEqual(self.server.services(), [])

    async def test_unsigned_update_is_refused(self):
        wire = srp.build_srp_update("local.", HOST, ["fe80::1"], [SERVICE], self.client.private_key, sign=False)
        self.assertEqual((await self.client.send(wire)).rcode(), dns.rcode.REFUSED)

    async def test_plain_update_is_refused(self):
        update = dns.update.UpdateMessage("local.")
        update.add(HOST, 120, "AAAA", "fe80::1")
        self.assertEqual((await self.client.send(update.to_wire())).rcode(), dns.rcode.REFUSED)

    async def test_other_zone_is_not_in_zone(self):
        wire = srp.build_srp_update("example.com.", HOST, ["fe80::1"], [SERVICE], self.client.private_key)
        self.assertEqual((await self.client.send(wire)).rcode(), dns.rcode.NOTZONE)

    async def test_name_owned_by_other_key_is_a_conflict(self):
        await self._register()
        other = UldClientEmulator("127.0.0.1", self.server.port, timeout=1.0)
        response = await other.register(HOST, ["fe80::2"], [])
        self.assertEqual(response.rcode(), dns.rcode.YXDOMAIN)
        response = await other.register("other-host.local.", ["fe80::2"], [SERVICE])
        self.assertEqual(response.rcode(), dns.rcode.YXDOMAIN)
        self.assertEqual(self.server.registrations(), {dns.name.from_text(HOST): ("fe80::1",)})

    async def test_host_removal_removes_services_and_keeps_name_reserved(self):
        await self._register(lease=120, key_lease=300)
        self.assertEqual((await self.client.remove_host(HOST, key_lease=300)).rcode(), dns.rcode.NOERROR)
        self.assertEqual(self.server.services(), [])
        other = UldClientEmulator("127.0.0.1", self.server.port, timeout=1.0)
        self.assertEqual((await other.register(HOST, ["fe80::2"], [])).rcode(), dns.rcode.YXDOMAIN)

    async def test_service_removal_keeps_other_services(self):
        other_service = srp.SrpService("other._test._tcp.local.", "_test._tcp.local.", 9090)
        await self.client.register(HOST, ["fe80::1"], [SERVICE, other_service])
        response = await self.client.register(HOST, ["fe80::1"], [], removed_services=[SERVICE])
        self.assertEqual(response.rcode(), dns.rcode.NOERROR)
        self.assertEqual([s.instance_name for s in self.server.services()], [other_service.instance_name])

    async def test_restart_forgets_registrations(self):
        await self._register()
        self.server.restart()
        self.assertEqual(self.server.services(), [])

    async def test_server_can_stay_silent(self):
        self.server.respond = False
        self.assertIsNone(await self.client.register(HOST, ["fe80::1"], [SERVICE]))
        self.assertEqual(len(self.server.received_updates), 1)

    async def test_all_received_messages_are_kept(self):
        await self._register()
        await self.client.query(HOST, "AAAA")
        self.assertEqual(len(self.server.received_messages), 2)
        self.assertEqual(len(self.server.received_updates), 1)


if __name__ == "__main__":
    unittest.main()

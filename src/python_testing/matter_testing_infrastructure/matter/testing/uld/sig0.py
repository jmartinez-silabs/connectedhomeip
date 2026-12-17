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

"""SIG(0) (RFC 2931) signing and verification of DNS messages with ECDSA P-256 keys (RFC 6605).

dnspython only supports TSIG for message signatures, so SIG(0) is implemented here. The wire
format is parsed by hand so that verification is independent of the code under test.
"""

import struct
import time
from dataclasses import dataclass
from typing import Optional

import dns.name
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

ALGORITHM_ECDSAP256SHA256 = 13
KEY_PROTOCOL_DNSSEC = 3
COORDINATE_SIZE = 32
PUBLIC_KEY_SIZE = 2 * COORDINATE_SIZE
SIGNATURE_SIZE = 2 * COORDINATE_SIZE

RDTYPE_SIG = 24
RDCLASS_ANY = 255

_HEADER_SIZE = 12
_ARCOUNT_OFFSET = 10
_RR_FIXED_SIZE = 10  # TYPE, CLASS, TTL and RDLENGTH
_SIG_FIXED_RDATA_SIZE = 18  # type covered .. key tag, before the signer name


def generate_private_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def public_key_bytes(public_key: ec.EllipticCurvePublicKey) -> bytes:
    """Returns X || Y, the public key field of a KEY record (RFC 6605 Section 4)."""
    numbers = public_key.public_numbers()
    return numbers.x.to_bytes(COORDINATE_SIZE, "big") + numbers.y.to_bytes(COORDINATE_SIZE, "big")


def key_rdata(public_key: ec.EllipticCurvePublicKey) -> bytes:
    """Returns the RDATA of a KEY record. Flags are zero as required by RFC 9665 Section 3.2.5.1."""
    return struct.pack("!HBB", 0, KEY_PROTOCOL_DNSSEC, ALGORITHM_ECDSAP256SHA256) + public_key_bytes(public_key)


def public_key_from_key_rdata(rdata: bytes) -> ec.EllipticCurvePublicKey:
    """Raises ValueError if the KEY record does not hold an ECDSA P-256 key."""
    if len(rdata) != 4 + PUBLIC_KEY_SIZE:
        raise ValueError("KEY record has an unexpected length")
    _, protocol, algorithm = struct.unpack_from("!HBB", rdata)
    if protocol != KEY_PROTOCOL_DNSSEC or algorithm != ALGORITHM_ECDSAP256SHA256:
        raise ValueError("KEY record is not an ECDSAP256SHA256 key")
    x = int.from_bytes(rdata[4:4 + COORDINATE_SIZE], "big")
    y = int.from_bytes(rdata[4 + COORDINATE_SIZE:], "big")
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


def key_tag(rdata: bytes) -> int:
    """Key tag of a KEY record, RFC 4034 Appendix B."""
    accumulator = 0
    for index, byte in enumerate(rdata):
        accumulator += byte << 8 if index % 2 == 0 else byte
    accumulator += (accumulator >> 16) & 0xFFFF
    return accumulator & 0xFFFF


@dataclass(frozen=True)
class Sig0Record:
    """The SIG(0) record at the end of the additional section of a message."""
    offset: int  # Start of the record in the message
    key_tag: int
    inception: int
    expiration: int
    signer_name: dns.name.Name
    signature: bytes
    signed_rdata_prefix: bytes  # RDATA up to, not including, the signature


def _skip_name(wire: bytes, offset: int) -> int:
    while True:
        length = wire[offset]
        if length & 0xC0 == 0xC0:
            return offset + 2
        if length == 0:
            return offset + 1
        offset += 1 + length


def _record_offsets(wire: bytes) -> list[int]:
    """Returns the start of every resource record in the answer, authority and additional sections."""
    questions, answers, authorities, additionals = struct.unpack_from("!4H", wire, 4)
    offset = _HEADER_SIZE
    for _ in range(questions):
        offset = _skip_name(wire, offset) + 4
    starts = []
    for _ in range(answers + authorities + additionals):
        starts.append(offset)
        offset = _skip_name(wire, offset) + _RR_FIXED_SIZE
        (rdlength,) = struct.unpack_from("!H", wire, offset - 2)
        offset += rdlength
    return starts


def parse_sig0(wire: bytes) -> Optional[Sig0Record]:
    """Returns the SIG(0) record if the last record of the message is one, else None."""
    try:
        starts = _record_offsets(wire)
        if not starts or struct.unpack_from("!H", wire, _ARCOUNT_OFFSET)[0] == 0:
            return None
        offset = starts[-1]
        if wire[offset] != 0:  # The owner name of a SIG(0) is the root
            return None
        rdtype, rdclass, _, rdlength = struct.unpack_from("!HHIH", wire, offset + 1)
        if rdtype != RDTYPE_SIG or rdclass != RDCLASS_ANY:
            return None
        rdata_start = offset + 1 + _RR_FIXED_SIZE
        type_covered, algorithm, _, _, expiration, inception, tag = struct.unpack_from("!HBBIIIH", wire, rdata_start)
        if type_covered != 0 or algorithm != ALGORITHM_ECDSAP256SHA256:
            return None
        name_start = rdata_start + _SIG_FIXED_RDATA_SIZE
        name_end = _skip_name(wire, name_start)
        signature = wire[name_end:rdata_start + rdlength]
        if len(signature) != SIGNATURE_SIZE or name_end + SIGNATURE_SIZE != rdata_start + rdlength:
            return None
        return Sig0Record(
            offset=offset, key_tag=tag, inception=inception, expiration=expiration,
            signer_name=dns.name.from_wire(wire, name_start)[0], signature=signature,
            signed_rdata_prefix=wire[rdata_start:name_end])
    except (IndexError, struct.error, dns.name.BadLabelType, dns.name.BadPointer, dns.name.NameTooLong):
        return None


def message_without_sig0(wire: bytes, sig: Sig0Record) -> bytes:
    """Returns the message as it was signed: without the SIG(0) record and with ARCOUNT decremented."""
    header = bytearray(wire[:_HEADER_SIZE])
    struct.pack_into("!H", header, _ARCOUNT_OFFSET, struct.unpack_from("!H", header, _ARCOUNT_OFFSET)[0] - 1)
    return bytes(header) + wire[_HEADER_SIZE:sig.offset]


def sign_message(wire: bytes, signer_name: dns.name.Name, private_key: ec.EllipticCurvePrivateKey,
                 inception: Optional[int] = None, expiration: Optional[int] = None) -> bytes:
    """Appends a SIG(0) record to a message and increments ARCOUNT.

    The signature covers the SIG RDATA (without signature) followed by the message as it was before
    the SIG(0) record was added, including the ARCOUNT value before the increment (RFC 2931 Section 3).
    """
    now = int(time.time())
    inception = now - 3600 if inception is None else inception
    expiration = now + 3600 if expiration is None else expiration
    tag = key_tag(key_rdata(private_key.public_key()))
    prefix = struct.pack("!HBBIIIH", 0, ALGORITHM_ECDSAP256SHA256, 0, 0, expiration, inception, tag) + signer_name.to_wire()

    der = private_key.sign(prefix + wire, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    signature = r.to_bytes(COORDINATE_SIZE, "big") + s.to_bytes(COORDINATE_SIZE, "big")

    rdata = prefix + signature
    record = b"\x00" + struct.pack("!HHIH", RDTYPE_SIG, RDCLASS_ANY, 0, len(rdata)) + rdata
    header = bytearray(wire[:_HEADER_SIZE])
    struct.pack_into("!H", header, _ARCOUNT_OFFSET, struct.unpack_from("!H", header, _ARCOUNT_OFFSET)[0] + 1)
    return bytes(header) + wire[_HEADER_SIZE:] + record


def verify_message(wire: bytes, public_key: ec.EllipticCurvePublicKey, now: Optional[int] = None) -> bool:
    """Returns True if the message ends with a SIG(0) record that is valid for the key.

    The inception and expiration times are only checked when `now` is given: RFC 9665 does not require
    registrars to check them, and constrained requesters can lack a clock.
    """
    sig = parse_sig0(wire)
    if sig is None:
        return False
    if now is not None and not sig.inception <= now <= sig.expiration:
        return False

    r = int.from_bytes(sig.signature[:COORDINATE_SIZE], "big")
    s = int.from_bytes(sig.signature[COORDINATE_SIZE:], "big")
    try:
        public_key.verify(utils.encode_dss_signature(r, s), sig.signed_rdata_prefix + message_without_sig0(wire, sig),
                          ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True

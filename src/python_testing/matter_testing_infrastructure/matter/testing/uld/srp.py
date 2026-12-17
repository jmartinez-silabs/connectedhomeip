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

"""Building and parsing of SRP Update messages (RFC 9665) with the Update Lease option (RFC 9664)."""

import struct
from dataclasses import dataclass
from typing import Optional, Sequence

import dns.edns
import dns.exception
import dns.message
import dns.name
import dns.opcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.ANY.TXT
import dns.update
from cryptography.hazmat.primitives.asymmetric import ec

from . import sig0

UPDATE_LEASE_OPTION_CODE = 2
DEFAULT_LEASE = 7200
DEFAULT_KEY_LEASE = 14 * 24 * 3600
DEFAULT_RECORD_TTL = 7200
EDNS_PAYLOAD_SIZE = 1232

_SUBTYPE_SEPARATOR = "._sub."


@dataclass(frozen=True)
class SrpService:
    """A service instance that is added by an SRP Update.

    `subtypes` holds the full subtype names, for example `_I1234._sub._matter._tcp.local.`.
    """
    instance_name: str
    service_type: str
    port: int
    txt: tuple[bytes, ...] = (b"",)
    subtypes: tuple[str, ...] = ()


@dataclass(frozen=True)
class ParsedSrpUpdate:
    wire: bytes
    message: dns.message.Message
    zone: dns.name.Name
    host_name: dns.name.Name
    addresses: tuple[str, ...]
    key_rdata: bytes
    lease: int
    key_lease: int
    services: tuple[SrpService, ...]
    removed_instances: tuple[dns.name.Name, ...]
    signature_valid: bool


def update_lease_option(lease: int, key_lease: Optional[int] = None) -> dns.edns.GenericOption:
    data = struct.pack("!I", lease) if key_lease is None else struct.pack("!II", lease, key_lease)
    return dns.edns.GenericOption(UPDATE_LEASE_OPTION_CODE, data)


def get_update_lease(message: dns.message.Message) -> Optional[tuple[int, int]]:
    """Returns (LEASE, KEY-LEASE) from the Update Lease option, or None if it is missing or malformed.

    A 4 byte option applies its LEASE to the KEY records too (RFC 9664 Section 4).
    """
    for option in message.options:
        if option.otype != UPDATE_LEASE_OPTION_CODE:
            continue
        data = option.to_wire()
        if len(data) == 4:
            (lease,) = struct.unpack("!I", data)
            return lease, lease
        if len(data) == 8:
            return struct.unpack("!II", data)
    return None


def _key_rdata_object(key_rdata: bytes) -> dns.rdata.Rdata:
    return dns.rdata.from_wire(dns.rdataclass.IN, dns.rdatatype.KEY, key_rdata, 0, len(key_rdata))


def _add_host_description(update: dns.update.UpdateMessage, host_name: str, addresses: Sequence[str],
                          key_rdata: bytes, ttl: int):
    update.delete(host_name)
    for address in addresses:
        update.add(host_name, ttl, "AAAA" if ":" in address else "A", address)
    update.add(host_name, ttl, _key_rdata_object(key_rdata))


def _finish(update: dns.update.UpdateMessage, host_name: str, lease: int, key_lease: int,
            private_key: ec.EllipticCurvePrivateKey, sign: bool) -> bytes:
    update.use_edns(0, 0, EDNS_PAYLOAD_SIZE, options=[update_lease_option(lease, key_lease)])
    wire = update.to_wire()
    if sign:
        wire = sig0.sign_message(wire, dns.name.from_text(host_name), private_key)
    return wire


def build_srp_update(zone: str, host_name: str, addresses: Sequence[str], services: Sequence[SrpService],
                     private_key: ec.EllipticCurvePrivateKey, lease: int = DEFAULT_LEASE,
                     key_lease: int = DEFAULT_KEY_LEASE, ttl: int = DEFAULT_RECORD_TTL,
                     removed_services: Sequence[SrpService] = (), sign: bool = True) -> bytes:
    """Builds an SRP Update that registers the host and the services, and removes `removed_services`.

    The services are listed in the order Service Discovery, Service Description, then the Host Description.
    Pass sign=False to build an update without a SIG(0) record.
    """
    key_rdata = sig0.key_rdata(private_key.public_key())
    update = dns.update.UpdateMessage(zone)

    for service in removed_services:
        for name in (service.service_type, *service.subtypes):
            update.delete(name, "PTR", service.instance_name)
        update.delete(service.instance_name)
    for service in services:
        for name in (service.service_type, *service.subtypes):
            update.add(name, ttl, "PTR", service.instance_name)
        update.delete(service.instance_name)
        update.add(service.instance_name, ttl, "SRV", f"0 0 {service.port} {host_name}")
        update.add(service.instance_name, ttl, dns.rdtypes.ANY.TXT.TXT(dns.rdataclass.IN, dns.rdatatype.TXT, service.txt))
        update.add(service.instance_name, ttl, _key_rdata_object(key_rdata))
    _add_host_description(update, host_name, addresses, key_rdata, ttl)
    return _finish(update, host_name, lease, key_lease, private_key, sign)


def build_srp_host_removal(zone: str, host_name: str, private_key: ec.EllipticCurvePrivateKey,
                           key_lease: int = DEFAULT_KEY_LEASE, sign: bool = True) -> bytes:
    """Builds the update that removes the host and all its services (RFC 9665 Section 3.2.5.5.1)."""
    update = dns.update.UpdateMessage(zone)
    _add_host_description(update, host_name, (), sig0.key_rdata(private_key.public_key()), 0)
    return _finish(update, host_name, 0, key_lease, private_key, sign)


class _InvalidSrpUpdate(Exception):
    pass


def _service_type_of(owner: str) -> str:
    return owner.split(_SUBTYPE_SEPARATOR, 1)[1] if _SUBTYPE_SEPARATOR in owner else owner


def parse_srp_update(wire: bytes) -> Optional[ParsedSrpUpdate]:
    """Returns the parsed update, or None if the message is not an SRP Update (RFC 9665 Section 3.3.2).

    The returned `signature_valid` tells whether the SIG(0) record is valid for the KEY in the update.
    """
    try:
        return _parse_srp_update(wire)
    except (_InvalidSrpUpdate, dns.exception.DNSException, ValueError, IndexError, struct.error):
        return None


def _parse_srp_update(wire: bytes) -> ParsedSrpUpdate:
    sig = sig0.parse_sig0(wire)
    # dnspython cannot parse the SIG(0) record, which has class ANY, in an update message
    message = dns.message.from_wire(wire if sig is None else sig0.message_without_sig0(wire, sig))
    if message.opcode() != dns.opcode.UPDATE or len(message.zone) != 1 or message.prerequisite:
        raise _InvalidSrpUpdate()
    lease = get_update_lease(message)
    if lease is None or lease[1] < lease[0]:
        raise _InvalidSrpUpdate()

    deleting_all = {rrset.name for rrset in message.update
                    if rrset.deleting == dns.rdataclass.ANY and rrset.rdtype == dns.rdatatype.ANY}
    added = [rrset for rrset in message.update if rrset.deleting is None]
    removed_ptrs = [rrset for rrset in message.update
                    if rrset.deleting == dns.rdataclass.NONE and rrset.rdtype == dns.rdatatype.PTR]
    if len(message.update) != len(deleting_all) + len(added) + len(removed_ptrs):
        raise _InvalidSrpUpdate()

    instances = {rdata.target for rrset in (*added, *removed_ptrs) if rrset.rdtype == dns.rdatatype.PTR for rdata in rrset}
    hosts = deleting_all - instances
    if len(hosts) != 1 or not instances <= deleting_all:
        raise _InvalidSrpUpdate()
    (host,) = hosts

    keys = set()
    addresses: list[str] = []
    srv: dict[dns.name.Name, tuple[int, dns.name.Name]] = {}
    txt: dict[dns.name.Name, tuple[bytes, ...]] = {}
    for rrset in added:
        if rrset.rdtype == dns.rdatatype.PTR:
            continue
        if rrset.name == host and rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            addresses += [rdata.address for rdata in rrset]
        elif rrset.name in instances and rrset.rdtype == dns.rdatatype.SRV:
            srv[rrset.name] = (rrset[0].port, rrset[0].target)
        elif rrset.name in instances and rrset.rdtype == dns.rdatatype.TXT:
            txt[rrset.name] = tuple(rrset[0].strings)
        elif rrset.name in (host, *instances) and rrset.rdtype == dns.rdatatype.KEY:
            keys.add(rrset[0].to_wire())
        else:
            raise _InvalidSrpUpdate()

    if len(keys) != 1 or not any(rrset.name == host and rrset.rdtype == dns.rdatatype.KEY for rrset in added):
        raise _InvalidSrpUpdate()
    (key_rdata,) = keys
    if set(srv) != set(txt) or any(target != host for _, target in srv.values()):
        raise _InvalidSrpUpdate()

    ptr_owners: dict[dns.name.Name, list[dns.name.Name]] = {}
    for rrset in added:
        if rrset.rdtype == dns.rdatatype.PTR:
            for rdata in rrset:
                ptr_owners.setdefault(rdata.target, []).append(rrset.name)
    if not set(srv) <= set(ptr_owners) or not set(ptr_owners) <= set(srv):
        raise _InvalidSrpUpdate()

    services = []
    for instance, (port, _) in srv.items():
        owners = [name.to_text() for name in ptr_owners[instance]]
        service_types = {_service_type_of(name) for name in owners}
        if len(service_types) != 1:
            raise _InvalidSrpUpdate()
        services.append(SrpService(
            instance_name=instance.to_text(), service_type=service_types.pop(), port=port, txt=txt[instance],
            subtypes=tuple(name for name in owners if _SUBTYPE_SEPARATOR in name)))

    try:
        signature_valid = sig0.verify_message(wire, sig0.public_key_from_key_rdata(key_rdata))
    except ValueError:
        signature_valid = False

    return ParsedSrpUpdate(
        wire=wire, message=message, zone=message.zone[0].name, host_name=host, addresses=tuple(addresses), key_rdata=key_rdata,
        lease=lease[0], key_lease=lease[1], services=tuple(services),
        removed_instances=tuple(sorted(instances - set(srv))), signature_valid=signature_valid)

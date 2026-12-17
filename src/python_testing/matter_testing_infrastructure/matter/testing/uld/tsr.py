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

"""The Time Since Received (TSR) EDNS(0) option of draft-ietf-dnssd-tsr.

The option code is not assigned yet. Callers pass the code that the device under test is
configured to use; `EXPERIMENTAL_OPTION_CODE` is in the local/experimental range of RFC 6891.
"""

import struct
from dataclasses import dataclass
from typing import Optional

import dns.edns
import dns.message
import dns.name

EXPERIMENTAL_OPTION_CODE = 65001
_OPTION_FORMAT = "!HII"  # RR Index, Key Checksum, Time Offset


@dataclass(frozen=True)
class TsrOption:
    rr_index: int
    key_checksum: int
    time_offset: int


def key_checksum(public_key: bytes) -> int:
    """Sum of the public key read as 32-bit big-endian integers, modulo 2^32.

    The draft does not say which bytes of a KEY record are the public key. This uses the public key
    field only (X || Y for ECDSA P-256), without the flags, protocol and algorithm fields.
    """
    if len(public_key) % 4 != 0:
        raise ValueError("The public key length must be a multiple of 4 bytes")
    return sum(struct.unpack(f"!{len(public_key) // 4}I", public_key)) & 0xFFFFFFFF


def to_option(option: TsrOption, option_code: int = EXPERIMENTAL_OPTION_CODE) -> dns.edns.GenericOption:
    data = struct.pack(_OPTION_FORMAT, option.rr_index, option.key_checksum, option.time_offset)
    return dns.edns.GenericOption(option_code, data)


def from_message(message: dns.message.Message, option_code: int = EXPERIMENTAL_OPTION_CODE) -> list[TsrOption]:
    """Returns the TSR options of an mDNS message. Raises ValueError if an option is malformed."""
    options = []
    for option in message.options:
        if option.otype != option_code:
            continue
        data = option.to_wire()
        if len(data) != struct.calcsize(_OPTION_FORMAT):
            raise ValueError("TSR option has an unexpected length")
        options.append(TsrOption(*struct.unpack(_OPTION_FORMAT, data)))
    return options


def find_problems(message: dns.message.Message, owner_names: set[dns.name.Name], checksum: int,
                  option_code: int = EXPERIMENTAL_OPTION_CODE) -> Optional[list[str]]:
    """Checks the TSR options for the records of the message whose owner name is in `owner_names`.

    Each such owner name must have exactly one option, and it must have the key checksum.
    Returns None if the message has no record with such an owner name, else the list of problems found.
    """
    owners = [rrset.name for section in (message.answer, message.authority, message.additional)
              for rrset in section for _ in rrset]
    present = {name for name in owners if name in owner_names}
    if not present:
        return None
    options: dict[dns.name.Name, list[TsrOption]] = {name: [] for name in present}
    problems = []
    for option in from_message(message, option_code):
        if option.rr_index >= len(owners):
            problems.append(f"A TSR option has RR Index {option.rr_index}, but the message has {len(owners)} records")
        elif owners[option.rr_index] in options:
            options[owners[option.rr_index]].append(option)
    for name, name_options in options.items():
        if len(name_options) != 1:
            problems.append(f"Expected one TSR option for {name}, found {len(name_options)}")
        elif name_options[0].key_checksum != checksum:
            problems.append(f"The TSR key checksum for {name} is {name_options[0].key_checksum:#x}, expected {checksum:#x}")
    return problems

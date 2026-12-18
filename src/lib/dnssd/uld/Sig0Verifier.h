/*
 *
 *    Copyright (c) 2026 Project CHIP Authors
 *
 *    Licensed under the Apache License, Version 2.0 (the "License");
 *    you may not use this file except in compliance with the License.
 *    You may obtain a copy of the License at
 *
 *        http://www.apache.org/licenses/LICENSE-2.0
 *
 *    Unless required by applicable law or agreed to in writing, software
 *    distributed under the License is distributed on an "AS IS" BASIS,
 *    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *    See the License for the specific language governing permissions and
 *    limitations under the License.
 */
#pragma once

#include <cstdint>

#include <crypto/CHIPCryptoPAL.h>
#include <lib/core/CHIPError.h>
#include <lib/dnssd/wire/QName.h>
#include <lib/support/Span.h>

namespace chip {
namespace Dnssd {
namespace Uld {

/**
 * Fields of a SIG(0) record that the caller may need to check after VerifySig0() succeeds.
 */
struct Sig0Info
{
    /// Points into the verified packet.
    SerializedQNameIterator signerName;
    uint16_t keyTag     = 0;
    uint32_t inception  = 0;
    uint32_t expiration = 0;
};

/**
 * Verifies the SIG(0) record (RFC 2931) that ends @p packet.
 *
 * The SIG(0) record must be the last record of the additional section and use the ECDSA P-256
 * algorithm. The signer name may be compressed in @p packet; the signature is checked against the
 * uncompressed name.
 *
 * Inception and expiration times are not checked: senders without a clock set both to zero.
 * The key tag is not compared with @p publicKey, because senders may leave it at zero.
 * The caller is responsible for checking @p info against the policy of the registrar.
 *
 * @param[in]  packet     The complete DNS message including the SIG(0) record.
 * @param[in]  publicKey  The key of the sender.
 * @param[out] info       Set on success.
 *
 * @return CHIP_ERROR_INVALID_ARGUMENT if @p packet is malformed or does not end with a supported SIG(0) record,
 *         CHIP_ERROR_INVALID_SIGNATURE if the signature does not match @p publicKey.
 */
CHIP_ERROR VerifySig0(ByteSpan packet, const Crypto::P256PublicKey & publicKey, Sig0Info & info);

} // namespace Uld
} // namespace Dnssd
} // namespace chip

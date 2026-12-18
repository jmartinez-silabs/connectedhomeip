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

#include <lib/dnssd/uld/UpdateBuilder.h>

#include <algorithm>

#include <lib/dnssd/uld/KeyRecord.h>
#include <lib/dnssd/uld/Sig0Record.h>

namespace chip {
namespace Dnssd {
namespace Uld {

CHIP_ERROR UpdateBuilder::AddSignature(FullQName signerName, const Crypto::P256Keypair & keypair, uint32_t inception,
                                       uint32_t expiration)
{
    VerifyOrDie(mBuildStarted && !mSigned);
    VerifyOrReturnError(mBuildOk, CHIP_ERROR_BUFFER_TOO_SMALL);

    uint16_t keyTag;
    ReturnErrorOnFailure(ComputeKeyTag(keypair.Pubkey(), keyTag));

    const size_t messageSize = mOutput.Needed();

    // The signed data is the SIG(0) RDATA followed by the message. The RDATA is written after the message and then
    // rotated in front of it so that the keypair can sign one contiguous buffer. The rotation is undone before the
    // SIG(0) record is appended.
    Encoding::BigEndian::BufferWriter rdataOutput(mBuffer + messageSize, mSize - messageSize);
    RecordWriter rdataWriter(&rdataOutput);
    const Sig0ResourceRecord unsignedRecord(signerName, ByteSpan(), keyTag, inception, expiration);
    VerifyOrReturnError(unsignedRecord.WriteRdataWithoutSignature(rdataWriter), CHIP_ERROR_BUFFER_TOO_SMALL);
    const size_t rdataSize = rdataOutput.Needed();

    uint8_t * const signedDataEnd = mBuffer + messageSize + rdataSize;
    std::rotate(mBuffer, mBuffer + messageSize, signedDataEnd);
    Crypto::P256ECDSASignature signature;
    const CHIP_ERROR signError = keypair.ECDSA_sign_msg(mBuffer, messageSize + rdataSize, signature);
    std::rotate(mBuffer, mBuffer + rdataSize, signedDataEnd);
    ReturnErrorOnFailure(signError);

    AddAdditional(Sig0ResourceRecord(signerName, signature.Span(), keyTag, inception, expiration));
    VerifyOrReturnError(mBuildOk, CHIP_ERROR_BUFFER_TOO_SMALL);

    mSigned = true;
    return CHIP_NO_ERROR;
}

} // namespace Uld
} // namespace Dnssd
} // namespace chip

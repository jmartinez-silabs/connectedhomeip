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

#include <lib/dnssd/uld/Sig0Verifier.h>

#include <cstring>
#include <optional>

#include <lib/core/CHIPEncoding.h>
#include <lib/dnssd/uld/Constants.h>
#include <lib/dnssd/wire/Parser.h>
#include <lib/support/CodeUtils.h>

namespace chip {
namespace Dnssd {
namespace Uld {

namespace {

// SIG RDATA before the signer name: type covered (2), algorithm (1), labels (1), original TTL (4),
// expiration (4), inception (4), key tag (2).
constexpr size_t kSigRdataFixedSize = 18;

// Fixed fields after the owner name: type (2), class (2), TTL (4), RDLENGTH (2).
constexpr size_t kRecordFixedSize = 10;

// The owner name of a SIG(0) record is the root name.
constexpr size_t kRootNameSize = 1;

class LastRecordCollector : public ParserDelegate
{
public:
    void OnHeader(ConstHeaderRef &) override {}
    void OnQuery(const QueryData &) override {}
    void OnResource(ResourceType type, const ResourceData & data) override
    {
        mType = type;
        mRecord.emplace(data);
    }

    ResourceType GetType() const { return mType; }
    const std::optional<ResourceData> & GetRecord() const { return mRecord; }

private:
    ResourceType mType = ResourceType::kAnswer;
    std::optional<ResourceData> mRecord;
};

CHIP_ERROR AddData(Crypto::Hash_SHA256_stream & hash, const uint8_t * data, size_t size)
{
    return hash.AddData(ByteSpan(data, size));
}

// Hashes the signer name in uncompressed form (RFC 2931 section 3), independent of how it is encoded in the packet.
CHIP_ERROR AddUncompressedName(Crypto::Hash_SHA256_stream & hash, SerializedQNameIterator name)
{
    while (name.Next())
    {
        const char * label        = name.Value();
        const size_t labelSize    = strlen(label);
        const uint8_t labelLength = static_cast<uint8_t>(labelSize);
        ReturnErrorOnFailure(AddData(hash, &labelLength, sizeof(labelLength)));
        ReturnErrorOnFailure(AddData(hash, reinterpret_cast<const uint8_t *>(label), labelSize));
    }
    VerifyOrReturnError(name.IsValid(), CHIP_ERROR_INVALID_ARGUMENT);

    const uint8_t terminator = 0;
    return AddData(hash, &terminator, sizeof(terminator));
}

} // namespace

CHIP_ERROR VerifySig0(ByteSpan packet, const Crypto::P256PublicKey & publicKey, Sig0Info & info)
{
    VerifyOrReturnError(packet.size() >= HeaderRef::kSizeBytes, CHIP_ERROR_INVALID_ARGUMENT);

    const BytesRange packetRange = BytesRange::BufferWithSize(packet.data(), packet.size());
    LastRecordCollector collector;
    VerifyOrReturnError(ParseDnsPacket(packetRange, &collector), CHIP_ERROR_INVALID_ARGUMENT);

    const std::optional<ResourceData> & record = collector.GetRecord();
    VerifyOrReturnError(record.has_value(), CHIP_ERROR_INVALID_ARGUMENT);
    VerifyOrReturnError(collector.GetType() == ResourceType::kAdditional, CHIP_ERROR_INVALID_ARGUMENT);
    VerifyOrReturnError((record->GetType() == QType::SIG) && (record->GetClass() == QClass::ANY), CHIP_ERROR_INVALID_ARGUMENT);

    SerializedQNameIterator owner = record->GetName();
    VerifyOrReturnError(!owner.Next() && owner.IsValid(), CHIP_ERROR_INVALID_ARGUMENT);

    // The SIG(0) record is the last record, so its RDATA ends the packet.
    const BytesRange & rdata = record->GetData();
    VerifyOrReturnError(rdata.End() == packet.data() + packet.size(), CHIP_ERROR_INVALID_ARGUMENT);
    VerifyOrReturnError(rdata.Size() >= kSigRdataFixedSize + kRootNameSize + kP256RawSignatureSize, CHIP_ERROR_INVALID_ARGUMENT);

    const uint8_t * cursor     = rdata.Start();
    const uint16_t typeCovered = Encoding::BigEndian::Read16(cursor);
    const uint8_t algorithm    = Encoding::Read8(cursor);
    Encoding::Read8(cursor);             // labels
    Encoding::BigEndian::Read32(cursor); // original TTL
    const uint32_t expiration = Encoding::BigEndian::Read32(cursor);
    const uint32_t inception  = Encoding::BigEndian::Read32(cursor);
    const uint16_t keyTag     = Encoding::BigEndian::Read16(cursor);
    VerifyOrReturnError((typeCovered == 0) && (algorithm == kKeyAlgorithmEcdsaP256), CHIP_ERROR_INVALID_ARGUMENT);

    const SerializedQNameIterator signerName(packetRange, cursor);
    SerializedQNameIterator signerNameEnd = signerName;
    const uint8_t * signatureStart        = signerNameEnd.FindDataEnd();
    VerifyOrReturnError(signatureStart == rdata.End() - kP256RawSignatureSize, CHIP_ERROR_INVALID_ARGUMENT);

    // The signed message is the packet without the SIG(0) record and with the record count that the sender
    // had before adding it.
    const uint8_t * recordStart = rdata.Start() - kRecordFixedSize - kRootNameSize;
    VerifyOrReturnError(recordStart >= packet.data() + HeaderRef::kSizeBytes, CHIP_ERROR_INVALID_ARGUMENT);

    uint8_t header[HeaderRef::kSizeBytes];
    memcpy(header, packet.data(), sizeof(header));
    HeaderRef headerRef(header);
    headerRef.SetAdditionalCount(static_cast<uint16_t>(headerRef.GetAdditionalCount() - 1));

    Crypto::Hash_SHA256_stream hash;
    ReturnErrorOnFailure(hash.Begin());
    ReturnErrorOnFailure(AddData(hash, rdata.Start(), kSigRdataFixedSize));
    ReturnErrorOnFailure(AddUncompressedName(hash, signerName));
    ReturnErrorOnFailure(AddData(hash, header, sizeof(header)));
    ReturnErrorOnFailure(AddData(hash, packet.data() + HeaderRef::kSizeBytes,
                                 static_cast<size_t>(recordStart - (packet.data() + HeaderRef::kSizeBytes))));

    uint8_t digest[Crypto::kSHA256_Hash_Length];
    MutableByteSpan digestSpan(digest);
    ReturnErrorOnFailure(hash.Finish(digestSpan));

    Crypto::P256ECDSASignature signature;
    ReturnErrorOnFailure(signature.SetLength(kP256RawSignatureSize));
    memcpy(signature.Bytes(), signatureStart, kP256RawSignatureSize);
    ReturnErrorOnFailure(publicKey.ECDSA_validate_hash_signature(digest, sizeof(digest), signature));

    info.signerName = signerName;
    info.keyTag     = keyTag;
    info.inception  = inception;
    info.expiration = expiration;
    return CHIP_NO_ERROR;
}

} // namespace Uld
} // namespace Dnssd
} // namespace chip

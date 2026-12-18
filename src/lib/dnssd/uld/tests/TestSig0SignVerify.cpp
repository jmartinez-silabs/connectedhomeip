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

#include <pw_unit_test/framework.h>

#include <algorithm>
#include <cstring>

#include <lib/core/StringBuilderAdapters.h>
#include <lib/dnssd/uld/DeleteRecord.h>
#include <lib/dnssd/uld/KeyRecord.h>
#include <lib/dnssd/uld/OptRecord.h>
#include <lib/dnssd/uld/Sig0Verifier.h>
#include <lib/dnssd/uld/UpdateBuilder.h>
#include <lib/dnssd/wire/records/Ptr.h>
#include <lib/dnssd/wire/records/Srv.h>

namespace {

using namespace chip;
using namespace chip::Dnssd;
using namespace chip::Dnssd::Uld;

const QNamePart kZone[]     = { "default", "service", "arpa" };
const QNamePart kService[]  = { "foo", "_matterc", "_udp", "local" };
const QNamePart kInstance[] = { "inst", "_matterc", "_udp", "local" };
const QNamePart kHost[]     = { "host", "local" };

// Wire form of host.local. as the signer name inside the SIG(0) RDATA.
const uint8_t kHostWireName[] = { 4, 'h', 'o', 's', 't', 5, 'l', 'o', 'c', 'a', 'l', 0 };

constexpr size_t kSigRecordFixedSize = 1 + 10 + 18; // root owner, type/class/TTL/RDLENGTH, RDATA before the signer name
constexpr size_t kSigRdlengthOffset  = 1 + 8;       // from the start of the SIG(0) record

// Packet signed by the Python test harness (matter.testing.uld) with a P-256 key. Contains compressed
// names, an OPT record and a SIG(0) record whose signer name is ABCD1234.default.service.arpa.
// Python generated it with sig0.sign_message() through srp.build_srp_update().
const uint8_t kPythonSignedPacket[] = {
    0x8D, 0xA6, 0x28, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x07, 0x64, 0x65, 0x66, 0x61, 0x75, 0x6C, 0x74, 0x07,
    0x73, 0x65, 0x72, 0x76, 0x69, 0x63, 0x65, 0x04, 0x61, 0x72, 0x70, 0x61, 0x00, 0x00, 0x06, 0x00, 0x01, 0x08, 0x5F, 0x6D, 0x61,
    0x74, 0x74, 0x65, 0x72, 0x63, 0x04, 0x5F, 0x75, 0x64, 0x70, 0xC0, 0x0C, 0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x1C, 0x20, 0x00,
    0x07, 0x04, 0x69, 0x6E, 0x73, 0x74, 0xC0, 0x26, 0xC0, 0x40, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0,
    0x40, 0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x1C, 0x20, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x15, 0xA4, 0x08, 0x41, 0x42, 0x43,
    0x44, 0x31, 0x32, 0x33, 0x34, 0xC0, 0x0C, 0xC0, 0x40, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x1C, 0x20, 0x00, 0x04, 0x03, 0x61,
    0x3D, 0x31, 0xC0, 0x40, 0x00, 0x19, 0x00, 0x01, 0x00, 0x00, 0x1C, 0x20, 0x00, 0x44, 0x00, 0x00, 0x03, 0x0D, 0x47, 0x1C, 0x3E,
    0x75, 0x8C, 0x49, 0x04, 0x28, 0x5B, 0xBA, 0x7E, 0x53, 0x11, 0x8E, 0xD0, 0xF5, 0x24, 0xAD, 0xEB, 0x07, 0x57, 0xD2, 0x5B, 0xD2,
    0xF8, 0xE7, 0xB0, 0xD7, 0x6D, 0xFA, 0x71, 0x4C, 0xDD, 0x52, 0x0F, 0x7A, 0xCA, 0x8A, 0x8B, 0x91, 0x7A, 0xCC, 0x37, 0xF5, 0x1D,
    0xE8, 0xF0, 0xC9, 0xBB, 0xE3, 0xAD, 0x85, 0x83, 0x82, 0xE7, 0x02, 0xDC, 0x25, 0xA1, 0x2D, 0x09, 0xF7, 0xA8, 0x58, 0xC0, 0x65,
    0x00, 0xFF, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x65, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x1C, 0x20, 0x00,
    0x10, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xC0, 0x65, 0x00, 0x19,
    0x00, 0x01, 0x00, 0x00, 0x1C, 0x20, 0x00, 0x44, 0x00, 0x00, 0x03, 0x0D, 0x47, 0x1C, 0x3E, 0x75, 0x8C, 0x49, 0x04, 0x28, 0x5B,
    0xBA, 0x7E, 0x53, 0x11, 0x8E, 0xD0, 0xF5, 0x24, 0xAD, 0xEB, 0x07, 0x57, 0xD2, 0x5B, 0xD2, 0xF8, 0xE7, 0xB0, 0xD7, 0x6D, 0xFA,
    0x71, 0x4C, 0xDD, 0x52, 0x0F, 0x7A, 0xCA, 0x8A, 0x8B, 0x91, 0x7A, 0xCC, 0x37, 0xF5, 0x1D, 0xE8, 0xF0, 0xC9, 0xBB, 0xE3, 0xAD,
    0x85, 0x83, 0x82, 0xE7, 0x02, 0xDC, 0x25, 0xA1, 0x2D, 0x09, 0xF7, 0xA8, 0x58, 0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x0C, 0x00, 0x02, 0x00, 0x08, 0x00, 0x00, 0x1C, 0x20, 0x00, 0x01, 0x51, 0x80, 0x00, 0x00, 0x18, 0x00, 0xFF, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x71, 0x00, 0x00, 0x0D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x6B, 0x24, 0x77, 0x42, 0x6B, 0x24, 0x5B, 0x22,
    0x29, 0xF1, 0x08, 0x41, 0x42, 0x43, 0x44, 0x31, 0x32, 0x33, 0x34, 0x07, 0x64, 0x65, 0x66, 0x61, 0x75, 0x6C, 0x74, 0x07, 0x73,
    0x65, 0x72, 0x76, 0x69, 0x63, 0x65, 0x04, 0x61, 0x72, 0x70, 0x61, 0x00, 0x8A, 0x40, 0xFC, 0x65, 0xB3, 0x2A, 0xBA, 0xF5, 0xEC,
    0x2E, 0xCF, 0x5A, 0x66, 0x01, 0x84, 0xD3, 0x26, 0xA9, 0x80, 0x6D, 0x10, 0xF6, 0xE8, 0x38, 0x16, 0x5A, 0x71, 0x01, 0x54, 0x9D,
    0x8D, 0xE0, 0x4F, 0xFE, 0x3A, 0xAD, 0x72, 0x76, 0x5A, 0xE5, 0x4B, 0x48, 0x91, 0xB6, 0xFE, 0x6A, 0x3E, 0x84, 0xA0, 0x99, 0x83,
    0x5A, 0xFD, 0x05, 0x17, 0xE2, 0xB1, 0xAD, 0x59, 0x17, 0xFA, 0x23, 0x7D, 0x2A
};

const uint8_t kPythonPublicKey[] = { 0x04, 0x47, 0x1C, 0x3E, 0x75, 0x8C, 0x49, 0x04, 0x28, 0x5B, 0xBA, 0x7E, 0x53,
                                     0x11, 0x8E, 0xD0, 0xF5, 0x24, 0xAD, 0xEB, 0x07, 0x57, 0xD2, 0x5B, 0xD2, 0xF8,
                                     0xE7, 0xB0, 0xD7, 0x6D, 0xFA, 0x71, 0x4C, 0xDD, 0x52, 0x0F, 0x7A, 0xCA, 0x8A,
                                     0x8B, 0x91, 0x7A, 0xCC, 0x37, 0xF5, 0x1D, 0xE8, 0xF0, 0xC9, 0xBB, 0xE3, 0xAD,
                                     0x85, 0x83, 0x82, 0xE7, 0x02, 0xDC, 0x25, 0xA1, 0x2D, 0x09, 0xF7, 0xA8, 0x58 };

constexpr uint16_t kPythonKeyTag = 10737;

class TestSig0SignVerify : public ::testing::Test
{
public:
    void SetUp() override { ASSERT_EQ(mKeypair.Initialize(Crypto::ECPKeyTarget::ECDSA), CHIP_NO_ERROR); }

protected:
    // Builds a signed UPDATE similar to what an SRP requester sends.
    CHIP_ERROR BuildSignedUpdate(uint8_t * buffer, size_t size, ByteSpan & packet, uint32_t inception = 0, uint32_t expiration = 0)
    {
        UpdateBuilder builder(buffer, size);
        builder.Begin(0xABCD);

        DeleteRrsetRecord deleteAll(kHost, QType::ANY);
        PtrResourceRecord ptr(kService, kInstance);
        SrvResourceRecord srv(kInstance, kHost, 5540);
        KeyResourceRecord key(kHost, mKeypair.Pubkey());
        OptLeaseRecord opt(/*udpPayloadSize=*/1232, /*leaseSeconds=*/7200, /*keyLeaseSeconds=*/86400);

        builder.AddZone(kZone);
        builder.AddUpdate(deleteAll);
        builder.AddUpdate(ptr);
        builder.AddUpdate(srv);
        builder.AddUpdate(key);
        builder.AddAdditional(opt);
        ReturnErrorOnFailure(builder.AddSignature(kHost, mKeypair, inception, expiration));
        return builder.GetPacket(packet);
    }

    Crypto::P256Keypair mKeypair;
};

TEST_F(TestSig0SignVerify, SignedUpdateVerifies)
{
    uint8_t buffer[512];
    ByteSpan packet;
    ASSERT_EQ(BuildSignedUpdate(buffer, sizeof(buffer), packet, /*inception=*/100, /*expiration=*/200), CHIP_NO_ERROR);

    Sig0Info info;
    EXPECT_EQ(VerifySig0(packet, mKeypair.Pubkey(), info), CHIP_NO_ERROR);

    uint16_t expectedKeyTag;
    ASSERT_EQ(ComputeKeyTag(mKeypair.Pubkey(), expectedKeyTag), CHIP_NO_ERROR);
    EXPECT_EQ(info.keyTag, expectedKeyTag);
    EXPECT_EQ(info.inception, 100u);
    EXPECT_EQ(info.expiration, 200u);
    EXPECT_TRUE(info.signerName == FullQName(kHost));
}

TEST_F(TestSig0SignVerify, SigningKeepsMessageAndCountsSignature)
{
    uint8_t buffer[512];
    UpdateBuilder builder(buffer, sizeof(buffer));
    builder.Begin(0xABCD);
    builder.AddZone(kZone);
    DeleteRrsetRecord deleteAll(kHost, QType::ANY);
    builder.AddUpdate(deleteAll);

    ByteSpan packet;
    ASSERT_EQ(builder.GetPacket(packet), CHIP_NO_ERROR);
    uint8_t before[512];
    const size_t sizeBefore = packet.size();
    memcpy(before, buffer, sizeBefore);

    ASSERT_EQ(builder.AddSignature(kHost, mKeypair), CHIP_NO_ERROR);
    ASSERT_EQ(builder.GetPacket(packet), CHIP_NO_ERROR);

    EXPECT_EQ(packet.size(), sizeBefore + kSigRecordFixedSize + sizeof(kHostWireName) + kP256RawSignatureSize);
    EXPECT_EQ(builder.Header().GetAdditionalCount(), 1);
    // Only the additional record count (bytes 10-11) differs from the signed message.
    EXPECT_EQ(memcmp(buffer, before, 10), 0);
    EXPECT_EQ(memcmp(buffer + 12, before + 12, sizeBefore - 12), 0);
}

TEST_F(TestSig0SignVerify, RejectsModifiedPacket)
{
    uint8_t buffer[512];
    ByteSpan packet;
    ASSERT_EQ(BuildSignedUpdate(buffer, sizeof(buffer), packet), CHIP_NO_ERROR);
    Sig0Info info;

    const size_t signatureStart = packet.size() - kP256RawSignatureSize;
    const size_t offsets[]      = { 0, 20, packet.size() / 2, signatureStart + 10 };
    for (size_t offset : offsets)
    {
        buffer[offset] ^= 0x01;
        EXPECT_NE(VerifySig0(packet, mKeypair.Pubkey(), info), CHIP_NO_ERROR) << "offset " << offset;
        buffer[offset] ^= 0x01;
    }
    EXPECT_EQ(VerifySig0(packet, mKeypair.Pubkey(), info), CHIP_NO_ERROR);
}

TEST_F(TestSig0SignVerify, RejectsOtherKey)
{
    uint8_t buffer[512];
    ByteSpan packet;
    ASSERT_EQ(BuildSignedUpdate(buffer, sizeof(buffer), packet), CHIP_NO_ERROR);

    Crypto::P256Keypair otherKeypair;
    ASSERT_EQ(otherKeypair.Initialize(Crypto::ECPKeyTarget::ECDSA), CHIP_NO_ERROR);

    Sig0Info info;
    EXPECT_EQ(VerifySig0(packet, otherKeypair.Pubkey(), info), CHIP_ERROR_INVALID_SIGNATURE);
}

TEST_F(TestSig0SignVerify, RejectsPacketWithoutTrailingSig0)
{
    uint8_t buffer[512];
    ByteSpan packet;
    ASSERT_EQ(BuildSignedUpdate(buffer, sizeof(buffer), packet), CHIP_NO_ERROR);
    Sig0Info info;

    EXPECT_EQ(VerifySig0(ByteSpan(buffer, 5), mKeypair.Pubkey(), info), CHIP_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(VerifySig0(ByteSpan(buffer, packet.size() - 1), mKeypair.Pubkey(), info), CHIP_ERROR_INVALID_ARGUMENT);

    // Extra byte after the SIG(0) record.
    buffer[packet.size()] = 0;
    EXPECT_EQ(VerifySig0(ByteSpan(buffer, packet.size() + 1), mKeypair.Pubkey(), info), CHIP_ERROR_INVALID_ARGUMENT);

    // Last record is not a SIG(0) record.
    uint8_t unsignedBuffer[256];
    UpdateBuilder builder(unsignedBuffer, sizeof(unsignedBuffer));
    builder.Begin(1);
    builder.AddZone(kZone);
    OptLeaseRecord opt(1232, 7200, 86400);
    builder.AddAdditional(opt);
    ByteSpan unsignedPacket;
    ASSERT_EQ(builder.GetPacket(unsignedPacket), CHIP_NO_ERROR);
    EXPECT_EQ(VerifySig0(unsignedPacket, mKeypair.Pubkey(), info), CHIP_ERROR_INVALID_ARGUMENT);
}

TEST_F(TestSig0SignVerify, RejectsUnsupportedAlgorithm)
{
    uint8_t buffer[512];
    ByteSpan packet;
    ASSERT_EQ(BuildSignedUpdate(buffer, sizeof(buffer), packet), CHIP_NO_ERROR);

    const size_t sigRecordStart     = packet.size() - (kSigRecordFixedSize + sizeof(kHostWireName) + kP256RawSignatureSize);
    buffer[sigRecordStart + 11 + 2] = 8; // RSASHA256

    Sig0Info info;
    EXPECT_EQ(VerifySig0(packet, mKeypair.Pubkey(), info), CHIP_ERROR_INVALID_ARGUMENT);
}

// Some SRP requesters (for example OpenThread) compress the signer name in the sent message but sign
// the uncompressed form.
TEST_F(TestSig0SignVerify, AcceptsCompressedSignerName)
{
    uint8_t buffer[512];
    ByteSpan packet;
    ASSERT_EQ(BuildSignedUpdate(buffer, sizeof(buffer), packet), CHIP_NO_ERROR);

    const size_t sigRecordStart = packet.size() - (kSigRecordFixedSize + sizeof(kHostWireName) + kP256RawSignatureSize);
    const size_t nameStart      = sigRecordStart + kSigRecordFixedSize;
    const uint8_t * hostName = std::search(buffer, buffer + sigRecordStart, kHostWireName, kHostWireName + sizeof(kHostWireName));
    ASSERT_NE(hostName, buffer + sigRecordStart);
    const uint16_t pointer = static_cast<uint16_t>(0xC000 | static_cast<uint16_t>(hostName - buffer));

    uint8_t compressed[512];
    memcpy(compressed, buffer, nameStart);
    compressed[nameStart]     = static_cast<uint8_t>(pointer >> 8);
    compressed[nameStart + 1] = static_cast<uint8_t>(pointer & 0xFF);
    memcpy(compressed + nameStart + 2, buffer + nameStart + sizeof(kHostWireName), kP256RawSignatureSize);
    const size_t rdlength                               = 18 + 2 + kP256RawSignatureSize;
    compressed[sigRecordStart + kSigRdlengthOffset]     = static_cast<uint8_t>(rdlength >> 8);
    compressed[sigRecordStart + kSigRdlengthOffset + 1] = static_cast<uint8_t>(rdlength & 0xFF);

    Sig0Info info;
    EXPECT_EQ(VerifySig0(ByteSpan(compressed, nameStart + 2 + kP256RawSignatureSize), mKeypair.Pubkey(), info), CHIP_NO_ERROR);
    EXPECT_TRUE(info.signerName == FullQName(kHost));
}

TEST_F(TestSig0SignVerify, ReportsBufferTooSmallWithoutSpaceForSignature)
{
    uint8_t buffer[512];
    ByteSpan packet;
    ASSERT_EQ(BuildSignedUpdate(buffer, sizeof(buffer), packet), CHIP_NO_ERROR);
    const size_t signedSize = packet.size();

    for (size_t size : { signedSize - 1, signedSize - kP256RawSignatureSize, signedSize - kP256RawSignatureSize - 20 })
    {
        uint8_t small[512];
        ByteSpan smallPacket;
        EXPECT_EQ(BuildSignedUpdate(small, size, smallPacket), CHIP_ERROR_BUFFER_TOO_SMALL) << "size " << size;
    }
}

TEST(TestSig0Interoperability, VerifiesPacketSignedByPythonHarness)
{
    Crypto::P256PublicKey publicKey(kPythonPublicKey);

    Sig0Info info;
    EXPECT_EQ(VerifySig0(ByteSpan(kPythonSignedPacket), publicKey, info), CHIP_NO_ERROR);
    EXPECT_EQ(info.keyTag, kPythonKeyTag);

    uint16_t keyTag;
    EXPECT_EQ(ComputeKeyTag(publicKey, keyTag), CHIP_NO_ERROR);
    EXPECT_EQ(keyTag, kPythonKeyTag);
}

TEST(TestSig0Interoperability, RejectsPythonPacketWithModifiedBody)
{
    uint8_t packet[sizeof(kPythonSignedPacket)];
    memcpy(packet, kPythonSignedPacket, sizeof(packet));
    packet[60] ^= 0x01;

    Sig0Info info;
    EXPECT_EQ(VerifySig0(ByteSpan(packet), Crypto::P256PublicKey(kPythonPublicKey), info), CHIP_ERROR_INVALID_SIGNATURE);
}

} // namespace

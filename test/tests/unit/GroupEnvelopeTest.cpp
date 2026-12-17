/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

/**
 * The group envelope wire format.
 *
 * Round-trips are the easy half and are covered first. The half that matters is everything below them: each
 * case is a specific lie — a bridge's, a fellow member's, or an outsider's — that the format has to refuse.
 * Two of them are the reason the format looks the way it does at all:
 *
 *   - `LadderRungIsNotAnEnvelope`, because epoch-ladder rungs are the same ECIES construction addressed to the
 *     same group key, and their plaintext is a *private key*;
 *   - `HeaderIsSigned*` / `TypeCannotBeRelabelled`, because a header outside the signature is a header anyone
 *     can rewrite.
 */

#include <gtest/gtest.h>

#include <string>

#include <privmx/crypto/Crypto.hpp>
#include <privmx/endpoint/core/crypto/Ecies.hpp>
#include <privmx/endpoint/core/crypto/PrivateKey.hpp>
#include <privmx/endpoint/core/Exception.hpp>

#include <privmx/endpoint/group/GroupException.hpp>
#include <privmx/endpoint/group/encryptors/envelope/GroupEnvelopeEncryptor.hpp>

using privmx::endpoint::core::PrivateKey;
using namespace privmx::endpoint;
using namespace privmx::endpoint::group;

class GroupEnvelope : public testing::Test {
protected:
    GroupEnvelopeEncryptor enc;
    PrivateKey author = PrivateKey::generateRandom();
    PrivateKey grantKey = PrivateKey::generateRandom();
    std::string groupKey = privmx::crypto::Crypto::randomBytes(32);
    std::string groupId = "grp1";
    std::string keyId = "0123456789abcdef0123456789abcdef";
    // Writes take the key **with its suite** (the container's choice); reads take the bare key, since the
    // frame names its own suite. Hence both forms of the same key here.
    core::CryptoSuite suite = core::CryptoSuite::defaultForWrite();
    core::EncKey groupEncKey{.id = keyId, .key = groupKey, .suite = suite};

    core::Buffer buf(const std::string& s) { return core::Buffer::from(s); }
};

// -- round trips ---------------------------------------------------------------------------------------

TEST_F(GroupEnvelope, GroupKeyRoundTrip) {
    core::Buffer env = enc.packGroupKeyEnvelope(groupId, keyId, buf("hello group"), author, groupEncKey);
    DecryptedEnvelope out = enc.openGroupKeyEnvelope(env, groupKey);

    EXPECT_EQ(out.data.stdString(), "hello group");
    EXPECT_EQ(out.groupId, groupId);
    EXPECT_EQ(out.authorPubKey, author.getPublicKey().toBase58DER());
    EXPECT_EQ(out.type, ENVELOPE_FROM_MEMBER);
}

TEST_F(GroupEnvelope, AnonymousRoundTripAndCarriesNoAuthor) {
    core::Buffer env = enc.packAnonymousEnvelope(groupId, grantKey.getPublicKey(), buf("from outside"));
    DecryptedEnvelope out = enc.openAnonymousEnvelope(env, grantKey);

    EXPECT_EQ(out.data.stdString(), "from outside");
    EXPECT_EQ(out.groupId, groupId);
    EXPECT_EQ(out.type, ENVELOPE_ANONYMOUS);
    // A throwaway sender key attests to nothing, so nothing is reported.
    EXPECT_TRUE(out.authorPubKey.empty());
}

TEST_F(GroupEnvelope, AnonymousEnvelopesAreNotDeterministic) {
    // The ECIES layer derives its IV from the sender key, so a fixed sender would leak plaintext equality.
    // A fresh ephemeral key per call is what stops that.
    core::Buffer a = enc.packAnonymousEnvelope(groupId, grantKey.getPublicKey(), buf("same"));
    core::Buffer b = enc.packAnonymousEnvelope(groupId, grantKey.getPublicKey(), buf("same"));
    EXPECT_NE(a.stdString(), b.stdString());
}

TEST_F(GroupEnvelope, EmptyContentRoundTrips) {
    core::Buffer env = enc.packGroupKeyEnvelope(groupId, keyId, buf(""), author, groupEncKey);
    EXPECT_EQ(enc.openGroupKeyEnvelope(env, groupKey).data.stdString(), "");
}

TEST_F(GroupEnvelope, PeekRoutesWithoutOpening) {
    auto r1 = enc.peek(enc.packGroupKeyEnvelope(groupId, keyId, buf("x"), author, groupEncKey));
    EXPECT_EQ(r1.type, ENVELOPE_FROM_MEMBER);
    EXPECT_EQ(r1.groupId, groupId);
    EXPECT_EQ(r1.keyId, keyId);

    auto r2 = enc.peek(enc.packAnonymousEnvelope(groupId, grantKey.getPublicKey(), buf("x")));
    EXPECT_EQ(r2.type, ENVELOPE_ANONYMOUS);
    EXPECT_EQ(r2.groupPubKey, grantKey.getPublicKey().toBase58DER());
}

// -- the ladder-rung oracle ----------------------------------------------------------------------------

TEST_F(GroupEnvelope, LadderRungIsNotAnEnvelope) {
    // Exactly what `TreeKeys::wrapKey` produces, byte-identical to a type 2 key wrap. If `openAnonymousEnvelope`
    // took it, it would return a past epoch's private key as content, past every era-floor and pruning check.
    PrivateKey pastEpochKey = PrivateKey::generateRandom();
    std::string rung = core::Ecies::encrypt(
        grantKey.getPublicKey(), pastEpochKey.toBase58(), PrivateKey::generateRandom()
    );

    std::string forged;
    forged.push_back(static_cast<char>(GroupEnvelopeEncryptor::VERSION));
    forged.push_back(2); // TYPE_ANONYMOUS
    forged.push_back(static_cast<char>(groupId.size()));
    forged.append(groupId);
    std::string pub = grantKey.getPublicKey().toBase58DER();
    forged.push_back(static_cast<char>(pub.size()));
    forged.append(pub);
    forged.push_back(static_cast<char>(rung.size()));
    forged.append(rung);
    forged.append(privmx::crypto::Crypto::randomBytes(64)); // payload never gets reached

    EXPECT_THROW(enc.openAnonymousEnvelope(buf(forged), grantKey), InvalidEnvelopeFormatException);
}

TEST_F(GroupEnvelope, AnonymousRejectsAMismatchedGroupKey) {
    // A hostile server steering us onto the wrong epoch's key must not leave ECIES's 4-byte checksum as the
    // only thing between us and a wrong answer.
    core::Buffer env = enc.packAnonymousEnvelope(groupId, grantKey.getPublicKey(), buf("x"));
    EXPECT_THROW(enc.openAnonymousEnvelope(env, PrivateKey::generateRandom()), InvalidEnvelopeFormatException);
}

// -- header authentication -----------------------------------------------------------------------------

TEST_F(GroupEnvelope, HeaderIsSignedSoAnEnvelopeCannotBeReplayedIntoAnotherGroup) {
    // A member of both groups re-seals Alice's *same signed inner blob* under group B's key. Her signature still
    // verifies, so only the header being inside that signature stops her "yes" in A becoming a "yes" in B.
    core::Buffer envA = enc.packGroupKeyEnvelope("groupA", keyId, buf("approve"), author, groupEncKey);

    std::string otherKey = privmx::crypto::Crypto::randomBytes(32);
    core::DataInnerEncryptorV4 raw;
    // The header is built with the writer the format itself uses, not spelled out here. An author key
    // is 33 bytes on secp256k1, 64 on a composed Ed25519 identity and 1248 on a post-quantum one, and
    // the length prefix is two octets — a header restated by hand goes stale the moment either moves,
    // and then reads the wrong offset instead of failing.
    const std::string der = author.getPublicKey().toDER();
    std::string headerA;
    headerA.push_back(static_cast<char>(GroupEnvelopeEncryptor::VERSION));
    headerA.push_back(1);
    EnvelopeWriter::putField(headerA, "groupA");
    EnvelopeWriter::putField(headerA, keyId);
    EnvelopeWriter::putField(headerA, der);
    core::Buffer sealed = raw.decrypt(buf(envA.stdString().substr(headerA.size())), groupKey);

    std::string forgedHeader;
    forgedHeader.push_back(static_cast<char>(GroupEnvelopeEncryptor::VERSION));
    forgedHeader.push_back(1);
    EnvelopeWriter::putField(forgedHeader, "groupB");
    EnvelopeWriter::putField(forgedHeader, keyId);
    EnvelopeWriter::putField(forgedHeader, der);

    core::Buffer forged = buf(forgedHeader + raw.encrypt(sealed, core::EncKey{.id = "", .key = otherKey}).stdString());
    EXPECT_THROW(enc.openGroupKeyEnvelope(forged, otherKey), InvalidEnvelopeFormatException);
}

TEST_F(GroupEnvelope, TypeCannotBeRelabelled) {
    // Relabelling a file envelope as a message would hand back the file key as content.
    std::string fileKey = privmx::crypto::Crypto::randomBytes(32);
    core::Buffer env = enc.packFileEnvelope(groupId, keyId, 10, fileKey, author, groupEncKey);

    std::string relabelled = env.stdString();
    relabelled[1] = 1; // TYPE_FILE -> TYPE_GROUP_KEY

    // Refused — but not always on the same check, which is why this does not pin one exception type.
    // A file header carries a suite byte that a message header does not, so relabelling also shifts every
    // field after it: depending on the random author key, the parser trips either on the header comparison
    // or earlier, on a field whose length now reads as garbage. Both are refusals; which one arrives is a
    // coin flip on the bytes. What must hold in every case is that it throws an endpoint exception rather
    // than returning the file key as message content — or letting a raw std:: exception escape.
    EXPECT_THROW(enc.openGroupKeyEnvelope(buf(relabelled), groupKey), core::Exception);

    // And a file envelope must not route through the message dispatcher at all.
    EXPECT_THROW(enc.peek(env), InvalidEnvelopeFormatException);
}

TEST_F(GroupEnvelope, TamperedHeaderFieldsAreRejected) {
    core::Buffer env = enc.packGroupKeyEnvelope(groupId, keyId, buf("x"), author, groupEncKey);
    for (std::size_t i = 2; i < 2 + 1 + groupId.size() + 1 + keyId.size(); ++i) {
        std::string tampered = env.stdString();
        tampered[i] = static_cast<char>(tampered[i] ^ 0x01);
        EXPECT_ANY_THROW(enc.openGroupKeyEnvelope(buf(tampered), groupKey)) << "byte " << i;
    }
}

TEST_F(GroupEnvelope, AMalformedSignatureFrameThrowsAPrivmxException) {
    // A payload of `\x01\xff` claims a 255-byte signature and carries none. The frame parser once ran off the end
    // with std::out_of_range, crossing the public API and the language bindings as a bare standard-library error.
    core::DataInnerEncryptorV4 raw;
    std::string header;
    header.push_back(static_cast<char>(GroupEnvelopeEncryptor::VERSION));
    header.push_back(1); // TYPE_GROUP_KEY
    for (const std::string& field : {groupId, keyId, author.getPublicKey().toDER()}) {
        header.push_back(static_cast<char>(field.size()));
        header.append(field);
    }
    core::Buffer forged =
        buf(header + raw.encrypt(buf(std::string("\x01\xFF", 2)), core::EncKey{.id = "", .key = groupKey}).stdString());

    EXPECT_THROW(enc.openGroupKeyEnvelope(forged, groupKey), core::Exception);
}

TEST_F(GroupEnvelope, WrongGroupKeyIsRejected) {
    core::Buffer env = enc.packGroupKeyEnvelope(groupId, keyId, buf("x"), author, groupEncKey);
    EXPECT_ANY_THROW(enc.openGroupKeyEnvelope(env, privmx::crypto::Crypto::randomBytes(32)));
}

TEST_F(GroupEnvelope, TamperedCiphertextIsRejected) {
    core::Buffer env = enc.packGroupKeyEnvelope(groupId, keyId, buf("payload here"), author, groupEncKey);
    std::string tampered = env.stdString();
    tampered[tampered.size() - 1] = static_cast<char>(tampered[tampered.size() - 1] ^ 0x01);
    EXPECT_ANY_THROW(enc.openGroupKeyEnvelope(buf(tampered), groupKey));
}

// -- malformed input -----------------------------------------------------------------------------------

TEST_F(GroupEnvelope, TruncatedEnvelopesThrowRatherThanParseGarbage) {
    for (const std::string& junk : {std::string(""), std::string("\x01"), std::string("\x01\x01\x40")}) {
        EXPECT_THROW(enc.peek(buf(junk)), InvalidEnvelopeFormatException) << "len " << junk.size();
        EXPECT_THROW(enc.openGroupKeyEnvelope(buf(junk), groupKey), InvalidEnvelopeFormatException);
    }
}

TEST_F(GroupEnvelope, UnsupportedVersionIsRejected) {
    core::Buffer env = enc.packGroupKeyEnvelope(groupId, keyId, buf("x"), author, groupEncKey);
    std::string bumped = env.stdString();
    bumped[0] = 99;
    EXPECT_THROW(enc.peek(buf(bumped)), InvalidEnvelopeFormatException);
}

TEST_F(GroupEnvelope, OversizedFieldThrowsInsteadOfTruncating) {
    // Two length octets on the wire; a silent wrap would produce an envelope that parses into the
    // wrong group. A field that fits must still be accepted — the limit moved when a post-quantum
    // author key stopped fitting in one octet, and a check left at the old bound would reject it.
    EXPECT_NO_THROW(enc.packGroupKeyEnvelope(std::string(256, 'a'), keyId, buf("x"), author, groupEncKey));
    EXPECT_THROW(
        enc.packGroupKeyEnvelope(std::string(65536, 'a'), keyId, buf("x"), author, groupEncKey),
        InvalidEnvelopeFormatException
    );
}

// -- files ---------------------------------------------------------------------------------------------

TEST_F(GroupEnvelope, FileEnvelopeRoundTrip) {
    std::string fileKey = privmx::crypto::Crypto::randomBytes(32);
    core::Buffer env = enc.packFileEnvelope(groupId, keyId, 4096, fileKey, author, groupEncKey);
    auto header = enc.unpackFileEnvelope(env, groupKey);

    EXPECT_EQ(header.groupId, groupId);
    EXPECT_EQ(header.keyId, keyId);
    EXPECT_EQ(header.authorPubKey, author.getPublicKey().toBase58DER());
    EXPECT_EQ(header.plainSize, 4096u);
    EXPECT_EQ(header.fileKey, fileKey);
}

TEST_F(GroupEnvelope, ChunkRoundTripAndSizeIsPredictable) {
    std::string fileKey = privmx::crypto::Crypto::randomBytes(32);
    std::string plain(GroupEnvelopeEncryptor::CHUNK_SIZE, 'z');

    core::Buffer cipher = enc.encryptChunk(buf(plain), fileKey, 0, suite);
    // The read side slices the stream by this figure, so it must hold exactly.
    EXPECT_EQ(cipher.size(), GroupEnvelopeEncryptor::encryptedChunkSize(suite));
    EXPECT_EQ(enc.decryptChunk(cipher, fileKey, 0).stdString(), plain);
}

TEST_F(GroupEnvelope, ChunkCannotBeMovedReorderedOrSpliced) {
    std::string fileKey = privmx::crypto::Crypto::randomBytes(32);
    core::Buffer chunk0 = enc.encryptChunk(buf("first"), fileKey, 0, suite);

    // Same file, different position: the index is bound into the chunk key.
    EXPECT_ANY_THROW(enc.decryptChunk(chunk0, fileKey, 1));
    // Different file: the per-file random key is bound in too.
    EXPECT_ANY_THROW(enc.decryptChunk(chunk0, privmx::crypto::Crypto::randomBytes(32), 0));
}

TEST_F(GroupEnvelope, ChunkCountHasNoTrailingEmptyChunk) {
    constexpr ByteCount C = GroupEnvelopeEncryptor::CHUNK_SIZE;
    EXPECT_EQ(GroupEnvelopeEncryptor::chunkCount(0), 0u);
    EXPECT_EQ(GroupEnvelopeEncryptor::chunkCount(1), 1u);
    EXPECT_EQ(GroupEnvelopeEncryptor::chunkCount(C - 1), 1u);
    EXPECT_EQ(GroupEnvelopeEncryptor::chunkCount(C), 1u); // exact multiple: no extra empty chunk
    EXPECT_EQ(GroupEnvelopeEncryptor::chunkCount(C + 1), 2u);
    EXPECT_EQ(GroupEnvelopeEncryptor::chunkCount(2 * C), 2u);
}

TEST_F(GroupEnvelope, FileEnvelopeRejectsAnUnsignedSizeChange) {
    // `plainSize` is the only thing that makes a dropped trailing chunk detectable, so it has to be inside
    // the signature rather than alongside it.
    std::string fileKey = privmx::crypto::Crypto::randomBytes(32);
    core::Buffer env = enc.packFileEnvelope(groupId, keyId, 999999, fileKey, author, groupEncKey);
    std::string tampered = env.stdString();
    tampered[tampered.size() - 1] = static_cast<char>(tampered[tampered.size() - 1] ^ 0x01);
    EXPECT_ANY_THROW(enc.unpackFileEnvelope(buf(tampered), groupKey));
}

// Both directions find chunk edges purely from the signed `plainSize` — nothing on the wire says where a chunk
// ends — so the sizes must agree exactly at every awkward length or the stream desynchronises.
TEST_F(GroupEnvelope, StreamingRoundTripAtAwkwardSizes) {
    constexpr ByteCount C = GroupEnvelopeEncryptor::CHUNK_SIZE;
    const std::vector<ByteCount> sizes = {0, 1, 15, 16, 17, C - 1, C, C + 1, 2 * C, 2 * C + 3, 3 * C - 1};

    for (ByteCount size : sizes) {
        std::string fileKey = privmx::crypto::Crypto::randomBytes(32);
        std::string plain;
        plain.reserve(size);
        for (ByteCount i = 0; i < size; ++i) {
            plain.push_back(static_cast<char>('a' + (i % 26)));
        }

        // Seal, slicing exactly the way the write path does.
        std::string cipher;
        const ByteCount chunks = GroupEnvelopeEncryptor::chunkCount(size);
        for (ChunkIndex i = 0; i < chunks; ++i) {
            const ByteCount len = GroupEnvelopeEncryptor::plainChunkSizeAt(size, i);
            cipher.append(enc.encryptChunk(buf(plain.substr(i * C, len)), fileKey, i, suite).stdString());
        }

        // Open, taking each chunk's sealed length from the declared size alone — the read path's only clue.
        std::string recovered;
        std::size_t offset = 0;
        for (ChunkIndex i = 0; i < chunks; ++i) {
            const ByteCount need = encryptedChunkSizeFor(
                GroupEnvelopeEncryptor::plainChunkSizeAt(size, i), suite
            );
            ASSERT_LE(offset + need, cipher.size()) << "size " << size << " chunk " << i;
            recovered.append(enc.decryptChunk(buf(cipher.substr(offset, need)), fileKey, i).stdString());
            offset += need;
        }
        // Nothing left over: the predicted lengths accounted for every byte produced.
        EXPECT_EQ(offset, cipher.size()) << "size " << size;
        EXPECT_EQ(recovered, plain) << "size " << size;
    }
}

TEST_F(GroupEnvelope, DroppedTrailingChunkIsOnlyCaughtByTheDeclaredSize) {
    // Two full chunks arrive intact and verify individually; the third never comes. Nothing in chunk 2 says a
    // chunk 3 was owed, so only the signed size in the envelope can notice.
    constexpr ByteCount C = GroupEnvelopeEncryptor::CHUNK_SIZE;
    const ByteCount size = 2 * C + 100;
    EXPECT_EQ(GroupEnvelopeEncryptor::chunkCount(size), 3u);

    std::string fileKey = privmx::crypto::Crypto::randomBytes(32);
    core::Buffer chunk0 = enc.encryptChunk(buf(std::string(C, 'a')), fileKey, 0, suite);
    core::Buffer chunk1 = enc.encryptChunk(buf(std::string(C, 'b')), fileKey, 1, suite);
    // Both open cleanly on their own — that is exactly why the count has to come from somewhere else.
    EXPECT_NO_THROW(enc.decryptChunk(chunk0, fileKey, 0));
    EXPECT_NO_THROW(enc.decryptChunk(chunk1, fileKey, 1));

    const std::size_t delivered = chunk0.size() + chunk1.size();
    std::size_t expected = 0;
    for (ChunkIndex i = 0; i < 3; ++i) {
        expected += encryptedChunkSizeFor(
            GroupEnvelopeEncryptor::plainChunkSizeAt(size, i), suite
        );
    }
    EXPECT_LT(delivered, expected); // the shortfall the close-time check turns into a refusal
}

// -- the suite travels with the file ---------------------------------------------------------------------
//
// A file's chunks sit at `index * encryptedChunkSize(suite)`. If a reader guessed the suite from its own
// build instead of taking it from the envelope, every offset past the first chunk would be wrong — and
// wrong by a whole number of bytes, so it would read *something* rather than fail cleanly.

namespace {

/// A suite other than the build's default — without one the test cannot tell "took it from the
/// header" apart from "took a constant".
core::CryptoSuite otherSuite() {
    for (const core::SuiteId id : core::CryptoSuite::known()) {
        if (id != core::CryptoSuite::defaultForWrite().id()) {
            return core::CryptoSuite::forId(id);
        }
    }
    throw std::logic_error("the registry holds only one suite - this test cannot be run");
}

} // namespace

TEST_F(GroupEnvelope, FileEnvelopeCarriesTheSuiteItWasSealedWith) {
    const core::CryptoSuite other = otherSuite();
    std::string fileKey = privmx::crypto::Crypto::randomBytes(32);
    core::EncKey otherKey{.id = keyId, .key = groupKey, .suite = other};

    auto member = enc.unpackFileEnvelope(
        enc.packFileEnvelope(groupId, keyId, 10, fileKey, author, otherKey), groupKey
    );
    EXPECT_EQ(member.suite.id(), other.id());

    auto anon = enc.unpackAnonymousFileEnvelope(
        enc.packAnonymousFileEnvelope(groupId, grantKey.getPublicKey(), 10, fileKey, other), grantKey
    );
    EXPECT_EQ(anon.suite.id(), other.id());
}

/// The offsets have to follow from the header's suite, not from the reading build's setting.
TEST_F(GroupEnvelope, ChunkOffsetsFollowTheSuiteFromTheHeader) {
    const core::CryptoSuite other = otherSuite();
    constexpr ByteCount C = GroupEnvelopeEncryptor::CHUNK_SIZE;
    const ByteCount size = 2 * C + 13;
    std::string fileKey = privmx::crypto::Crypto::randomBytes(32);

    std::string cipher;
    std::vector<std::size_t> realOffsets;
    for (ChunkIndex i = 0; i < GroupEnvelopeEncryptor::chunkCount(size); ++i) {
        realOffsets.push_back(cipher.size());
        const ByteCount len = GroupEnvelopeEncryptor::plainChunkSizeAt(size, i);
        cipher.append(enc.encryptChunk(buf(std::string(len, 'q')), fileKey, i, other).stdString());
    }

    const auto header = enc.unpackFileEnvelope(
        enc.packFileEnvelope(groupId, keyId, size, fileKey, author,
                             core::EncKey{.id = keyId, .key = groupKey, .suite = other}),
        groupKey
    );
    for (ChunkIndex i = 0; i < realOffsets.size(); ++i) {
        EXPECT_EQ(GroupEnvelopeEncryptor::cipherOffsetOfChunk(i, header.suite), realOffsets[i])
            << "chunk " << i;
    }
}

/// The suite tag sits in the plaintext header, but it is **sealed** along with the rest of it.
/// Swapping it for a suite with a different overhead would shift every offset — hence it must fail.
TEST_F(GroupEnvelope, RewritingTheSuiteByteIsRejected) {
    std::string fileKey = privmx::crypto::Crypto::randomBytes(32);
    core::Buffer env = enc.packFileEnvelope(groupId, keyId, 10, fileKey, author, groupEncKey);

    std::string rewritten = env.stdString();
    rewritten[2] = static_cast<char>(otherSuite().id()); // suite byte sits right after ver and type

    EXPECT_THROW(enc.unpackFileEnvelope(buf(rewritten), groupKey), InvalidEnvelopeFormatException);
}

// -- anonymous files (type 4) --------------------------------------------------------------------------

TEST_F(GroupEnvelope, AnonymousFileEnvelopeRoundTrip) {
    std::string fileKey = privmx::crypto::Crypto::randomBytes(32);
    core::Buffer env = enc.packAnonymousFileEnvelope(groupId, grantKey.getPublicKey(), 4096, fileKey, suite);
    auto header = enc.unpackAnonymousFileEnvelope(env, grantKey);

    EXPECT_EQ(header.type, ENVELOPE_ANONYMOUS);
    EXPECT_EQ(header.groupId, groupId);
    EXPECT_EQ(header.plainSize, 4096u);
    EXPECT_EQ(header.fileKey, fileKey);
    // Nothing to attribute: the sender sealed with a throwaway key.
    EXPECT_TRUE(header.authorPubKey.empty());
    EXPECT_TRUE(header.keyId.empty());
}

TEST_F(GroupEnvelope, AnonymousFileBodyIsIdenticalToAMemberFileBody) {
    // The two file types differ only in how the header wraps the file key. If the bodies ever diverged, the
    // shared chunk arithmetic and the shared streaming path would both be silently wrong for one of them.
    std::string fileKey = privmx::crypto::Crypto::randomBytes(32);
    core::Buffer memberEnv = enc.packFileEnvelope(groupId, keyId, 100, fileKey, author, groupEncKey);
    core::Buffer anonEnv = enc.packAnonymousFileEnvelope(groupId, grantKey.getPublicKey(), 100, fileKey, suite);

    auto a = enc.unpackFileEnvelope(memberEnv, groupKey);
    auto b = enc.unpackAnonymousFileEnvelope(anonEnv, grantKey);
    EXPECT_EQ(a.fileKey, b.fileKey);
    EXPECT_EQ(a.plainSize, b.plainSize);
    EXPECT_EQ(a.type, ENVELOPE_FROM_MEMBER);
    EXPECT_EQ(b.type, ENVELOPE_ANONYMOUS);
}

TEST_F(GroupEnvelope, AnonymousFileIsNotALadderRungOracleEither) {
    // Type 4 unwraps an attacker-supplied ECIES blob with the group's grant key, exactly as type 2 does, so
    // it needs the same domain separation — otherwise closing the hole for messages just moved it to files.
    PrivateKey pastEpochKey = PrivateKey::generateRandom();
    std::string rung = core::Ecies::encrypt(
        grantKey.getPublicKey(), pastEpochKey.toBase58(), PrivateKey::generateRandom()
    );

    std::string forged;
    forged.push_back(static_cast<char>(GroupEnvelopeEncryptor::VERSION));
    forged.push_back(4); // TYPE_ANON_FILE
    forged.push_back(static_cast<char>(suite.id())); // file headers name their suite
    forged.push_back(static_cast<char>(groupId.size()));
    forged.append(groupId);
    std::string pub = grantKey.getPublicKey().toBase58DER();
    forged.push_back(static_cast<char>(pub.size()));
    forged.append(pub);
    forged.push_back(static_cast<char>(rung.size()));
    forged.append(rung);
    forged.append(privmx::crypto::Crypto::randomBytes(64));

    EXPECT_THROW(enc.unpackAnonymousFileEnvelope(buf(forged), grantKey), InvalidEnvelopeFormatException);
}

TEST_F(GroupEnvelope, AnonymousFileRejectsAMismatchedGroupKey) {
    core::Buffer env = enc.packAnonymousFileEnvelope(groupId, grantKey.getPublicKey(), 10, groupKey, suite);
    EXPECT_THROW(
        enc.unpackAnonymousFileEnvelope(env, PrivateKey::generateRandom()), InvalidEnvelopeFormatException
    );
}

TEST_F(GroupEnvelope, FileTypesCannotBeSwappedForEachOther) {
    std::string fileKey = privmx::crypto::Crypto::randomBytes(32);
    core::Buffer memberEnv = enc.packFileEnvelope(groupId, keyId, 10, fileKey, author, groupEncKey);
    core::Buffer anonEnv = enc.packAnonymousFileEnvelope(groupId, grantKey.getPublicKey(), 10, fileKey, suite);

    EXPECT_THROW(enc.unpackAnonymousFileEnvelope(memberEnv, grantKey), InvalidEnvelopeFormatException);
    EXPECT_THROW(enc.unpackFileEnvelope(anonEnv, groupKey), InvalidEnvelopeFormatException);

    // Relabelling the type byte must not work either: the header is sealed inside the payload.
    std::string relabelled = anonEnv.stdString();
    relabelled[1] = 3;
    EXPECT_ANY_THROW(enc.unpackFileEnvelope(buf(relabelled), groupKey));
}

TEST_F(GroupEnvelope, PeekFileRoutesBothKindsAndRejectsMessages) {
    std::string fileKey = privmx::crypto::Crypto::randomBytes(32);
    auto member = enc.peekFile(enc.packFileEnvelope(groupId, keyId, 10, fileKey, author, groupEncKey));
    EXPECT_EQ(member.type, ENVELOPE_FROM_MEMBER);
    EXPECT_EQ(member.keyId, keyId);

    auto anon = enc.peekFile(enc.packAnonymousFileEnvelope(groupId, grantKey.getPublicKey(), 10, fileKey, suite));
    EXPECT_EQ(anon.type, ENVELOPE_ANONYMOUS);
    EXPECT_EQ(anon.groupPubKey, grantKey.getPublicKey().toBase58DER());

    // A message envelope has no body to stream; routing it here would hand back a handle onto nothing.
    EXPECT_THROW(enc.peekFile(enc.packGroupKeyEnvelope(groupId, keyId, buf("x"), author, groupEncKey)),
                 InvalidEnvelopeFormatException);
    EXPECT_THROW(enc.peekFile(enc.packAnonymousEnvelope(groupId, grantKey.getPublicKey(), buf("x"))),
                 InvalidEnvelopeFormatException);
    // ...and conversely a file envelope must not route through the message dispatcher.
    EXPECT_THROW(enc.peek(enc.packAnonymousFileEnvelope(groupId, grantKey.getPublicKey(), 10, fileKey, suite)),
                 InvalidEnvelopeFormatException);
}

// -- random access -------------------------------------------------------------------------------------

TEST_F(GroupEnvelope, CipherOffsetOfChunkMatchesAnActualStream) {
    // The seek is a multiplication, not a lookup, sound only because every chunk but the last is exactly
    // encryptedChunkSize(suite). If that stopped holding, seeks would land mid-chunk — so pin it against a
    // real stream.
    constexpr ByteCount C = GroupEnvelopeEncryptor::CHUNK_SIZE;
    const ByteCount size = 4 * C + 77;
    std::string fileKey = privmx::crypto::Crypto::randomBytes(32);

    std::string cipher;
    std::vector<std::size_t> realOffsets;
    for (ChunkIndex i = 0; i < GroupEnvelopeEncryptor::chunkCount(size); ++i) {
        realOffsets.push_back(cipher.size());
        const ByteCount len = GroupEnvelopeEncryptor::plainChunkSizeAt(size, i);
        cipher.append(enc.encryptChunk(buf(std::string(len, 'k')), fileKey, i, suite).stdString());
    }
    for (ChunkIndex i = 0; i < realOffsets.size(); ++i) {
        EXPECT_EQ(GroupEnvelopeEncryptor::cipherOffsetOfChunk(i, suite), realOffsets[i]) << "chunk " << i;
    }
}

TEST_F(GroupEnvelope, ChunksOpenIndependentlyOfEachOther) {
    // Random access rests on a chunk needing nothing but the file key and its own index — no running state,
    // no prior chunk. Open them backwards to prove it.
    constexpr ByteCount C = GroupEnvelopeEncryptor::CHUNK_SIZE;
    std::string fileKey = privmx::crypto::Crypto::randomBytes(32);
    std::vector<core::Buffer> sealed;
    for (ChunkIndex i = 0; i < 4; ++i) {
        sealed.push_back(enc.encryptChunk(buf(std::string(C, 'a' + i)), fileKey, i, suite));
    }
    for (int i = 3; i >= 0; --i) {
        EXPECT_EQ(enc.decryptChunk(sealed[i], fileKey, static_cast<ChunkIndex>(i)).stdString(), std::string(C, 'a' + i))
            << "chunk " << i;
    }
}

// -- what a finished read means ------------------------------------------------------------------------

// The truth table `finishFileDecryption` acts on, pinned here because the reader that owns the decision needs a
// live bridge to construct — which is how the seeked case below shipped broken.
using Outcome = GroupEnvelopeEncryptor::ReadOutcome;

TEST_F(GroupEnvelope, AStraightReadIsCompleteOnlyWhenEverythingArrived) {
    // all five chunks, nothing left over
    EXPECT_EQ(enc.classifyRead(false, 5, 5, true), Outcome::Complete);
}

TEST_F(GroupEnvelope, AStraightReadMissingChunksIsTruncated) {
    EXPECT_EQ(enc.classifyRead(false, 4, 5, true), Outcome::Truncated);
    EXPECT_EQ(enc.classifyRead(false, 0, 1, true), Outcome::Truncated);
    // Truncation outranks leftover bytes: a short read is the more useful thing to report.
    EXPECT_EQ(enc.classifyRead(false, 4, 5, false), Outcome::Truncated);
}

TEST_F(GroupEnvelope, AStraightReadWithBytesPastTheEndIsOverrun) {
    EXPECT_EQ(enc.classifyRead(false, 5, 5, false), Outcome::Overrun);
}

TEST_F(GroupEnvelope, ASeekedReadIsNeverAnError) {
    // The regression. A range reader stopping mid-chunk ends with fewer chunks opened than the file holds *and*
    // a partly-filled buffer — both look exactly like the two failure cases above, and neither is a failure.
    EXPECT_EQ(enc.classifyRead(true, 2, 5, false), Outcome::PartialRange);  // stopped mid-chunk
    EXPECT_EQ(enc.classifyRead(true, 2, 5, true), Outcome::PartialRange);   // stopped on a boundary
    EXPECT_EQ(enc.classifyRead(true, 5, 5, false), Outcome::PartialRange);  // read to the end, bytes spare
    EXPECT_EQ(enc.classifyRead(true, 0, 5, true), Outcome::PartialRange);   // read nothing at all
}

TEST_F(GroupEnvelope, AnEmptyFileNeedsNoChunks) {
    EXPECT_EQ(GroupEnvelopeEncryptor::chunkCount(0), 0u);
    EXPECT_EQ(enc.classifyRead(false, 0, 0, true), Outcome::Complete);
}

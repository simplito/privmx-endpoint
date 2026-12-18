#ifndef _PRIVMXLIB_ENDPOINT_GROUP_ENCRYPTORS_ENVELOPE_GROUPENVELOPEENCRYPTOR_HPP_
#define _PRIVMXLIB_ENDPOINT_GROUP_ENCRYPTORS_ENVELOPE_GROUPENVELOPEENCRYPTOR_HPP_

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include <privmx/endpoint/core/Buffer.hpp>
#include <privmx/endpoint/core/CoreTypes.hpp>
#include <privmx/endpoint/core/crypto/CryptoSuite.hpp>
#include <privmx/endpoint/core/crypto/PrivateKey.hpp>
#include <privmx/endpoint/core/crypto/PublicKey.hpp>
#include <privmx/endpoint/core/encryptors/DataInnerEncryptorV4.hpp>

#include "privmx/endpoint/group/GroupTypes.hpp"
#include "privmx/endpoint/group/Types.hpp"
#include "privmx/endpoint/group/encryptors/envelope/EnvelopeWire.hpp"

namespace privmx {
namespace endpoint {
namespace group {

// Sealed size of a chunk holding `plainLen` bytes, under `suite`. The overhead comes from `CryptoSuite`
// instead of being restated here, so the two cannot drift apart: an AEAD frame is
// `[suite id][iv][ciphertext||tag]`, with the ciphertext the same length as the plaintext — no block
// padding, unlike the CBC framing this replaced.
//
// Takes the suite rather than reading a build-time constant: a container writing with a differently-framed
// suite would otherwise have its chunk sizes computed wrong. Nothing *addresses* a chunk by multiplying this
// any more — the file manifest lists each chunk's size and digest — so this is a size, not an offset.
inline ByteCount encryptedChunkSizeFor(ByteCount plainLen, const core::CryptoSuite& suite) {
    return plainLen + suite.frameOverhead();
}

/**
 * The group envelope wire format, packing and parsing and the crypto, and nothing else. Every key it needs is
 * passed in, which is what lets the whole format — tamper and replay cases included — be exercised by a unit
 * test with no bridge.
 *
 * Every type is `header || payload`: plaintext routing, then a payload that re-seals the header bytes and
 * compares them on the way out, because a header outside the seal is one anyone can rewrite.
 *
 * ## Notation
 *
 *   u8 x            one octet
 *   u16len x        two big-endian length octets, then x; `EnvelopeWriter::putField` refuses anything
 *                   above 65535 bytes. One octet sufficed until a post-quantum identity's public key
 *                   reached about 1.7 kB — see `VERSION`.
 *   u32be / u64be   fixed-width big-endian integer
 *   encrypt(p, k)   `core::DataInnerEncryptorV4`, an AEAD frame: `u8 suiteId | iv | ciphertext || tag`.
 *                   The ciphertext is as long as the plaintext — no block padding, unlike the CBC
 *                   encoding it replaces. The overhead is constant and `encryptedChunkSizeFor` is
 *                   computed from it; do not restate that arithmetic anywhere else (an e2e test had
 *                   it spelled out by hand and drifted when the frame changed). Each frame names its
 *                   own suite, so reading follows the data and no suite travels in a plain header.
 *   sign(p, priv)   `signAndPackDataWithSignature`; covers only the buffer handed to it, which is why every
 *                   type repeats its header inside the sealed payload.
 *
 * ## Header and binding (all types)
 *
 *   header  = u8 ver | u8 type | u8 flags | type-specific fields
 *   flags   = bit 0: the envelope is bound to a location
 *             bits 1-2: what the content is - 0 a message, 1 a file manifest, 2 the key of a sequence,
 *                       3 a Space's private metadata
 *   binding = sha256(LOCATION_LABEL || canonical path) when bit 0 is set, empty otherwise
 *
 * `binding` is never transmitted. The writer puts it into the signed (or sealed) body right after the header;
 * the reader computes it from the location it is reading at and the two must agree, or the open fails with
 * `EnvelopeWrongLocationException`. "No location" is a value of its own (bit 0 clear), so an envelope written
 * without a location never opens with one and the other way round. `bindLocation` is the canonical path.
 *
 *   recipients = u8 count | count * (u8 kind | u16len id | u16len pubKeyBase58DER | u64be keyVersion)
 *
 * ## TYPE 1 - member -> group, symmetric
 *
 *   header  = ... | u16len groupId | u16len keyId | u16len authorUserId | u16len authorPubKeyDER | u64be keyVersion
 *   payload = encrypt(sign(header || binding || u64be encryptedAt || content, authorPriv), groupKey32)
 *
 * `authorUserId` is the writer's claim, as the public key beside it is: the caller has the UserVerifier confirm
 * that this user holds that key. It is in the header so that a reader can name the author without a directory
 * of every member's key.
 *
 * Re-sealing the header stops a member of two groups re-sealing another member's signed content into the
 * second group under their name, and stops a file envelope being relabelled as a message - which would hand
 * back the file key as if it were message content. `keyVersion` is the writer's claim, for a server that
 * refuses stale writes without holding keys; the caller checks it against the epoch of the key that opened it.
 *
 * ## TYPE 2 - anonymous -> group, ECIES to the group identity key
 *
 *   header  = ... | u16len groupId | u16len groupPubKeyBase58DER
 *   payload = u16len ecies(ECIES_DOMAIN || contentKey32) || encrypt(header || binding || content, contentKey32)
 *
 * No author signature: the sender is anonymous by construction, so one by their throwaway key would attest to
 * nothing. Header integrity rests on the payload's own encrypt-then-MAC instead.
 *
 * `ECIES_DOMAIN` is load-bearing. Epoch-ladder rungs wrap a past grant private key to this same key with the
 * same `core::Ecies`, so without the prefix a rung lifted off the wire could be presented here and opened
 * as message content. A rung's plaintext is a WIF and can never carry it.
 *
 * ## TYPE 5 - outsider -> group, signed
 *
 *   header  = ... | u16len groupId | u16len groupPubKeyBase58DER | u16len senderUserId | u16len senderPubKeyDER
 *             | recipients
 *   payload = u16len ecies(group) | count * u16len ecies(recipient)
 *             || encrypt(sign(header || binding || u64be encryptedAt || content, senderPriv), contentKey32)
 *
 * As type 2, but the writer signs: the group learns who wrote it. Never opened as a member's envelope.
 *
 * ## TYPE 6 - member -> group and further recipients
 *
 *   header  = ... | u16len groupId | u16len keyId | u16len authorUserId | u16len authorPubKeyDER | u64be keyVersion
 *             | recipients
 *   payload = u16len encrypt(KEY_WRAP_LABEL || contentKey32, groupKey32) | count * u16len ecies(recipient)
 *             || encrypt(sign(header || binding || u64be encryptedAt || content, authorPriv), contentKey32)
 *
 * The content key is wrapped once per reader; the list of readers is in the signed header, so a server cannot
 * add or drop one unnoticed. The home group opens it as a member's envelope (`openMemberEnvelope`), every
 * other reader with `openSharedEnvelope`, as do the further recipients of a type 5.
 *
 * ## TYPE 9 - a recipient of a Space -> the Space, symmetric
 *
 *   header  = ... | u16len viaGroupId | u16len spaceId | u16len authorUserId | u16len authorPubKeyDER | u64be keyVersion
 *   payload = encrypt(sign(header || binding || u64be encryptedAt || content, authorPriv), spaceKey32)
 *
 * `viaGroupId` is the recipient group the author says they had the Space's key through (empty for an author
 * who is a recipient themselves); `keyVersion` is the version of the Space's key. Both signed, both claims: the
 * caller checks the version against the key that opened it, and the group against its roster.
 *
 * A version of a Space's key, wrapped for one recipient (not an envelope; stored by the Bridge):
 *
 *   data      = u8 1 | u16len signerUserId | u16len signerPubKeyDER | u16len recipientPubKeyBase58DER
 *               | u16len ecies(SPACE_KEY_DOMAIN || spaceKey32)
 *   signature = sign(sha256(SPACE_KEY_LABEL || u16len spaceId || u64be keyVersion || u8 kind || u16len recipientId
 *               || u64be groupKeyVersion || data), signerPriv)
 *
 * The Bridge holds no key to wrap, but it could store a wrap of a key of its own: the signature, by a user the
 * UserVerifier vouches for, is what a reader has against that.
 *
 * ## Files (content 1, any type above)
 *
 *   content = fileKey32 | u32be count | count * (u32be plainSize | sha256(cipher_i))
 *   body    = for each chunk i: cipher_i = encrypt(plain_i, hmac-sha256(fileKey, CHUNK_KEY_LABEL || u32be i))
 *
 * The envelope is made when the file ends. A chunk is whatever the writer sealed in one go, at most
 * `CHUNK_SIZE`; its size and the digest of its ciphertext are listed, so the reader re-cuts the ciphertext
 * without being told the sizes by anybody else, a dropped or added chunk shows, and - in a signed envelope -
 * the bytes are the author's: every member knows the file key, none can forge the author's list.
 * (Types 3 and 4, file headers with a size declared up front, are gone.)
 *
 * ## Sequences (content 2, a member's envelope)
 *
 *   content = sequenceKey32
 *   id      = the first 16 bytes of sha256(the header envelope)
 *   item    = u8 ver | u8 7 | id16 | u64be index
 *             | encrypt(data, hmac-sha256(sequenceKey, SEQUENCE_ITEM_LABEL || u64be index))
 *   mark    = u8 ver | u8 8 | id16 | u64be count
 *             | encrypt(sign(SEQUENCE_MARK_LABEL || id16 || u64be count || u8 closed || transcript32, authorPriv),
 *                       hmac-sha256(sequenceKey, SEQUENCE_MARK_LABEL))
 *   transcript_0 = sha256(SEQUENCE_MARK_LABEL || id16), transcript_n+1 = sha256(transcript_n || sha256(item_n))
 *
 * An item is not signed: its key says which sequence and which position it belongs to, and that whoever
 * made it holds the sequence key. A mark is the author's signature over every item up to it.
 */
class GroupEnvelopeEncryptor {
public:
    // 2 since the per-chunk key derivation moved from `sha256(fileKey || i)` to a keyed, labelled HMAC.
    // 3: every type gained the flags octet and the location binding; member types the key version.
    //
    // 4 widened every field's length prefix from one octet to two. A post-quantum identity's public key
    // is about 1.7 kB and the author's key is a field, so one octet stopped being enough. A v3 reader
    // would take the high octet for the whole length and parse the rest as garbage, so the version
    // has to move with the format.
    static constexpr std::uint8_t VERSION = 4;

    // Plaintext bytes per file chunk. Fixed rather than carried in the envelope, so a hostile header cannot
    // force a divide-by-zero or an allocation bomb. `VERSION` is the upgrade path if it ever has to change.
    static constexpr ByteCount CHUNK_SIZE = 128 * 1024;

    static constexpr std::size_t DIGEST_SIZE = 32;
    static constexpr std::size_t SEQUENCE_ID_SIZE = 16;

    // After a seek a partly-filled buffer is the expected outcome, so leftover bytes are not an error there.
    enum class ReadOutcome {
        // Every chunk the envelope called for arrived, and nothing followed them.
        Complete,
        // Fewer chunks arrived than the envelope calls for. A dropped tail, or an unfinished write.
        Truncated,
        // Every chunk arrived, and then more bytes followed.
        Overrun,
        // A seeked reader stopped early. Not an error — and not a whole-file guarantee either.
        PartialRange,
    };

    // `chunksOpened` is how many chunks were actually opened, `chunksExpected` what the envelope calls for. A
    // seeked reader chose what to read, so neither completeness question applies and both checks would misfire.
    static ReadOutcome classifyRead(bool seeked, ByteCount chunksOpened, ByteCount chunksExpected, bool bufferEmpty) {
        if (seeked) {
            return ReadOutcome::PartialRange;
        }
        if (chunksOpened < chunksExpected) {
            return ReadOutcome::Truncated;
        }
        if (!bufferEmpty) {
            return ReadOutcome::Overrun;
        }
        return ReadOutcome::Complete;
    }

    // The canonical form of a location, hashed. Two paths bind alike only if they have the same segments, each of
    // the same kind and the same bytes. An empty path is refused: "no location" is `EnvelopeBinding{}`.
    static EnvelopeBinding bindLocation(const Path& location);
    // The one spelling of a path that `bindLocation` hashes: its segments, each with its kind and length.
    static std::string canonicalPath(const Path& path);

    // -- messages ----------------------------------------------------------------------------------------

    // Type 1, or type 6 when `recipients` is not empty.
    //
    // `groupKey` is the container's key **with its suite** — the write algorithm follows the container,
    // not a build-time constant. Reads take the bare key, since the frame names its own suite.
    core::Buffer packMemberEnvelope(
        const std::string& groupId,
        const std::string& keyId,
        const core::Buffer& content,
        const core::PrivateKey& authorPrivKey,
        const core::EncKey& groupKey,
        const EnvelopeSeal& seal,
        const std::vector<WireRecipient>& recipients = {}
    );

    // Type 5.
    core::Buffer packOutsiderEnvelope(
        const std::string& groupId,
        const core::PublicKey& groupPubKey,
        const core::Buffer& content,
        const core::PrivateKey& senderPrivKey,
        const EnvelopeSeal& seal,
        const std::vector<WireRecipient>& recipients = {}
    );

    // Type 2.
    core::Buffer packAnonymousEnvelope(
        const std::string& groupId,
        const core::PublicKey& groupPubKey,
        const core::Buffer& content,
        const EnvelopeBinding& binding
    );

    // Types 1 and 6, with the home group's key.
    OpenedEnvelope openMemberEnvelope(
        const core::Buffer& envelope,
        const std::string& groupKey,
        const EnvelopeBinding& binding
    );
    // Type 5, with the home group's private key.
    OpenedEnvelope openOutsiderEnvelope(
        const core::Buffer& envelope,
        const core::PrivateKey& groupPrivKey,
        const EnvelopeBinding& binding
    );
    // Type 2.
    OpenedEnvelope openAnonymousEnvelope(
        const core::Buffer& envelope,
        const core::PrivateKey& groupPrivKey,
        const EnvelopeBinding& binding
    );
    // Types 5 and 6, as the recipient at `recipientIndex` in the header's list, with that recipient's private key.
    // What is NOT established is the home group: the result says so (`homeGroupUnverified`).
    OpenedEnvelope openSharedEnvelope(
        const core::Buffer& envelope,
        std::size_t recipientIndex,
        const core::PrivateKey& recipientPrivKey,
        const EnvelopeBinding& binding
    );

    // -- spaces -----------------------------------------------------------------------------------------

    // Type 9. `seal.keyVersion` is the version of the Space's key.
    // The key is a bare one, unlike a group's: a Space has no policy that could name a crypto suite, so the
    // frame is written with this build's default. The frame names it, so reads are unaffected.
    core::Buffer packSpaceEnvelope(
        const std::string& spaceId,
        const std::string& viaGroupId,
        const core::Buffer& content,
        const core::PrivateKey& authorPrivKey,
        const std::string& spaceKey,
        const EnvelopeSeal& seal
    );
    // `groupId` in the result is the group the author wrote through; `keyVersion` the Space key's version.
    OpenedEnvelope openSpaceEnvelope(
        const core::Buffer& envelope,
        const std::string& spaceKey,
        const EnvelopeBinding& binding
    );

    // What one wrapped version of a Space's key is about. All of it is signed.
    struct SpaceKeySlot {
        std::string spaceId{};
        std::int64_t keyVersion = 0;
        bool isGroup = false;
        std::string recipientId{};
        std::int64_t groupKeyVersion = 0; // groups only
    };
    struct SpaceKeyWrap {
        std::string data{};
        std::string signature{};
    };
    // The plain part of `data`: who signed, and which key it is wrapped to.
    struct SpaceKeyWrapHeader {
        std::string signerUserId{};
        std::string signerPubKey{};    // base58-DER
        std::string recipientPubKey{}; // base58-DER
    };
    SpaceKeyWrap wrapSpaceKey(
        const std::string& spaceKey,
        const SpaceKeySlot& slot,
        const core::PublicKey& recipientPubKey,
        const std::string& signerUserId,
        const core::PrivateKey& signerPrivKey
    );
    static SpaceKeyWrapHeader peekSpaceKeyWrap(const std::string& data);
    // Checks the signature over `slot` and `data` with the signer's key named in `data`, then unwraps. Whether
    // that signer is who they say is the caller's to ask the UserVerifier.
    std::string unwrapSpaceKey(
        const SpaceKeyWrap& wrap,
        const SpaceKeySlot& slot,
        const core::PrivateKey& recipientPrivKey
    );

    // -- files -------------------------------------------------------------------------------------------

    // The content of a file envelope, and back. Reading refuses a list that is not exactly `count` entries, a
    // chunk above `CHUNK_SIZE` and an empty one.
    //
    // The manifest names the suite the chunks were sealed with. A chunk frame names its own suite too, but a
    // reader has to size and address chunks before it has a single byte of them — and here the tag sits inside
    // the envelope, so nobody outside can restate it.
    static core::Buffer packFileManifest(
        const std::string& fileKey,
        const std::vector<FileChunk>& chunks,
        const core::CryptoSuite& suite
    );
    static std::vector<FileChunk> readFileManifest(
        const core::Buffer& manifest,
        std::string& fileKey,
        core::CryptoSuite& suite
    );

    // `suite` is the container's: a file's chunks are all sealed with one, and the manifest's digests are
    // taken over the ciphertext, so sealing and listing cannot disagree.
    core::Buffer encryptChunk(
        const core::Buffer& plainChunk,
        const std::string& fileKey,
        ChunkIndex index,
        const core::CryptoSuite& suite
    );
    // No suite: every chunk frame names its own, so opening follows the data.
    core::Buffer decryptChunk(const core::Buffer& cipherChunk, const std::string& fileKey, ChunkIndex index);

    // -- sequences --------------------------------------------------------------------------------------

    struct SequenceWire {
        bool isMark = false;
        std::string sequenceId{}; // raw, SEQUENCE_ID_SIZE bytes
        std::uint64_t index = 0;  // an item's position; a mark's item count
        std::string sealed{};
    };
    struct SequenceMark {
        std::uint64_t count = 0;
        bool closed = false;
        std::string transcript{};
    };
    static std::string sequenceIdOf(const core::Buffer& headerEnvelope);
    static std::string sequenceTranscriptStart(const std::string& sequenceId);
    static std::string sequenceTranscriptNext(const std::string& transcript, const core::Buffer& item);
    static SequenceWire parseSequenceWire(const core::Buffer& itemOrMark);
    // `suite` is the container's, as for every other write: the item and mark keys are derived from the
    // sequence key, but the frames around them are the container's data. Reads take none — each frame
    // names its own.
    core::Buffer packSequenceItem(
        const std::string& sequenceId,
        const std::string& sequenceKey,
        std::uint64_t index,
        const core::Buffer& data,
        const core::CryptoSuite& suite
    );
    core::Buffer openSequenceItem(const SequenceWire& item, const std::string& sequenceKey);
    core::Buffer packSequenceMark(
        const std::string& sequenceId,
        const std::string& sequenceKey,
        const SequenceMark& mark,
        const core::PrivateKey& authorPrivKey,
        const core::CryptoSuite& suite
    );
    // Throws unless `authorPubKey` signed it, for this sequence, with the count its plain part shows.
    SequenceMark openSequenceMark(
        const SequenceWire& mark,
        const std::string& sequenceKey,
        const std::string& authorPubKey
    );

    // -- dispatch ----------------------------------------------------------------------------------------

    // Envelopes of one content only. Any other is refused: a file's manifest must not come back as message
    // content, and a message has no chunks to stream.
    EnvelopeRouting peek(const core::Buffer& envelope, EnvelopeContent content = EnvelopeContent::Message);

    // Any content; `content` in the result says which. For a caller that only inspects (a server's write gate).
    static EnvelopeRouting peekAny(const core::Buffer& envelope);

private:
    // The type octet of each envelope type, as the format notes above spell them out.
    static constexpr std::uint8_t TYPE_GROUP_KEY = 1;
    static constexpr std::uint8_t TYPE_ANONYMOUS = 2;
    // 3 and 4 were file headers with a declared size; not reused.
    static constexpr std::uint8_t TYPE_OUTSIDER = 5;
    static constexpr std::uint8_t TYPE_MEMBER_SHARED = 6;
    static constexpr std::uint8_t TYPE_SEQUENCE_ITEM = 7;
    static constexpr std::uint8_t TYPE_SEQUENCE_MARK = 8;
    static constexpr std::uint8_t TYPE_SPACE = 9;

    static constexpr std::uint8_t FLAG_HAS_LOCATION = 0x01;
    static constexpr std::uint8_t FLAG_CONTENT_SHIFT = 1;
    static constexpr std::uint8_t FLAG_CONTENT_MASK = 0x06;
    static constexpr std::uint8_t RECIPIENT_GROUP = 1;
    static constexpr std::uint8_t RECIPIENT_USER = 2;

    static constexpr std::size_t LOCATION_DIGEST_SIZE = 32;

    static constexpr std::size_t CONTENT_KEY_SIZE = 32;

    // Domain separator on the ECIES plaintext. See the note in the .cpp — it is load-bearing, not decoration.
    static const std::string ECIES_DOMAIN;

    // Domain label on the per-chunk key derivation. See `chunkKey` in the .cpp.
    static const std::string CHUNK_KEY_LABEL;
    // Domain label on the location digest (`bindLocation`).
    static const std::string LOCATION_LABEL;
    static const std::string KEY_WRAP_LABEL;
    static const std::string SPACE_KEY_DOMAIN;
    static const std::string SPACE_KEY_LABEL;
    static const std::string SEQUENCE_ITEM_LABEL;
    static const std::string SEQUENCE_MARK_LABEL;

    // A header as read off the wire: its fields, and the exact bytes the writer signed or sealed.
    struct ParsedHeader {
        std::uint8_t wireType = 0;
        EnvelopeRouting routing{};
        std::string bytes{};
    };
    static ParsedHeader parseHeader(EnvelopeReader& cursor);

    static std::string writeHeader(
        std::uint8_t type,
        const EnvelopeBinding& binding,
        const std::vector<std::string>& fields
    );
    static void putRecipients(std::string& header, const std::vector<WireRecipient>& recipients);
    // The echoed header and the binding, checked; returns where the rest of `plain` starts.
    static std::size_t checkSealedPrefix(
        const std::string& plain,
        const ParsedHeader& header,
        const EnvelopeBinding& binding
    );
    // header || binding || u64be encryptedAt || content, signed; shared by every signed message type.
    core::Buffer signMessage(
        const std::string& header,
        const EnvelopeSeal& seal,
        const core::Buffer& content,
        const core::PrivateKey& signer
    );
    OpenedEnvelope openSignedMessage(
        const std::string& sealed,
        const std::string& contentKey,
        const ParsedHeader& header,
        const EnvelopeBinding& binding,
        EnvelopeType type
    );
    static std::string chunkKey(const std::string& fileKey, ChunkIndex index);

    // ECIES key wrap of `contentKey` to `pubKey`, with a throwaway sender key.
    static std::string wrapContentKey(
        const core::PublicKey& pubKey,
        const std::string& contentKey,
        const std::string& domain = ECIES_DOMAIN
    );
    // Inverse, including the domain check that keeps epoch-ladder rungs out.
    static std::string unwrapContentKey(
        const core::PrivateKey& groupPrivKey,
        const std::string& groupPubKeyBase58,
        const std::string& wrap,
        const std::string& domain = ECIES_DOMAIN
    );
    static std::string spaceKeySignedBytes(const SpaceKeySlot& slot, const std::string& data);

    core::DataInnerEncryptorV4 _dataEncryptor;
};

} // namespace group
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_GROUP_ENCRYPTORS_ENVELOPE_GROUPENVELOPEENCRYPTOR_HPP_

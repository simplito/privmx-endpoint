#include "privmx/endpoint/group/encryptors/envelope/GroupEnvelopeEncryptor.hpp"

#include <limits>

#include <privmx/endpoint/core/CoreException.hpp>
#include <privmx/endpoint/core/crypto/Ecies.hpp>
#include <privmx/endpoint/core/crypto/FormatHash.hpp>
#include <privmx/endpoint/core/crypto/PublicKeyCache.hpp>

#include "privmx/endpoint/group/GroupException.hpp"
#include "privmx/endpoint/group/encryptors/envelope/EnvelopeWire.hpp"

using namespace privmx::endpoint;
using namespace privmx::endpoint::group;

// Load-bearing: epoch-ladder rungs wrap a past grant private key to the same key with the same `EciesEncryptor`,
// so without this prefix a rung could be replayed as a type 2 envelope and opened as message content.
const std::string GroupEnvelopeEncryptor::ECIES_DOMAIN = "PMXENV1";

const std::string GroupEnvelopeEncryptor::CHUNK_KEY_LABEL = "privmx/group/file-chunk";

// Domain label on the location digest: a digest of a path can never be mistaken for a digest of anything else.
const std::string GroupEnvelopeEncryptor::LOCATION_LABEL = "privmx/group/location";

// Domain label on a content key sealed under a group's symmetric key (type 6). Without it that seal is an
// ordinary ciphertext under the group key, which is also what a type 1 payload is.
const std::string GroupEnvelopeEncryptor::KEY_WRAP_LABEL = "PMXENVK";
// A Space key's wrap is the same ECIES construction as an envelope's content key, to the same kind of key. Its own
// domain keeps one from being presented as the other.
const std::string GroupEnvelopeEncryptor::SPACE_KEY_DOMAIN = "PMXSPC1";
const std::string GroupEnvelopeEncryptor::SPACE_KEY_LABEL = "privmx/space/key";
const std::string GroupEnvelopeEncryptor::SEQUENCE_ITEM_LABEL = "privmx/group/sequence-item";
const std::string GroupEnvelopeEncryptor::SEQUENCE_MARK_LABEL = "privmx/group/sequence-mark";

// -- header --------------------------------------------------------------------------------------------

// Length-prefixed and kind-tagged, so no two different paths share an encoding: {"ab"} is not {"a","b"}, and a
// name is not an identifier with the same bytes.
std::string GroupEnvelopeEncryptor::canonicalPath(const Path& path) {
    std::string canonical = EnvelopeWriter::toBE(path.size(), 4);
    for (const PathSegment& segment : path) {
        canonical.push_back(segment.isId ? '\x01' : '\x00');
        canonical.append(EnvelopeWriter::toBE(segment.value.size(), 4));
        canonical.append(segment.value.stdString());
    }
    return canonical;
}

// With no segment every value of a group would be bound to the same spot, and any two could be swapped.
EnvelopeBinding GroupEnvelopeEncryptor::bindLocation(const Path& location) {
    if (location.empty()) {
        throw InvalidEnvelopeFormatException("a location needs at least one segment");
    }
    return EnvelopeBinding{
        .hasLocation = true,
        .locationDigest = core::FormatHash::sha256(LOCATION_LABEL + canonicalPath(location)),
    };
}

std::string GroupEnvelopeEncryptor::writeHeader(
    std::uint8_t type,
    const EnvelopeBinding& binding,
    const std::vector<std::string>& fields
) {
    if (binding.hasLocation != (binding.locationDigest.size() == LOCATION_DIGEST_SIZE) ||
        (!binding.hasLocation && !binding.locationDigest.empty())) {
        throw InvalidEnvelopeFormatException("malformed location binding");
    }
    std::string header;
    header.push_back(static_cast<char>(VERSION));
    header.push_back(static_cast<char>(type));
    header.push_back(
        static_cast<char>(
            (binding.hasLocation ? FLAG_HAS_LOCATION : 0) |
            (static_cast<std::uint8_t>(binding.content) << FLAG_CONTENT_SHIFT)
        )
    );
    for (const std::string& field : fields) {
        EnvelopeWriter::putField(header, field);
    }
    return header;
}

void GroupEnvelopeEncryptor::putRecipients(std::string& header, const std::vector<WireRecipient>& recipients) {
    if (recipients.size() > 255) {
        throw InvalidEnvelopeFormatException("an envelope takes at most 255 further recipients");
    }
    header.push_back(static_cast<char>(recipients.size()));
    for (const WireRecipient& recipient : recipients) {
        header.push_back(static_cast<char>(recipient.isGroup ? RECIPIENT_GROUP : RECIPIENT_USER));
        EnvelopeWriter::putField(header, recipient.id);
        EnvelopeWriter::putField(header, recipient.pubKey);
        header.append(EnvelopeWriter::toBE(static_cast<std::uint64_t>(recipient.keyVersion), 8));
    }
}

GroupEnvelopeEncryptor::ParsedHeader GroupEnvelopeEncryptor::parseHeader(EnvelopeReader& cursor) {
    if (cursor.readU8() != VERSION) {
        throw InvalidEnvelopeFormatException("unsupported envelope version");
    }
    ParsedHeader header;
    header.wireType = cursor.readU8();
    std::uint8_t flags = cursor.readU8();
    const std::uint8_t content = (flags & FLAG_CONTENT_MASK) >> FLAG_CONTENT_SHIFT;
    if ((flags & ~(FLAG_HAS_LOCATION | FLAG_CONTENT_MASK)) != 0 ||
        content > static_cast<std::uint8_t>(EnvelopeContent::SpaceMeta)) {
        throw InvalidEnvelopeFormatException("unknown envelope flags");
    }
    EnvelopeRouting& routing = header.routing;
    routing.hasLocation = (flags & FLAG_HAS_LOCATION) != 0;
    routing.content = static_cast<EnvelopeContent>(content);
    routing.groupId = cursor.readField();

    const std::uint8_t type = header.wireType;
    if (type == TYPE_SPACE) {
        routing.type = ENVELOPE_FROM_MEMBER;
        routing.spaceId = cursor.readField();
        if (routing.spaceId.empty()) {
            throw InvalidEnvelopeFormatException("an envelope in a Space names the Space");
        }
        routing.authorUserId = cursor.readField();
        routing.authorPubKey = core::PublicKey::fromDER(cursor.readField()).toBase58DER();
        routing.keyVersion = static_cast<std::int64_t>(cursor.readU64());
        header.bytes = cursor.consumed();
        return header;
    }
    const bool memberKeyed = type == TYPE_GROUP_KEY || type == TYPE_MEMBER_SHARED;
    const bool pubKeyed = type == TYPE_ANONYMOUS || type == TYPE_OUTSIDER;
    if (!memberKeyed && !pubKeyed) {
        throw InvalidEnvelopeFormatException("unsupported envelope type");
    }
    if (memberKeyed) {
        routing.type = ENVELOPE_FROM_MEMBER;
        routing.keyId = cursor.readField();
        routing.authorUserId = cursor.readField();
        routing.authorPubKey = core::PublicKey::fromDER(cursor.readField()).toBase58DER();
        routing.keyVersion = static_cast<std::int64_t>(cursor.readU64());
    } else {
        routing.type = type == TYPE_OUTSIDER ? ENVELOPE_FROM_OUTSIDER : ENVELOPE_ANONYMOUS;
        routing.groupPubKey = cursor.readField();
        if (type == TYPE_OUTSIDER) {
            routing.authorUserId = cursor.readField();
            routing.authorPubKey = core::PublicKey::fromDER(cursor.readField()).toBase58DER();
        }
    }
    if (type == TYPE_OUTSIDER || type == TYPE_MEMBER_SHARED) {
        std::size_t count = cursor.readU8();
        routing.recipients.reserve(count);
        for (std::size_t i = 0; i < count; ++i) {
            WireRecipient recipient;
            std::uint8_t kind = cursor.readU8();
            if (kind != RECIPIENT_GROUP && kind != RECIPIENT_USER) {
                throw InvalidEnvelopeFormatException("unknown envelope recipient kind");
            }
            recipient.isGroup = kind == RECIPIENT_GROUP;
            recipient.id = cursor.readField();
            recipient.pubKey = cursor.readField();
            recipient.keyVersion = static_cast<std::int64_t>(cursor.readU64());
            routing.recipients.push_back(std::move(recipient));
        }
    }
    header.bytes = cursor.consumed();
    return header;
}

std::size_t GroupEnvelopeEncryptor::checkSealedPrefix(
    const std::string& plain,
    const ParsedHeader& header,
    const EnvelopeBinding& binding
) {
    // The header the writer signed (or sealed) must be the header we were served. Anything else is a rewrite:
    // another group's id, another key, another author, another list of readers, or a relabelled type.
    if (plain.rfind(header.bytes, 0) != 0) {
        throw InvalidEnvelopeFormatException("envelope header does not match the sealed header");
    }
    if (header.routing.content != binding.content) {
        throw InvalidEnvelopeFormatException("envelope carries another kind of content");
    }
    std::size_t offset = header.bytes.size();
    // From here on the envelope is authentic; what is left to decide is whether it belongs where it was found.
    if (header.routing.hasLocation != binding.hasLocation) {
        throw EnvelopeWrongLocationException(
            binding.hasLocation ? "envelope is bound to no location" : "envelope is bound to a location"
        );
    }
    if (binding.hasLocation) {
        if (plain.size() - offset < LOCATION_DIGEST_SIZE) {
            throw InvalidEnvelopeFormatException("envelope truncated");
        }
        if (plain.compare(offset, LOCATION_DIGEST_SIZE, binding.locationDigest) != 0) {
            throw EnvelopeWrongLocationException("envelope was written for another location");
        }
        offset += LOCATION_DIGEST_SIZE;
    }
    return offset;
}

// Binding the index makes a chunk unusable in any other position; binding the per-file key makes it unusable in
// any other file. The label keeps this separate from future derivations off the same key.
std::string GroupEnvelopeEncryptor::chunkKey(const std::string& fileKey, ChunkIndex index) {
    return core::FormatHash::hmacSha256(fileKey, CHUNK_KEY_LABEL + EnvelopeWriter::toBE(index, 4));
}

// The sender key is a throwaway, never retained: it carries out one ECDH with the reader's key. A fresh one per
// wrap, because the ECIES layer derives its IV from it.
std::string GroupEnvelopeEncryptor::wrapContentKey(
    const core::PublicKey& pubKey,
    const std::string& contentKey,
    const std::string& domain
) {
    core::PrivateKey ephemeralPrivKey = core::PrivateKey::generateRandom();
    return core::Ecies::encrypt(pubKey, domain + contentKey, ephemeralPrivKey);
}

// The key we resolved must be the key the envelope names, or a hostile server could steer us onto another epoch's
// key. A blob that is not ours — above all an epoch-ladder rung — is refused: see ECIES_DOMAIN.
std::string GroupEnvelopeEncryptor::unwrapContentKey(
    const core::PrivateKey& groupPrivKey,
    const std::string& groupPubKeyBase58,
    const std::string& wrap,
    const std::string& domain
) {
    if (groupPrivKey.getPublicKey() !=
        core::PublicKeyCache::getInstance()->fromBase58DER(groupPubKeyBase58)) {
        throw InvalidEnvelopeFormatException("resolved key does not match the key named by the envelope");
    }
    std::string unwrapped = core::Ecies::decrypt(groupPrivKey, wrap);
    if (unwrapped.rfind(domain, 0) != 0 || unwrapped.size() != domain.size() + CONTENT_KEY_SIZE) {
        throw InvalidEnvelopeFormatException("wrapped key is not a group envelope key");
    }
    return unwrapped.substr(domain.size());
}

// -- signed messages: types 1, 5, 6 ----------------------------------------------------------------------

core::Buffer GroupEnvelopeEncryptor::signMessage(
    const std::string& header,
    const EnvelopeSeal& seal,
    const core::Buffer& content,
    const core::PrivateKey& signer
) {
    return _dataEncryptor.signAndPackDataWithSignature(
        core::Buffer::from(
            header +
            seal.binding.locationDigest +
            EnvelopeWriter::toBE(static_cast<std::uint64_t>(seal.encryptedAt), 8) +
            content.stdString()
        ),
        signer
    );
}

OpenedEnvelope GroupEnvelopeEncryptor::openSignedMessage(
    const std::string& sealed,
    const std::string& contentKey,
    const ParsedHeader& header,
    const EnvelopeBinding& binding,
    EnvelopeType type
) {
    core::PublicKey authorPubKey = core::PublicKey::fromBase58DER(header.routing.authorPubKey);
    std::string plain = _dataEncryptor
                            .verifyAndExtractData(
                                _dataEncryptor.decrypt(core::Buffer::from(sealed), contentKey), authorPubKey
                            )
                            .stdString();
    std::size_t offset = checkSealedPrefix(plain, header, binding);
    EnvelopeReader inner(plain);
    inner.skip(offset);
    std::int64_t encryptedAt = static_cast<std::int64_t>(inner.readU64());
    return OpenedEnvelope{
        .data = core::Buffer::from(inner.readRest()),
        .groupId = header.routing.groupId,
        .keyId = header.routing.keyId,
        .keyVersion = header.routing.keyVersion,
        .authorUserId = header.routing.authorUserId,
        .authorPubKey = header.routing.authorPubKey,
        .encryptedAt = encryptedAt,
        .recipients = header.routing.recipients,
        .type = type,
    };
}

core::Buffer GroupEnvelopeEncryptor::packMemberEnvelope(
    const std::string& groupId,
    const std::string& keyId,
    const core::Buffer& content,
    const core::PrivateKey& authorPrivKey,
    const core::EncKey& groupKey,
    const EnvelopeSeal& seal,
    const std::vector<WireRecipient>& recipients
) {
    const bool shared = !recipients.empty();
    std::string header = writeHeader(
        shared ? TYPE_MEMBER_SHARED : TYPE_GROUP_KEY, seal.binding,
        {groupId, keyId, seal.authorUserId, authorPrivKey.getPublicKey().toDER()}
    );
    header.append(EnvelopeWriter::toBE(static_cast<std::uint64_t>(seal.keyVersion), 8));
    if (!shared) {
        return core::Buffer::from(
            header + _dataEncryptor.encrypt(signMessage(header, seal, content, authorPrivKey), groupKey).stdString()
        );
    }
    putRecipients(header, recipients);
    std::string contentKey = core::CryptoSuite::randomBytes(CONTENT_KEY_SIZE);
    std::string out = header;
    EnvelopeWriter::putField(
        out, _dataEncryptor.encrypt(core::Buffer::from(KEY_WRAP_LABEL + contentKey), groupKey).stdString()
    );
    for (const WireRecipient& recipient : recipients) {
        EnvelopeWriter::putField(
            out, wrapContentKey(core::PublicKey::fromBase58DER(recipient.pubKey), contentKey)
        );
    }
    // The container's suite for the content key too: the whole envelope is one container's data.
    out.append(
        _dataEncryptor
            .encrypt(
                signMessage(header, seal, content, authorPrivKey),
                core::EncKey{.id = "", .key = contentKey, .suite = groupKey.suite}
            )
            .stdString()
    );
    return core::Buffer::from(out);
}

OpenedEnvelope GroupEnvelopeEncryptor::openMemberEnvelope(
    const core::Buffer& envelope,
    const std::string& groupKey,
    const EnvelopeBinding& binding
) {
    EnvelopeReader cursor(envelope.stdString());
    ParsedHeader header = parseHeader(cursor);
    if (header.wireType == TYPE_GROUP_KEY) {
        return openSignedMessage(cursor.readRest(), groupKey, header, binding, ENVELOPE_FROM_MEMBER);
    }
    if (header.wireType != TYPE_MEMBER_SHARED) {
        throw InvalidEnvelopeFormatException("not a member envelope");
    }
    std::string wrapped = _dataEncryptor.decrypt(core::Buffer::from(cursor.readField()), groupKey).stdString();
    if (wrapped.rfind(KEY_WRAP_LABEL, 0) != 0 || wrapped.size() != KEY_WRAP_LABEL.size() + CONTENT_KEY_SIZE) {
        throw InvalidEnvelopeFormatException("wrapped key is not a group envelope key");
    }
    for (std::size_t i = 0; i < header.routing.recipients.size(); ++i) {
        cursor.readField(); // the other readers' wraps
    }
    return openSignedMessage(
        cursor.readRest(), wrapped.substr(KEY_WRAP_LABEL.size()), header, binding, ENVELOPE_FROM_MEMBER
    );
}

core::Buffer GroupEnvelopeEncryptor::packOutsiderEnvelope(
    const std::string& groupId,
    const core::PublicKey& groupPubKey,
    const core::Buffer& content,
    const core::PrivateKey& senderPrivKey,
    const EnvelopeSeal& seal,
    const std::vector<WireRecipient>& recipients
) {
    std::string header = writeHeader(
        TYPE_OUTSIDER, seal.binding,
        {groupId, groupPubKey.toBase58DER(), seal.authorUserId, senderPrivKey.getPublicKey().toDER()}
    );
    putRecipients(header, recipients);
    std::string contentKey = core::CryptoSuite::randomBytes(CONTENT_KEY_SIZE);
    std::string out = header;
    EnvelopeWriter::putField(out, wrapContentKey(groupPubKey, contentKey));
    for (const WireRecipient& recipient : recipients) {
        EnvelopeWriter::putField(
            out, wrapContentKey(core::PublicKey::fromBase58DER(recipient.pubKey), contentKey)
        );
    }
    // The sender's suite, not the container's: an outsider holds only the group's public key and cannot know
    // its policy. Harmless — the frame names the suite it was written with, and reads follow the frame.
    out.append(
        _dataEncryptor
            .encrypt(
                signMessage(header, seal, content, senderPrivKey),
                core::EncKey{.id = "", .key = contentKey, .suite = core::CryptoSuite::defaultForWrite()}
            )
            .stdString()
    );
    return core::Buffer::from(out);
}

OpenedEnvelope GroupEnvelopeEncryptor::openOutsiderEnvelope(
    const core::Buffer& envelope,
    const core::PrivateKey& groupPrivKey,
    const EnvelopeBinding& binding
) {
    EnvelopeReader cursor(envelope.stdString());
    ParsedHeader header = parseHeader(cursor);
    if (header.wireType != TYPE_OUTSIDER) {
        throw InvalidEnvelopeFormatException("not an outsider envelope");
    }
    std::string contentKey = unwrapContentKey(groupPrivKey, header.routing.groupPubKey, cursor.readField());
    for (std::size_t i = 0; i < header.routing.recipients.size(); ++i) {
        cursor.readField();
    }
    return openSignedMessage(cursor.readRest(), contentKey, header, binding, ENVELOPE_FROM_OUTSIDER);
}

OpenedEnvelope GroupEnvelopeEncryptor::openSharedEnvelope(
    const core::Buffer& envelope,
    std::size_t recipientIndex,
    const core::PrivateKey& recipientPrivKey,
    const EnvelopeBinding& binding
) {
    EnvelopeReader cursor(envelope.stdString());
    ParsedHeader header = parseHeader(cursor);
    if (header.wireType != TYPE_OUTSIDER && header.wireType != TYPE_MEMBER_SHARED) {
        throw InvalidEnvelopeFormatException("not a shared envelope");
    }
    if (recipientIndex >= header.routing.recipients.size()) {
        throw EnvelopeNotARecipientException();
    }
    cursor.readField(); // the home group's wrap
    std::string wrap;
    for (std::size_t i = 0; i < header.routing.recipients.size(); ++i) {
        std::string field = cursor.readField();
        if (i == recipientIndex) {
            wrap = std::move(field);
        }
    }
    std::string contentKey = unwrapContentKey(recipientPrivKey, header.routing.recipients[recipientIndex].pubKey, wrap);
    OpenedEnvelope opened = openSignedMessage(
        cursor.readRest(), contentKey, header, binding,
        header.wireType == TYPE_OUTSIDER ? ENVELOPE_FROM_OUTSIDER : ENVELOPE_FROM_MEMBER
    );
    // A recipient holds only its own wrap, never the home group's key: nothing here shows that the writer could
    // open the home wrap, or that there is a group behind `groupId` at all. `type` is the writer's claim.
    opened.homeGroupUnverified = true;
    return opened;
}

// -- type 2 --------------------------------------------------------------------------------------------

// No author signature: the sender is anonymous by construction, so a signature by the throwaway key would attest
// to nothing. The header is authenticated by being inside the encrypt-then-MAC payload.
core::Buffer GroupEnvelopeEncryptor::packAnonymousEnvelope(
    const std::string& groupId,
    const core::PublicKey& groupPubKey,
    const core::Buffer& content,
    const EnvelopeBinding& binding
) {
    std::string contentKey = core::CryptoSuite::randomBytes(CONTENT_KEY_SIZE);
    std::string header = writeHeader(TYPE_ANONYMOUS, binding, {groupId, groupPubKey.toBase58DER()});

    std::string out = header;
    EnvelopeWriter::putField(out, wrapContentKey(groupPubKey, contentKey));
    out.append(_dataEncryptor
                   .encrypt(
                       core::Buffer::from(header + binding.locationDigest + content.stdString()),
                       // The sender's own suite: an anonymous writer holds the group's public key and cannot
                       // see its policy. Reads take the suite from the frame, so this is readable either way.
                       core::EncKey{.id = "", .key = contentKey, .suite = core::CryptoSuite::defaultForWrite()}
                   )
                   .stdString());
    return core::Buffer::from(out);
}

OpenedEnvelope GroupEnvelopeEncryptor::openAnonymousEnvelope(
    const core::Buffer& envelope,
    const core::PrivateKey& groupPrivKey,
    const EnvelopeBinding& binding
) {
    EnvelopeReader cursor(envelope.stdString());
    ParsedHeader header = parseHeader(cursor);
    if (header.wireType != TYPE_ANONYMOUS) {
        throw InvalidEnvelopeFormatException("not an anonymous envelope");
    }
    std::string contentKey = unwrapContentKey(groupPrivKey, header.routing.groupPubKey, cursor.readField());
    std::string plain = _dataEncryptor.decrypt(core::Buffer::from(cursor.readRest()), contentKey).stdString();
    std::size_t offset = checkSealedPrefix(plain, header, binding);
    return OpenedEnvelope{
        .data = core::Buffer::from(plain.substr(offset)),
        .groupId = header.routing.groupId,
        .keyId = std::string(),
        .keyVersion = 0,
        // Deliberately empty: the throwaway sender key attests to nothing, so reporting it would invite
        // callers to treat it as an identity.
        .authorUserId = std::string(),
        .authorPubKey = std::string(),
        .encryptedAt = 0,
        .recipients = {},
        .type = ENVELOPE_ANONYMOUS,
    };
}

// -- spaces --------------------------------------------------------------------------------------------

core::Buffer GroupEnvelopeEncryptor::packSpaceEnvelope(
    const std::string& spaceId,
    const std::string& viaGroupId,
    const core::Buffer& content,
    const core::PrivateKey& authorPrivKey,
    const std::string& spaceKey,
    const EnvelopeSeal& seal
) {
    std::string header = writeHeader(
        TYPE_SPACE, seal.binding, {viaGroupId, spaceId, seal.authorUserId, authorPrivKey.getPublicKey().toDER()}
    );
    header.append(EnvelopeWriter::toBE(static_cast<std::uint64_t>(seal.keyVersion), 8));
    return core::Buffer::from(
        header + _dataEncryptor
                     .encrypt(
                         signMessage(header, seal, content, authorPrivKey),
                         core::EncKey{.id = "", .key = spaceKey, .suite = core::CryptoSuite::defaultForWrite()}
                     )
                     .stdString()
    );
}

OpenedEnvelope GroupEnvelopeEncryptor::openSpaceEnvelope(
    const core::Buffer& envelope,
    const std::string& spaceKey,
    const EnvelopeBinding& binding
) {
    EnvelopeReader cursor(envelope.stdString());
    ParsedHeader header = parseHeader(cursor);
    if (header.wireType != TYPE_SPACE) {
        throw InvalidEnvelopeFormatException("not an envelope of a Space");
    }
    return openSignedMessage(cursor.readRest(), spaceKey, header, binding, ENVELOPE_FROM_MEMBER);
}

std::string GroupEnvelopeEncryptor::spaceKeySignedBytes(const SpaceKeySlot& slot, const std::string& data) {
    std::string bytes = SPACE_KEY_LABEL;
    EnvelopeWriter::putField(bytes, slot.spaceId);
    bytes.append(EnvelopeWriter::toBE(static_cast<std::uint64_t>(slot.keyVersion), 8));
    bytes.push_back(slot.isGroup ? '\x01' : '\x02');
    EnvelopeWriter::putField(bytes, slot.recipientId);
    bytes.append(EnvelopeWriter::toBE(static_cast<std::uint64_t>(slot.isGroup ? slot.groupKeyVersion : 0), 8));
    return core::FormatHash::sha256(bytes + data);
}

GroupEnvelopeEncryptor::SpaceKeyWrap GroupEnvelopeEncryptor::wrapSpaceKey(
    const std::string& spaceKey,
    const SpaceKeySlot& slot,
    const core::PublicKey& recipientPubKey,
    const std::string& signerUserId,
    const core::PrivateKey& signerPrivKey
) {
    if (spaceKey.size() != CONTENT_KEY_SIZE) {
        throw InvalidEnvelopeFormatException("a Space key is 32 bytes");
    }
    std::string data(1, '\x01');
    EnvelopeWriter::putField(data, signerUserId);
    EnvelopeWriter::putField(data, signerPrivKey.getPublicKey().toDER());
    EnvelopeWriter::putField(data, recipientPubKey.toBase58DER());
    EnvelopeWriter::putField(data, wrapContentKey(recipientPubKey, spaceKey, SPACE_KEY_DOMAIN));
    return SpaceKeyWrap{
        .data = data,
        .signature = _dataEncryptor
                         .signAndPackDataWithSignature(
                             core::Buffer::from(spaceKeySignedBytes(slot, data)), signerPrivKey
                         )
                         .stdString(),
    };
}

GroupEnvelopeEncryptor::SpaceKeyWrapHeader GroupEnvelopeEncryptor::peekSpaceKeyWrap(const std::string& data) {
    EnvelopeReader cursor(data);
    if (cursor.readU8() != 1) {
        throw InvalidEnvelopeFormatException("unknown Space key wrap");
    }
    SpaceKeyWrapHeader header;
    header.signerUserId = cursor.readField();
    header.signerPubKey = core::PublicKey::fromDER(cursor.readField()).toBase58DER();
    header.recipientPubKey = cursor.readField();
    return header;
}

std::string GroupEnvelopeEncryptor::unwrapSpaceKey(
    const SpaceKeyWrap& wrap,
    const SpaceKeySlot& slot,
    const core::PrivateKey& recipientPrivKey
) {
    const SpaceKeyWrapHeader header = peekSpaceKeyWrap(wrap.data);
    // Signature first: nothing is decrypted for a wrap its signer did not make for this Space, version and reader.
    const std::string signedBytes = _dataEncryptor
                                        .verifyAndExtractData(
                                            core::Buffer::from(wrap.signature),
                                            core::PublicKey::fromBase58DER(header.signerPubKey)
                                        )
                                        .stdString();
    if (signedBytes != spaceKeySignedBytes(slot, wrap.data)) {
        throw InvalidEnvelopeFormatException("Space key wrap was signed for another Space, version or recipient");
    }
    EnvelopeReader cursor(wrap.data);
    cursor.skip(1);
    cursor.readField();
    cursor.readField();
    cursor.readField();
    const std::string sealed = cursor.readField();
    if (!cursor.readRest().empty()) {
        throw InvalidEnvelopeFormatException("malformed Space key wrap");
    }
    return unwrapContentKey(recipientPrivKey, header.recipientPubKey, sealed, SPACE_KEY_DOMAIN);
}

// -- files ---------------------------------------------------------------------------------------------

core::Buffer GroupEnvelopeEncryptor::packFileManifest(
    const std::string& fileKey,
    const std::vector<FileChunk>& chunks,
    const core::CryptoSuite& suite
) {
    std::string out = fileKey;
    out.push_back(static_cast<char>(suite.id()));
    out.append(EnvelopeWriter::toBE(chunks.size(), 4));
    for (const FileChunk& chunk : chunks) {
        out.append(EnvelopeWriter::toBE(chunk.plainSize, 4)).append(chunk.digest);
    }
    return core::Buffer::from(out);
}

std::vector<FileChunk> GroupEnvelopeEncryptor::readFileManifest(
    const core::Buffer& manifest,
    std::string& fileKey,
    core::CryptoSuite& suite
) {
    const std::string& bytes = manifest.stdString();
    constexpr std::size_t ENTRY = 4 + DIGEST_SIZE;
    // The file key, the suite octet, the chunk count.
    constexpr std::size_t HEAD = CONTENT_KEY_SIZE + 1 + 4;
    if (bytes.size() < HEAD) {
        throw InvalidEnvelopeFormatException("file envelope truncated");
    }
    auto u32 = [&](std::size_t at) {
        std::uint32_t value = 0;
        for (int i = 0; i < 4; ++i) {
            value = (value << 8) | static_cast<std::uint8_t>(bytes[at + i]);
        }
        return value;
    };
    const std::size_t count = u32(CONTENT_KEY_SIZE + 1);
    // The count against the bytes that are there, not the other way round: nothing is reserved on its word.
    if ((bytes.size() - HEAD) / ENTRY != count || (bytes.size() - HEAD) % ENTRY != 0) {
        throw InvalidEnvelopeFormatException("file envelope lists another number of chunks than it holds");
    }
    fileKey = bytes.substr(0, CONTENT_KEY_SIZE);
    // Throws when this build does not know the suite — better here than at the first chunk, where it would
    // read as a corrupt file rather than as a file written by a newer client.
    suite = core::CryptoSuite::forId(static_cast<core::SuiteId>(static_cast<std::uint8_t>(bytes[CONTENT_KEY_SIZE])));
    std::vector<FileChunk> chunks;
    chunks.reserve(count);
    for (std::size_t i = 0, at = HEAD; i < count; ++i, at += ENTRY) {
        FileChunk chunk{.plainSize = u32(at), .digest = bytes.substr(at + 4, DIGEST_SIZE)};
        if (chunk.plainSize == 0 || chunk.plainSize > CHUNK_SIZE) {
            throw InvalidEnvelopeFormatException("file envelope lists a chunk of an impossible size");
        }
        chunks.push_back(std::move(chunk));
    }
    return chunks;
}

core::Buffer GroupEnvelopeEncryptor::encryptChunk(
    const core::Buffer& plainChunk,
    const std::string& fileKey,
    ChunkIndex index,
    const core::CryptoSuite& suite
) {
    return _dataEncryptor.encrypt(plainChunk, core::EncKey{.id = "", .key = chunkKey(fileKey, index), .suite = suite});
}

core::Buffer GroupEnvelopeEncryptor::decryptChunk(
    const core::Buffer& cipherChunk,
    const std::string& fileKey,
    ChunkIndex index
) {
    return _dataEncryptor.decrypt(cipherChunk, chunkKey(fileKey, index));
}

// -- dispatch ------------------------------------------------------------------------------------------

EnvelopeRouting GroupEnvelopeEncryptor::peekAny(const core::Buffer& envelope) {
    EnvelopeReader cursor(envelope.stdString());
    return parseHeader(cursor).routing;
}

EnvelopeRouting GroupEnvelopeEncryptor::peek(const core::Buffer& envelope, EnvelopeContent content) {
    EnvelopeRouting routing = peekAny(envelope);
    if (routing.content != content) {
        throw InvalidEnvelopeFormatException(
            content == EnvelopeContent::File          ? "not a file envelope" :
                content == EnvelopeContent::Sequence  ? "not the header of a sequence" :
                content == EnvelopeContent::SpaceMeta ? "not a Space's metadata" :
                                                        "unsupported envelope type"
        );
    }
    return routing;
}

// -- sequences -----------------------------------------------------------------------------------------

std::string GroupEnvelopeEncryptor::sequenceIdOf(const core::Buffer& headerEnvelope) {
    return core::FormatHash::sha256(headerEnvelope.stdString()).substr(0, SEQUENCE_ID_SIZE);
}

std::string GroupEnvelopeEncryptor::sequenceTranscriptStart(const std::string& sequenceId) {
    return core::FormatHash::sha256(SEQUENCE_MARK_LABEL + sequenceId);
}

std::string GroupEnvelopeEncryptor::sequenceTranscriptNext(const std::string& transcript, const core::Buffer& item) {
    return core::FormatHash::sha256(transcript + core::FormatHash::sha256(item.stdString()));
}

GroupEnvelopeEncryptor::SequenceWire GroupEnvelopeEncryptor::parseSequenceWire(const core::Buffer& itemOrMark) {
    const std::string& bytes = itemOrMark.stdString();
    EnvelopeReader cursor(bytes);
    if (cursor.readU8() != VERSION) {
        throw InvalidEnvelopeFormatException("unsupported envelope version");
    }
    const std::uint8_t type = cursor.readU8();
    if (type != TYPE_SEQUENCE_ITEM && type != TYPE_SEQUENCE_MARK) {
        throw InvalidEnvelopeFormatException("not a sequence item or mark");
    }
    SequenceWire wire;
    wire.isMark = type == TYPE_SEQUENCE_MARK;
    cursor.skip(SEQUENCE_ID_SIZE);
    wire.sequenceId = bytes.substr(2, SEQUENCE_ID_SIZE);
    wire.index = cursor.readU64();
    wire.sealed = cursor.readRest();
    return wire;
}

namespace {
std::string sequenceWireHead(std::uint8_t type, const std::string& sequenceId, std::uint64_t index) {
    std::string out;
    out.push_back(static_cast<char>(GroupEnvelopeEncryptor::VERSION));
    out.push_back(static_cast<char>(type));
    return out + sequenceId + EnvelopeWriter::toBE(index, 8);
}

std::string sequenceMarkBody(
    const std::string& label,
    const std::string& sequenceId,
    const GroupEnvelopeEncryptor::SequenceMark& mark
) {
    std::string body = label + sequenceId + EnvelopeWriter::toBE(mark.count, 8);
    body.push_back(mark.closed ? '\x01' : '\x00');
    return body + mark.transcript;
}
} // namespace

// The key says which sequence and which position: an item moved, replayed or lifted into another sequence does
// not open.
core::Buffer GroupEnvelopeEncryptor::packSequenceItem(
    const std::string& sequenceId,
    const std::string& sequenceKey,
    std::uint64_t index,
    const core::Buffer& data,
    const core::CryptoSuite& suite
) {
    const std::string key = core::FormatHash::hmacSha256(
        sequenceKey, SEQUENCE_ITEM_LABEL + EnvelopeWriter::toBE(index, 8)
    );
    return core::Buffer::from(
        sequenceWireHead(TYPE_SEQUENCE_ITEM, sequenceId, index) +
        _dataEncryptor.encrypt(data, core::EncKey{.id = "", .key = key, .suite = suite}).stdString()
    );
}

core::Buffer GroupEnvelopeEncryptor::openSequenceItem(const SequenceWire& item, const std::string& sequenceKey) {
    const std::string key = core::FormatHash::hmacSha256(
        sequenceKey, SEQUENCE_ITEM_LABEL + EnvelopeWriter::toBE(item.index, 8)
    );
    return _dataEncryptor.decrypt(core::Buffer::from(item.sealed), key);
}

core::Buffer GroupEnvelopeEncryptor::packSequenceMark(
    const std::string& sequenceId,
    const std::string& sequenceKey,
    const SequenceMark& mark,
    const core::PrivateKey& authorPrivKey,
    const core::CryptoSuite& suite
) {
    const core::Buffer signed_ = _dataEncryptor.signAndPackDataWithSignature(
        core::Buffer::from(sequenceMarkBody(SEQUENCE_MARK_LABEL, sequenceId, mark)), authorPrivKey
    );
    return core::Buffer::from(
        sequenceWireHead(TYPE_SEQUENCE_MARK, sequenceId, mark.count) +
        _dataEncryptor
            .encrypt(
                signed_,
                core::EncKey{
                    .id = "",
                    .key = core::FormatHash::hmacSha256(sequenceKey, SEQUENCE_MARK_LABEL),
                    .suite = suite
                }
            )
            .stdString()
    );
}

GroupEnvelopeEncryptor::SequenceMark GroupEnvelopeEncryptor::openSequenceMark(
    const SequenceWire& mark,
    const std::string& sequenceKey,
    const std::string& authorPubKey
) {
    const std::string body = _dataEncryptor
                                 .verifyAndExtractData(
                                     _dataEncryptor.decrypt(
                                         core::Buffer::from(mark.sealed),
                                         core::FormatHash::hmacSha256(sequenceKey, SEQUENCE_MARK_LABEL)
                                     ),
                                     core::PublicKey::fromBase58DER(authorPubKey)
                                 )
                                 .stdString();
    const std::size_t fixed = SEQUENCE_MARK_LABEL.size() + SEQUENCE_ID_SIZE + 8 + 1;
    if (body.size() != fixed + DIGEST_SIZE) {
        throw InvalidEnvelopeFormatException("malformed sequence mark");
    }
    if (mark.index >= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        throw InvalidEnvelopeFormatException("sequence mark with an impossible count");
    }
    SequenceMark opened{.count = mark.index, .closed = body[fixed - 1] == '\x01', .transcript = body.substr(fixed)};
    // Rebuilt from the plain parts and compared whole: the signature covers this sequence and this count.
    if (body != sequenceMarkBody(SEQUENCE_MARK_LABEL, mark.sequenceId, opened)) {
        throw InvalidEnvelopeFormatException("sequence mark does not match its signed body");
    }
    return opened;
}

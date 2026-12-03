
#include <gtest/gtest.h>
#include <string>
#include <vector>
#include <privmx/endpoint/core/ListQueryMapper.hpp>
#include <privmx/endpoint/core/Utils.hpp>
#include <privmx/crypto/Crypto.hpp>
#include <privmx/utils/BinaryBufferBE.hpp>
#include <privmx/utils/Utils.hpp>

using namespace privmx::endpoint;

class UtilsTest : public testing::Test {};

TEST_F(UtilsTest, Hex) {
    core::Buffer text = core::Buffer::from("Test Hex");
    std::string textInHex = "5465737420486578";
    EXPECT_EQ(textInHex, privmx::endpoint::core::Hex::encode(text));
    EXPECT_EQ(text, privmx::endpoint::core::Hex::decode(textInHex));
    EXPECT_EQ(true, privmx::endpoint::core::Hex::is(textInHex));
    core::Buffer randomText = core::Buffer::from(privmx::crypto::Crypto::randomBytes(1024));
    EXPECT_EQ(randomText, privmx::endpoint::core::Hex::decode(privmx::endpoint::core::Hex::encode(randomText)));
    EXPECT_EQ(true, privmx::endpoint::core::Hex::is(privmx::endpoint::core::Hex::encode(randomText)));
    EXPECT_EQ(false, privmx::endpoint::core::Hex::is("blach"));
    EXPECT_EQ(true, privmx::endpoint::core::Hex::is("1234567890ABCDE"));
    EXPECT_EQ(core::Buffer::from("\xAA\xBB"), privmx::endpoint::core::Hex::decode("aabb"));
}

TEST_F(UtilsTest, Base32) {
    core::Buffer text = core::Buffer::from("Test Base32");
    std::string textInBase32 = "KRSXG5BAIJQXGZJTGI======";
    EXPECT_EQ(textInBase32, privmx::endpoint::core::Base32::encode(text));
    EXPECT_EQ(text, privmx::endpoint::core::Base32::decode(textInBase32));
    EXPECT_EQ(true, privmx::endpoint::core::Base32::is(textInBase32));
    core::Buffer randomText = core::Buffer::from(privmx::crypto::Crypto::randomBytes(1024));
    EXPECT_EQ(randomText, privmx::endpoint::core::Base32::decode(privmx::endpoint::core::Base32::encode(randomText)));
    EXPECT_EQ(true, privmx::endpoint::core::Base32::is(privmx::endpoint::core::Base32::encode(randomText)));
    EXPECT_EQ(false, privmx::endpoint::core::Base32::is("blach"));
}

TEST_F(UtilsTest, Base64) {
    core::Buffer text = core::Buffer::from("Test Base64");
    std::string textInBase64 = "VGVzdCBCYXNlNjQ=";
    EXPECT_EQ(textInBase64, privmx::endpoint::core::Base64::encode(text));
    EXPECT_EQ(text, privmx::endpoint::core::Base64::decode(textInBase64));
    EXPECT_EQ(true, privmx::endpoint::core::Base64::is(textInBase64));
    core::Buffer randomText = core::Buffer::from(privmx::crypto::Crypto::randomBytes(1024));
    EXPECT_EQ(randomText, privmx::endpoint::core::Base64::decode(privmx::endpoint::core::Base64::encode(randomText)));
    EXPECT_EQ(true, privmx::endpoint::core::Base64::is(privmx::endpoint::core::Base64::encode(randomText)));
    EXPECT_EQ(false, privmx::endpoint::core::Base64::is("blach"));
}

TEST_F(UtilsTest, Utils) {
    EXPECT_EQ("test", privmx::endpoint::core::Utils::trim(" test "));
    EXPECT_EQ(std::vector<std::string>({"test","test"}), privmx::endpoint::core::Utils::split("test, test", ", "));
    std::string test = " test ";
    privmx::endpoint::core::Utils::ltrim(test);
    EXPECT_EQ("test ", test);
    privmx::endpoint::core::Utils::rtrim(test);
    EXPECT_EQ("test", test);
}
// `BinaryBufferBE`'s one-octet framing on buffers it did not produce. Both directions once failed silently: a
// read past the end left the length octet uninitialized, and a write of 256 bytes truncated the length to zero.
TEST_F(UtilsTest, BinaryBufferBEOneOctetFramingRejectsMalformed) {
    std::string value;

    // Nothing at all: not even the length octet is there to read.
    privmx::utils::BinaryBufferBE empty(std::string{});
    EXPECT_THROW(empty.readOneOctetLengthBuffer(value), privmx::utils::BinaryBufferTruncatedException);

    // A length octet promising 255 bytes, followed by one.
    privmx::utils::BinaryBufferBE truncated(std::string("\xFF""a", 2));
    EXPECT_THROW(truncated.readOneOctetLengthBuffer(value), privmx::utils::BinaryBufferTruncatedException);

    // 256 bytes cannot be described by one octet; writing 0 instead would parse as an empty field.
    privmx::utils::BinaryBufferBE tooLong;
    EXPECT_THROW(
        tooLong.writeOneOctetLengthBuffer(std::string(256, 'a')),
        privmx::utils::BinaryBufferFieldTooLongException
    );

    // The round trip it is actually for still works, including a maximal field.
    privmx::utils::BinaryBufferBE writer;
    writer.writeOneOctetLengthBuffer(std::string(255, 'z'));
    privmx::utils::BinaryBufferBE reader(writer.str());
    reader.readOneOctetLengthBuffer(value);
    EXPECT_EQ(value, std::string(255, 'z'));
}

TEST_F(UtilsTest, PageOfIdsAsksForExactlyTheIdsGiven) {
    // The query the Bridge is asked with when a caller wants named items rather than a page of a listing: the
    // roster's users (`#userId`) and a group listing by id (`#id`) both stand on this shape.
    const auto page = core::ListQueryMapper::pageOfIds("#userId", {"alice", "bob"});
    EXPECT_EQ(page.skip, 0);
    EXPECT_EQ(page.limit, 2) << "a page shorter than the ids asked for would drop some of them";
    EXPECT_EQ(page.sortOrder, "asc");
    EXPECT_FALSE(page.lastId.has_value());
    EXPECT_FALSE(page.sortBy.has_value());
    ASSERT_TRUE(page.queryAsJson.has_value());
    const auto query = privmx::utils::Utils::parseJsonObject(page.queryAsJson.value());
    const auto in = query->getObject("#userId");
    ASSERT_FALSE(in.isNull()) << page.queryAsJson.value();
    const auto ids = in->getArray("$in");
    ASSERT_FALSE(ids.isNull()) << page.queryAsJson.value();
    ASSERT_EQ(ids->size(), 2u);
    EXPECT_EQ(ids->get(0).convert<std::string>(), "alice");
    EXPECT_EQ(ids->get(1).convert<std::string>(), "bob");
}

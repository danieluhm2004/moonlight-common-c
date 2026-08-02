#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    uint16_t controllerNumber;
    uint8_t eventFlags;
    uint8_t typeLeft;
    uint8_t typeRight;
    uint8_t left[10];
    uint8_t right[10];
} DS_ADAPTIVE_TRIGGER_PARSED;

bool LiTestValidateEncryptedControlLength(int actual, int expected);
bool LiTestNormalizeAuthenticatedV2Control(uint8_t* plaintext, int plaintextLength, int* normalizedLength);
bool LiTestParseAdaptiveTriggerPayload(const uint8_t* payload, size_t length, DS_ADAPTIVE_TRIGGER_PARSED* parsed);

static const uint8_t payload[25] = {
    0x00, 0x00, 0x0C, 0x21, 0x25,
    0xF8, 0x03, 0x00, 0x48, 0x92, 0x24, 0x00, 0x00, 0x00, 0x00,
    0x84, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static void testEncryptedEnvelopeLengthMustMatchExactly(void) {
    assert(!LiTestValidateEncryptedControlLength(63, 64));
    assert(LiTestValidateEncryptedControlLength(64, 64));
    assert(!LiTestValidateEncryptedControlLength(65, 64));
}

static void testAuthenticatedV2PlaintextRequiresMatchingDeclaredLength(void) {
    const uint8_t goldenPlaintext[29] = {
        0x03, 0x55, 0x19, 0x00,
        0x00, 0x00, 0x0C, 0x21, 0x25,
        0xF8, 0x03, 0x00, 0x48, 0x92, 0x24, 0x00, 0x00, 0x00, 0x00,
        0x84, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    uint8_t expectedV1[27] = {
        0x03, 0x55,
        0x00, 0x00, 0x0C, 0x21, 0x25,
        0xF8, 0x03, 0x00, 0x48, 0x92, 0x24, 0x00, 0x00, 0x00, 0x00,
        0x84, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    uint8_t plaintext[sizeof(goldenPlaintext)];
    int normalizedLength = 0;

    memcpy(plaintext, goldenPlaintext, sizeof(plaintext));
    assert(LiTestNormalizeAuthenticatedV2Control(plaintext, sizeof(plaintext), &normalizedLength));
    assert(normalizedLength == 27);
    assert(memcmp(plaintext, expectedV1, sizeof(expectedV1)) == 0);

    memcpy(plaintext, goldenPlaintext, sizeof(plaintext));
    plaintext[2] = 0x18;
    plaintext[3] = 0x00;
    assert(!LiTestNormalizeAuthenticatedV2Control(plaintext, 29, &normalizedLength));

    memcpy(plaintext, goldenPlaintext, sizeof(plaintext));
    plaintext[2] = 0x1A;
    plaintext[3] = 0x00;
    assert(!LiTestNormalizeAuthenticatedV2Control(plaintext, 29, &normalizedLength));
}

static void testAdaptiveTriggerPayloadRequiresExactLength(void) {
    DS_ADAPTIVE_TRIGGER_PARSED parsed;
    const uint8_t expectedLeft[10] = {0xF8, 0x03, 0x00, 0x48, 0x92, 0x24, 0x00, 0x00, 0x00, 0x00};
    const uint8_t expectedRight[10] = {0x84, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

    for (size_t n = 0; n <= 32; n++) {
        bool ok = LiTestParseAdaptiveTriggerPayload(payload, n, &parsed);
        assert(ok == (n == 25));
    }
    assert(parsed.controllerNumber == 0);
    assert(parsed.eventFlags == 0x0C);
    assert(parsed.typeLeft == 0x21);
    assert(parsed.typeRight == 0x25);
    assert(memcmp(parsed.left, expectedLeft, sizeof(expectedLeft)) == 0);
    assert(memcmp(parsed.right, expectedRight, sizeof(expectedRight)) == 0);
}

int main(void) {
    testEncryptedEnvelopeLengthMustMatchExactly();
    testAuthenticatedV2PlaintextRequiresMatchingDeclaredLength();
    testAdaptiveTriggerPayloadRequiresExactLength();
    return 0;
}

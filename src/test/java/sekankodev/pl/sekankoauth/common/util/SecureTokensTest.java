package sekankodev.pl.sekankoauth.common.util;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Base64;
import java.util.HashSet;
import java.util.Set;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

class SecureTokensTest {

    @Nested
    class NewToken {

        @Test
        void isUrlSafeBase64WithoutPadding() {
            String token = SecureTokens.newToken();

            // 32 bytes -> ceil(32 * 4 / 3) = 43 chars without '=' padding
            assertThat(token)
                    .hasSize(43)
                    .matches("[A-Za-z0-9_-]+")
                    .doesNotContain("+", "/", "=");
        }

        @Test
        void encodes32RandomBytes() {
            byte[] decoded = Base64.getUrlDecoder().decode(SecureTokens.newToken());

            assertThat(decoded).hasSize(32);
        }

        @Test
        void generatesUniqueTokens() {
            int count = 10_000;
            Set<String> tokens = new HashSet<>();
            IntStream.range(0, count).forEach(i -> tokens.add(SecureTokens.newToken()));

            assertThat(tokens).hasSize(count);
        }
    }

    @Nested
    class Sha256Hex {

        @ParameterizedTest
        @CsvSource({
                "'', e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "abc, ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                "The quick brown fox jumps over the lazy dog, d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592",
                // UTF-8 bytes (0xC5 0xBC), not the platform charset
                "ż, 97306aa9ffb6f38e888e35c835d86f91abb3fa662bfe8d81029381979a820209"
        })
        void matchesKnownVectors(String input, String expectedHash) {
            assertThat(SecureTokens.sha256Hex(input)).isEqualTo(expectedHash);
        }

        @ParameterizedTest
        @ValueSource(strings = {"", "a", "some-token", "zażółć gęślą jaźń 😀"})
        void returns64LowercaseHexChars(String input) {
            assertThat(SecureTokens.sha256Hex(input)).matches("[0-9a-f]{64}");
        }

        @Test
        void isDeterministic() {
            String token = SecureTokens.newToken();

            assertThat(SecureTokens.sha256Hex(token)).isEqualTo(SecureTokens.sha256Hex(token));
        }

        @Test
        void isCaseAndWhitespaceSensitive() {
            String hash = SecureTokens.sha256Hex("abc");

            assertThat(SecureTokens.sha256Hex("ABC")).isNotEqualTo(hash);
            assertThat(SecureTokens.sha256Hex("abc ")).isNotEqualTo(hash);
            assertThat(SecureTokens.sha256Hex(" abc")).isNotEqualTo(hash);
        }

        @Test
        void hashDiffersFromToken() {
            String token = SecureTokens.newToken();

            assertThat(SecureTokens.sha256Hex(token)).isNotEqualTo(token);
        }

        @Test
        void throwsOnNull() {
            assertThatNullPointerException().isThrownBy(() -> SecureTokens.sha256Hex(null));
        }
    }
}

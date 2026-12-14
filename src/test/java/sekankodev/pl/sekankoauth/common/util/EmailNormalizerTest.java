package sekankodev.pl.sekankoauth.common.util;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Locale;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.params.provider.Arguments.arguments;

class EmailNormalizerTest {

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "   ", "\t", "\n", "\r\n", " \t \n ", " "})
    void returnsNullForNullOrBlankInput(String input) {
        assertThat(EmailNormalizer.normalize(input)).isNull();
    }

    static Stream<Arguments> normalizedEmails() {
        return Stream.of(
                arguments("user@example.com", "user@example.com"),
                arguments("USER@EXAMPLE.COM", "user@example.com"),
                arguments("User.Name@Example.Com", "user.name@example.com"),
                arguments("  user@example.com  ", "user@example.com"),
                arguments("\tUser@Example.com\n", "user@example.com"),
                // strip() (unlike trim()) also removes Unicode whitespace such as an em space
                arguments(" user@example.com ", "user@example.com"),
                arguments("First.Last+Tag@Sub.Example.com", "first.last+tag@sub.example.com"),
                arguments("ŻÓŁW@PRZYKŁAD.PL", "żółw@przykład.pl")
        );
    }

    @ParameterizedTest
    @MethodSource("normalizedEmails")
    void stripsAndLowercases(String input, String expected) {
        assertThat(EmailNormalizer.normalize(input)).isEqualTo(expected);
    }

    @Test
    void keepsWhitespaceInsideTheAddress() {
        assertThat(EmailNormalizer.normalize(" A B@Example.com ")).isEqualTo("a b@example.com");
    }

    @Test
    void doesNotValidateTheFormat() {
        // validation is the job of @Email on the request, the normalizer only normalizes
        assertThat(EmailNormalizer.normalize("Not-An-Email")).isEqualTo("not-an-email");
    }

    @Test
    void isIndependentOfDefaultLocale() {
        Locale original = Locale.getDefault();
        try {
            // in the Turkish locale "I".toLowerCase() is a dotless "ı"
            Locale.setDefault(Locale.forLanguageTag("tr-TR"));
            assertThat(EmailNormalizer.normalize("ADMIN@EXAMPLE.COM")).isEqualTo("admin@example.com");
        } finally {
            Locale.setDefault(original);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"user@example.com", "  USER@Example.COM ", "Ż@Ł.PL"})
    void isIdempotent(String input) {
        String once = EmailNormalizer.normalize(input);

        assertThat(EmailNormalizer.normalize(once)).isEqualTo(once);
    }
}

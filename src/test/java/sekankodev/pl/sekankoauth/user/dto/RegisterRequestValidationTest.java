package sekankodev.pl.sekankoauth.user.dto;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.ValidatorFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Bean Validation rules of the registration form (the same rules {@code @Valid} applies in the controller).
 */
class RegisterRequestValidationTest {
    private static final String VALID_LOGIN = "johnny";
    private static final String VALID_PASSWORD = "secret123";

    private static final String LOGIN_BLANK = "Login cannot be blank";
    private static final String LOGIN_SIZE = "Login must be between 5 and 20 characters";
    private static final String PASSWORD_BLANK = "Password cannot be blank";
    private static final String PASSWORD_SIZE = "Password must be at least 8 characters long";
    private static final String PASSWORD_BYTES = "Password is too long (max 72 bytes, fewer if it contains special characters)";
    private static final String USERNAME_SIZE = "Username must be at most 50 characters";
    private static final String USERNAME_CHARS = "Username contains invalid characters";
    private static final String EMAIL_FORMAT = "Invalid email format";

    private static ValidatorFactory factory;
    private static Validator validator;

    @BeforeAll
    static void setUp() {
        factory = Validation.buildDefaultValidatorFactory();
        validator = factory.getValidator();
    }

    @AfterAll
    static void tearDown() {
        factory.close();
    }

    private static Set<String> violations(RegisterRequest request) {
        return validator.validate(request).stream()
                .map(v -> v.getPropertyPath() + ": " + v.getMessage())
                .collect(Collectors.toSet());
    }

    private static Set<String> violations(String login, String password, String username, String email) {
        return violations(new RegisterRequest(login, password, username, email, true));
    }

    @Test
    void minimalRequestIsValid() {
        assertThat(violations(VALID_LOGIN, VALID_PASSWORD, null, null)).isEmpty();
    }

    @Test
    void fullRequestIsValid() {
        assertThat(violations(VALID_LOGIN, VALID_PASSWORD, "Johnny B", "john@example.com")).isEmpty();
    }

    @Test
    void reportsAllInvalidFieldsAtOnce() {
        Set<ConstraintViolation<RegisterRequest>> result =
                validator.validate(new RegisterRequest(null, null, null, "not-an-email", true));

        assertThat(result)
                .extracting(v -> v.getPropertyPath().toString())
                .containsExactlyInAnyOrder("login", "password", "email");
    }

    @Nested
    class Login {

        @Test
        void nullIsBlank() {
            // @Size ignores null, only @NotBlank fires
            assertThat(violations(null, VALID_PASSWORD, null, null)).containsExactly("login: " + LOGIN_BLANK);
        }

        @Test
        void emptyIsBlankAndTooShort() {
            assertThat(violations("", VALID_PASSWORD, null, null))
                    .containsExactlyInAnyOrder("login: " + LOGIN_BLANK, "login: " + LOGIN_SIZE);
        }

        @Test
        void whitespaceOnlyIsBlank() {
            assertThat(violations("     ", VALID_PASSWORD, null, null)).containsExactly("login: " + LOGIN_BLANK);
        }

        @ParameterizedTest
        @ValueSource(strings = {"a", "abcd", "abcdefghijklmnopqrstu", "abcdefghijklmnopqrstuvwxyz0123456789"})
        void outsideFiveToTwentyCharsIsRejected(String login) {
            assertThat(violations(login, VALID_PASSWORD, null, null)).containsExactly("login: " + LOGIN_SIZE);
        }

        @ParameterizedTest
        @ValueSource(strings = {"abcde", "abcdefghij", "abcdefghijklmnopqrst", "żółwż"})
        void fiveToTwentyCharsIsAccepted(String login) {
            assertThat(violations(login, VALID_PASSWORD, null, null)).isEmpty();
        }
    }

    @Nested
    class Username {

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {"   ", "x", "Marian Śmigły", "o'neil-2.x_y"})
        void blankOrOrdinaryNamesAreAccepted(String username) {
            assertThat(violations(VALID_LOGIN, VALID_PASSWORD, username, null)).isEmpty();
        }

        @Test
        void exactlyFiftyCharsIsAccepted() {
            assertThat(violations(VALID_LOGIN, VALID_PASSWORD, "a".repeat(50), null)).isEmpty();
        }

        @Test
        void longerThanFiftyCharsIsRejected() {
            assertThat(violations(VALID_LOGIN, VALID_PASSWORD, "a".repeat(51), null))
                    .containsExactly("username: " + USERNAME_SIZE);
        }

        @ParameterizedTest
        @ValueSource(strings = {"<script>", "a\nb", "a\u0000b", "name@host", "x/y"})
        void markupAndControlCharactersAreRejected(String username) {
            assertThat(violations(VALID_LOGIN, VALID_PASSWORD, username, null))
                    .containsExactly("username: " + USERNAME_CHARS);
        }
    }

    @Nested
    class Password {

        @Test
        void nullIsBlank() {
            assertThat(violations(VALID_LOGIN, null, null, null)).containsExactly("password: " + PASSWORD_BLANK);
        }

        @Test
        void emptyIsBlankAndTooShort() {
            assertThat(violations(VALID_LOGIN, "", null, null))
                    .containsExactlyInAnyOrder("password: " + PASSWORD_BLANK, "password: " + PASSWORD_SIZE);
        }

        @Test
        void eightSpacesIsBlank() {
            assertThat(violations(VALID_LOGIN, "        ", null, null)).containsExactly("password: " + PASSWORD_BLANK);
        }

        @ParameterizedTest
        @ValueSource(strings = {"a", "1234567"})
        void shorterThanEightCharsIsRejected(String password) {
            assertThat(violations(VALID_LOGIN, password, null, null)).containsExactly("password: " + PASSWORD_SIZE);
        }

        @Test
        void exactlyEightCharsIsAccepted() {
            assertThat(violations(VALID_LOGIN, "12345678", null, null)).isEmpty();
        }

        @Test
        void exactly72AsciiCharsIsAccepted() {
            assertThat(violations(VALID_LOGIN, "a".repeat(72), null, null)).isEmpty();
        }

        @Test
        void seventyThreeAsciiCharsIsRejected() {
            assertThat(violations(VALID_LOGIN, "a".repeat(73), null, null)).containsExactly("password: " + PASSWORD_BYTES);
        }

        @Test
        void limitIsInBytesNotChars() {
            // 37 chars, 74 bytes in UTF-8 - BCrypt would reject it
            assertThat(violations(VALID_LOGIN, "ż".repeat(37), null, null)).containsExactly("password: " + PASSWORD_BYTES);
            assertThat(violations(VALID_LOGIN, "ż".repeat(36), null, null)).isEmpty();
        }

        @Test
        void emojiCountsAsFourBytes() {
            assertThat(violations(VALID_LOGIN, "😀".repeat(18), null, null)).isEmpty();
            assertThat(violations(VALID_LOGIN, "😀".repeat(19), null, null)).containsExactly("password: " + PASSWORD_BYTES);
        }
    }

    @Nested
    class Email {

        @ParameterizedTest
        @NullAndEmptySource
        void isOptional(String email) {
            assertThat(violations(VALID_LOGIN, VALID_PASSWORD, null, email)).isEmpty();
        }

        @ParameterizedTest
        @ValueSource(strings = {"john@example.com", "John.Doe+tag@sub.example.pl", "john@localhost"})
        void acceptsValidAddresses(String email) {
            assertThat(violations(VALID_LOGIN, VALID_PASSWORD, null, email)).isEmpty();
        }

        @ParameterizedTest
        @ValueSource(strings = {"not-an-email", "john@", "@example.com", "john@@example.com", "john doe@example.com", "john@exa mple.com"})
        void rejectsInvalidAddresses(String email) {
            assertThat(violations(VALID_LOGIN, VALID_PASSWORD, null, email)).containsExactly("email: " + EMAIL_FORMAT);
        }
    }
}

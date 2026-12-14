package sekankodev.pl.sekankoauth.common.validation;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.ValidatorFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;

import java.util.Set;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class MaxBytesValidatorTest {

    private static MaxBytes annotation(int maxBytes) {
        MaxBytes annotation = mock(MaxBytes.class);
        when(annotation.value()).thenReturn(maxBytes);
        return annotation;
    }

    private static MaxBytesValidator validator(int maxBytes) {
        MaxBytesValidator validator = new MaxBytesValidator();
        validator.initialize(annotation(maxBytes));
        return validator;
    }

    @Nested
    class Initialize {

        @Test
        void takesLimitFromAnnotation() {
            MaxBytesValidator validator = validator(5);

            assertThat(validator.isValid("12345", null)).isTrue();
            assertThat(validator.isValid("123456", null)).isFalse();
        }

        @Test
        void reinitializationReplacesLimit() {
            MaxBytesValidator validator = validator(5);

            validator.initialize(annotation(1));

            assertThat(validator.isValid("1", null)).isTrue();
            assertThat(validator.isValid("12", null)).isFalse();
        }

        @Test
        void withoutInitializationLimitIsZero() {
            // Bean Validation always calls initialize(); this only documents the field default
            MaxBytesValidator validator = new MaxBytesValidator();

            assertThat(validator.isValid("", null)).isTrue();
            assertThat(validator.isValid("a", null)).isFalse();
        }

        @Test
        void negativeLimitRejectsEverythingExceptNull() {
            MaxBytesValidator validator = validator(-1);

            assertThat(validator.isValid(null, null)).isTrue();
            assertThat(validator.isValid("", null)).isFalse();
        }
    }

    @Nested
    class IsValid {

        @Nested
        class WithLimit72 {
            private final MaxBytesValidator validator = validator(72);

            @ParameterizedTest
            @NullAndEmptySource
            void acceptsNullAndEmpty(String value) {
                assertThat(validator.isValid(value, null)).isTrue();
            }

            static Stream<Arguments> withinLimit() {
                return Stream.of(
                        arguments("single ASCII char", "a"),
                        arguments("72 ASCII chars = 72 bytes", "a".repeat(72)),
                        arguments("36 x 'ż' (2 bytes each) = 72 bytes", "ż".repeat(36)),
                        arguments("24 x '€' (3 bytes each) = 72 bytes", "€".repeat(24)),
                        arguments("18 x emoji (4 bytes each) = 72 bytes", "😀".repeat(18)),
                        arguments("70 ASCII + 'ż' = 72 bytes", "a".repeat(70) + "ż"),
                        arguments("72 spaces", " ".repeat(72))
                );
            }

            @ParameterizedTest(name = "{0}")
            @MethodSource("withinLimit")
            void acceptsValuesUpToTheLimit(String description, String value) {
                assertThat(validator.isValid(value, null)).isTrue();
            }

            static Stream<Arguments> overLimit() {
                return Stream.of(
                        arguments("73 ASCII chars = 73 bytes", "a".repeat(73)),
                        arguments("37 x 'ż' = 74 bytes (only 37 chars)", "ż".repeat(37)),
                        arguments("25 x '€' = 75 bytes", "€".repeat(25)),
                        arguments("19 x emoji = 76 bytes", "😀".repeat(19)),
                        // 72 chars - would pass @Size(max = 72), but is 73 bytes
                        arguments("71 ASCII + 'ż' = 73 bytes in 72 chars", "a".repeat(71) + "ż"),
                        arguments("way over the limit", "x".repeat(10_000))
                );
            }

            @ParameterizedTest(name = "{0}")
            @MethodSource("overLimit")
            void rejectsValuesOverTheLimit(String description, String value) {
                assertThat(validator.isValid(value, null)).isFalse();
            }
        }

        @Nested
        class WithLimitZero {
            private final MaxBytesValidator validator = validator(0);

            @ParameterizedTest
            @NullAndEmptySource
            void acceptsOnlyNullAndEmpty(String value) {
                assertThat(validator.isValid(value, null)).isTrue();
            }

            @Test
            void rejectsAnyCharacter() {
                assertThat(validator.isValid(" ", null)).isFalse();
            }
        }
    }

    /**
     * The {@link MaxBytes} annotation wired through Bean Validation, as it is used on request DTOs.
     */
    @Nested
    @TestInstance(TestInstance.Lifecycle.PER_CLASS)
    class AsBeanValidationConstraint {
        record Sample(@MaxBytes(4) String defaultMessage, @MaxBytes(value = 4, message = "custom") String customMessage) {
        }

        private ValidatorFactory factory;
        private Validator beanValidator;

        @BeforeAll
        void setUp() {
            factory = Validation.buildDefaultValidatorFactory();
            beanValidator = factory.getValidator();
        }

        @AfterAll
        void tearDown() {
            factory.close();
        }

        @Test
        void validValuesProduceNoViolations() {
            assertThat(beanValidator.validate(new Sample("abcd", null))).isEmpty();
        }

        @Test
        void reportsDefaultMessageAndPropertyPath() {
            Set<ConstraintViolation<Sample>> violations = beanValidator.validate(new Sample("żżż", "ok"));

            assertThat(violations).singleElement().satisfies(v -> {
                assertThat(v.getPropertyPath()).hasToString("defaultMessage");
                assertThat(v.getMessage()).isEqualTo("Value is too long");
            });
        }

        @Test
        void reportsCustomMessage() {
            Set<ConstraintViolation<Sample>> violations = beanValidator.validate(new Sample(null, "abcde"));

            assertThat(violations).singleElement()
                    .extracting(ConstraintViolation::getMessage)
                    .isEqualTo("custom");
        }
    }
}

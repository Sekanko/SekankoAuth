package sekankodev.pl.sekankoauth.announcement.dto;

import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.ValidatorFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Bean Validation rules of the service message form (the same rules {@code @Valid} applies in the controller).
 */
class AnnouncementFormValidationTest {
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

    private static AnnouncementForm form(String subject, String body, boolean confirmed) {
        AnnouncementForm form = new AnnouncementForm();
        form.setSubject(subject);
        form.setBody(body);
        form.setConfirmed(confirmed);
        return form;
    }

    private static Set<String> invalidFields(AnnouncementForm form) {
        return validator.validate(form).stream()
                .map(v -> v.getPropertyPath() + ":" + v.getConstraintDescriptor().getAnnotation().annotationType().getSimpleName())
                .collect(Collectors.toSet());
    }

    @Test
    void acceptsConfirmedMessageAtMaximumLengths() {
        assertThat(invalidFields(form("a".repeat(AnnouncementForm.MAX_SUBJECT_LENGTH),
                "b".repeat(AnnouncementForm.MAX_BODY_LENGTH), true))).isEmpty();
    }

    @Test
    void blankFormIsInvalid() {
        assertThat(invalidFields(new AnnouncementForm()))
                .containsExactlyInAnyOrder("subject:NotBlank", "body:NotBlank", "confirmed:AssertTrue");
    }

    @Test
    void rejectsTooLongSubjectAndBody() {
        assertThat(invalidFields(form("a".repeat(AnnouncementForm.MAX_SUBJECT_LENGTH + 1),
                "b".repeat(AnnouncementForm.MAX_BODY_LENGTH + 1), true)))
                .containsExactlyInAnyOrder("subject:Size", "body:Size");
    }

    @Test
    void rejectsLineBreakInSubject() {
        assertThat(invalidFields(form("Temat\r\nBcc: x@x.pl", "treść", true))).containsExactly("subject:Pattern");
    }
}

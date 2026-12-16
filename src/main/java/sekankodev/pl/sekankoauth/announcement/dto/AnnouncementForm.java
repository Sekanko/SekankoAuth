package sekankodev.pl.sekankoauth.announcement.dto;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * The service message form of the admin panel: plain text subject and body, and the confirmation that the message
 * goes to every account.
 * <p>
 * A bean with setters, not a record: an unchecked checkbox is missing from the request, which a record constructor
 * would report as a binding error for a primitive.
 */
@Data
@NoArgsConstructor
public class AnnouncementForm {
    public static final int MAX_SUBJECT_LENGTH = 200;
    public static final int MAX_BODY_LENGTH = 10_000;

    /** one line: a line break would end up in the mail header */
    @NotBlank
    @Size(max = MAX_SUBJECT_LENGTH)
    @Pattern(regexp = "[^\\r\\n]*")
    private String subject = "";

    @NotBlank
    @Size(max = MAX_BODY_LENGTH)
    private String body = "";

    @AssertTrue
    private boolean confirmed = false;
}

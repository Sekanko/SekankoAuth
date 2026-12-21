package sekankodev.pl.sekankoauth.passwordreset.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import sekankodev.pl.sekankoauth.common.validation.MaxBytes;
import sekankodev.pl.sekankoauth.security.config.PasswordPolicy;

/**
 * New password set with the link from the password reset e-mail.
 */
public record ResetPasswordForm(
        String token,

        @NotBlank
        @Size(min = PasswordPolicy.MIN_LENGTH)
        @MaxBytes(PasswordPolicy.MAX_BYTES)
        String password
) {
}

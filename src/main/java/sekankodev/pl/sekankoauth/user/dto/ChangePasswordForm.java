package sekankodev.pl.sekankoauth.user.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import sekankodev.pl.sekankoauth.common.validation.MaxBytes;
import sekankodev.pl.sekankoauth.security.config.PasswordPolicy;

public record ChangePasswordForm(
        @NotBlank
        String currentPassword,

        @NotBlank
        @Size(min = PasswordPolicy.MIN_LENGTH)
        @MaxBytes(PasswordPolicy.MAX_BYTES)
        String newPassword
) {
}

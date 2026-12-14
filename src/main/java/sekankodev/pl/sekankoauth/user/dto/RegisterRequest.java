package sekankodev.pl.sekankoauth.user.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import sekankodev.pl.sekankoauth.common.validation.MaxBytes;
import sekankodev.pl.sekankoauth.security.PasswordPolicy;

public record RegisterRequest(
        @NotBlank(message = "Login cannot be blank")
        @Size(min = 5, max = 20, message = "Login must be between 5 and 20 characters")
        String login,

        @NotBlank(message = "Password cannot be blank")
        @Size(min = PasswordPolicy.MIN_LENGTH, message = "Password must be at least 8 characters long")
        @MaxBytes(value = PasswordPolicy.MAX_BYTES, message = "Password is too long (max 72 bytes, fewer if it contains special characters)")
        String password,

        String username,

        @Email(message = "Invalid email format")
        String email
) {
}

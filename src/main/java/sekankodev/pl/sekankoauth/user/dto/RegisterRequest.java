package sekankodev.pl.sekankoauth.user.dto;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import sekankodev.pl.sekankoauth.common.validation.MaxBytes;
import sekankodev.pl.sekankoauth.security.config.PasswordPolicy;

public record RegisterRequest(
        @NotBlank(message = "Login cannot be blank")
        @Size(min = 5, max = 20, message = "Login must be between 5 and 20 characters")
        String login,

        @NotBlank(message = "Password cannot be blank")
        @Size(min = PasswordPolicy.MIN_LENGTH, message = "Password must be at least 8 characters long")
        @MaxBytes(value = PasswordPolicy.MAX_BYTES, message = "Password is too long (max 72 bytes, fewer if it contains special characters)")
        String password,

        /**
         * Optional (blank = the login); letters, digits, spaces and . _ ' - only, so no markup or control characters.
         */
        @Size(max = 50, message = "Username must be at most 50 characters")
        @Pattern(regexp = "[\\p{L}\\p{N} ._'-]*", message = "Username contains invalid characters")
        String username,

        @Email(message = "Invalid email format")
        String email,

        /**
         * The terms checkbox; the form is rejected without it, and the accepted version is stored. A wrapper type:
         * an unchecked box is not sent at all, and a primitive could not be bound from a missing value.
         */
        @NotNull(message = "Terms must be accepted")
        @AssertTrue(message = "Terms must be accepted")
        Boolean terms
) {
}

package sekankodev.pl.sekankoauth.records;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record RegisterRequest(
        @NotBlank(message = "Login cannot be blank")
        @Size(min = 5, max = 20, message = "Username must be between 5 and 20 characters")
        String login,

        @NotBlank(message = "Password cannot be blank")
        @Size(min = 5, message = "Password must be at least 8 characters long")
        String password,

        String username,

        @Email(message = "Invalid email format")
        String email
) {
}

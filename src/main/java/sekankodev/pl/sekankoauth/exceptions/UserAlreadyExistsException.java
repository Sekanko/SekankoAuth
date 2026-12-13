package sekankodev.pl.sekankoauth.exceptions;

/**
 * Thrown when a user with the same login, username or e-mail already exists.
 * The message is intentionally generic so it does not reveal which field is taken.
 */
public class UserAlreadyExistsException extends RuntimeException {
    public UserAlreadyExistsException() {
        super("Login, username or email is already in use");
    }

    public UserAlreadyExistsException(Throwable cause) {
        super("Login, username or email is already in use", cause);
    }
}

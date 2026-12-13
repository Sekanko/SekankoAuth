package sekankodev.pl.sekankoauth.exceptions;

/**
 * Thrown on first Discord login when the Discord account's e-mail already belongs to another (e.g. local) account.
 */
public class DiscordEmailAlreadyInUseException extends RuntimeException {
    public DiscordEmailAlreadyInUseException() {
        super("Email from Discord account is already used by another account");
    }
}

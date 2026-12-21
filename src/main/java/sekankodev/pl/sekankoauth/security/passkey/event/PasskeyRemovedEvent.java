package sekankodev.pl.sekankoauth.security.passkey.event;

/**
 * Published after the owner removed a passkey from their account. Not published for the passkeys removed together
 * with a deleted account.
 *
 * @param label the name the user gave the passkey
 * @param email the verified address to notify, {@code null} when the account has none
 */
public record PasskeyRemovedEvent(String login, String label, String email, String displayName) {
}

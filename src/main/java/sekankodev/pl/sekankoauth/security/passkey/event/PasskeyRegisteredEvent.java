package sekankodev.pl.sekankoauth.security.passkey.event;

/**
 * Published after a passkey (the second factor of the admin panel) was added to an account.
 *
 * @param label the name the user gave the passkey
 * @param email the verified address to notify, {@code null} when the account has none
 */
public record PasskeyRegisteredEvent(String login, String label, String email, String displayName) {
}

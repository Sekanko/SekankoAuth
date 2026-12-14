package sekankodev.pl.sekankoauth.user.dto;

import java.time.Instant;

/**
 * Data for the /account page.
 *
 * @param unverifiedEmail          the user's e-mail if it still needs verification, otherwise {@code null}
 * @param verificationDeadline     until when {@code unverifiedEmail} has to be confirmed, {@code null} if not needed
 * @param verificationOverdue      the deadline has passed: client applications are blocked until the address is confirmed
 * @param email                    the current address (verified or not), {@code null} if none
 * @param pendingEmail             new address waiting for confirmation, {@code null} if none
 * @param localPassword            the account has a password (not a Discord account), so it can change it and the e-mail
 */
public record AccountSummary(
        String displayName,
        String unverifiedEmail,
        Instant verificationDeadline,
        boolean verificationOverdue,
        String email,
        String pendingEmail,
        boolean localPassword
) {
    /**
     * Fallback when the logged-in user no longer exists.
     */
    public static AccountSummary unknown(String login) {
        return new AccountSummary(login, null, null, false, null, null, false);
    }
}

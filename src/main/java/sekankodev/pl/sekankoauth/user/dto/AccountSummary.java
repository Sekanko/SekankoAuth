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
 * @param localPassword            the account has a password (not created by a Discord login), so it can change it,
 *                                 the e-mail, and link or unlink Discord
 * @param discordLinked            a Discord account is linked (always for accounts created by a Discord login)
 */
public record AccountSummary(
        String displayName,
        String unverifiedEmail,
        Instant verificationDeadline,
        boolean verificationOverdue,
        String email,
        String pendingEmail,
        boolean localPassword,
        boolean discordLinked
) {
    /**
     * Fallback when the logged-in user no longer exists.
     */
    public static AccountSummary unknown(String login) {
        return new AccountSummary(login, null, null, false, null, null, false, false);
    }
}

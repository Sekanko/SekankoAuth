package sekankodev.pl.sekankoauth.user.event;

/**
 * Published after an administrator blocked the account. All its sessions and tokens of client applications are revoked.
 *
 * @param email       the verified address to notify, {@code null} when the account has none
 * @param reason      shown to the user in the notification and kept on the account
 * @param adminLogin  who blocked it, for the security event log only (never sent to the user)
 */
public record AccountBlockedEvent(String login, String email, String displayName, String reason, String adminLogin) {
}

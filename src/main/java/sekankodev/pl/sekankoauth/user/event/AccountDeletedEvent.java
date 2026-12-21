package sekankodev.pl.sekankoauth.user.event;

import java.util.UUID;

/**
 * Published when the account was deleted, in the transaction of the deletion. All its sessions, tokens of client
 * applications, consents and passkeys are removed (they refer to the login, not to the user row, so the database does
 * not cascade to them), and client applications are notified.
 *
 * @param userId      the id of the deleted account: the {@code sub} of its tokens, sent to client applications
 * @param email       the verified address to notify, captured before the deletion (the row is gone after the commit),
 *                    {@code null} when the account had none
 * @param displayName captured for the same reason
 * @param adminLogin  the administrator who deleted the account, {@code null} when the owner or a cleanup job did
 * @param reason      the reason given by the administrator, may be {@code null}
 */
public record AccountDeletedEvent(UUID userId, String login, String email, String displayName, String adminLogin,
                                  String reason) {
}

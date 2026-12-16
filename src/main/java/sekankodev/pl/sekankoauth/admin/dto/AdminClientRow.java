package sekankodev.pl.sekankoauth.admin.dto;

import java.util.Set;

/**
 * One client on the admin client list.
 *
 * @param requiredRole                   {@code null} when any user may use the client
 * @param accountDeletionNotificationUri {@code null} when the client is not notified
 */
public record AdminClientRow(String clientId, String clientName, boolean confidential, boolean disabled,
                             Set<String> scopes, String requiredRole, String accountDeletionNotificationUri) {
}

package sekankodev.pl.sekankoauth.admin.dto;

import java.util.Set;

/**
 * One client on the admin client list.
 */
public record AdminClientRow(String clientId, String clientName, boolean confidential, boolean disabled,
                             Set<String> scopes, String requiredRole) {
}

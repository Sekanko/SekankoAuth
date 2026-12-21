package sekankodev.pl.sekankoauth.user.dto;

import java.util.Set;
import java.util.UUID;

/**
 * @param verificationOverdue the e-mail address was not confirmed in time; no tokens until it is
 */
public record UserTokenClaims(UUID id, String login, Set<String> roles, boolean enabled, boolean verificationOverdue) {
}

package sekankodev.pl.sekankoauth.user.dto;

import java.util.Set;
import java.util.UUID;

public record UserTokenClaims(UUID id, String login, Set<String> roles, boolean enabled) {
}

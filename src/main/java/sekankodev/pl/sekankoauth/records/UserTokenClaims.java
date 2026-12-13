package sekankodev.pl.sekankoauth.records;

import java.util.Set;
import java.util.UUID;

public record UserTokenClaims(UUID id, String login, Set<String> roles) {
}

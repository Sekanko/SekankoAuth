package sekankodev.pl.sekankoauth.user.event;

import java.util.UUID;

/**
 * Published after a local (login + password) registration with an e-mail address.
 */
public record UserRegisteredEvent(UUID userId) {
}

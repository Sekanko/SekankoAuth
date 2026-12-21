package sekankodev.pl.sekankoauth.user.dto;

import java.util.UUID;

/**
 * An account with a confirmed e-mail address, for messages sent to many accounts (only what the sending needs).
 */
public record EmailRecipient(UUID id, String email) {
}

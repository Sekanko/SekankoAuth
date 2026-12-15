package sekankodev.pl.sekankoauth.admin.dto;

import java.time.Instant;

/**
 * One security event on the admin user page (the entity is not passed to the template).
 *
 * @param actor who did it when it was not the user (an administrator), {@code null} otherwise
 */
public record AdminSecurityEventRow(Instant createdAt, String type, String ip, String actor, String details) {
}

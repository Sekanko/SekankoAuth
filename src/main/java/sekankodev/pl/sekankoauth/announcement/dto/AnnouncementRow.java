package sekankodev.pl.sekankoauth.announcement.dto;

import java.time.Instant;

/**
 * One sent service message in the history of the admin panel (the entity is not passed to the template).
 *
 * @param finishedAt {@code null} while the message is being sent
 */
public record AnnouncementRow(Instant createdAt, String subject, String sentBy, int recipientCount, int sentCount,
                              int failedCount, Instant finishedAt) {
}

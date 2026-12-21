package sekankodev.pl.sekankoauth.announcement;

import java.util.UUID;

/**
 * Published when an administrator queued a service message; it is sent to the recipients after the commit.
 *
 * @param actor the administrator
 */
public record AnnouncementQueuedEvent(UUID announcementId, String subject, int recipientCount, String actor) {
}

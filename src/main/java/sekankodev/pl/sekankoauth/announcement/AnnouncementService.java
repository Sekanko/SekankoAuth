package sekankodev.pl.sekankoauth.announcement;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.announcement.dto.AnnouncementForm;
import sekankodev.pl.sekankoauth.announcement.dto.AnnouncementRow;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * Service messages of the admin panel (notice of the end of the Service, information about a personal data breach):
 * the number of recipients, the history and queuing a new message. A queued message is stored first and sent by
 * {@link AnnouncementSender} after the commit, so the stored row is the record of the notice. A new message is refused
 * for {@link #DUPLICATE_GUARD} after the previous one (a double click or a resent form would e-mail everybody twice).
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AnnouncementService {
    static final int HISTORY_LIMIT = 50;
    public static final Duration DUPLICATE_GUARD = Duration.ofMinutes(10);

    public enum QueueResult { QUEUED, TOO_SOON }

    private final AnnouncementRepository announcementRepo;
    private final SekankoUserRepository userRepo;
    private final ApplicationEventPublisher eventPublisher;

    /**
     * Accounts that would receive a message now: those with a confirmed e-mail address, blocked ones included.
     */
    @Transactional(readOnly = true)
    public long recipientCount() {
        return userRepo.countWithVerifiedEmail();
    }

    /**
     * The latest messages, newest first.
     */
    @Transactional(readOnly = true)
    public List<AnnouncementRow> history() {
        return announcementRepo.findAllByOrderByCreatedAtDesc(PageRequest.of(0, HISTORY_LIMIT)).stream()
                .map(announcement -> new AnnouncementRow(announcement.getCreatedAt(), announcement.getSubject(),
                        announcement.getSentBy(), announcement.getRecipientCount(), announcement.getSentCount(),
                        announcement.getFailedCount(), announcement.getFinishedAt()))
                .toList();
    }

    /**
     * Stores the message and publishes {@link AnnouncementQueuedEvent}; the e-mails go out in the background after
     * the commit. The form must be valid.
     *
     * @return {@code TOO_SOON} (nothing stored) when another message was queued within {@link #DUPLICATE_GUARD}
     */
    @Transactional
    public QueueResult queue(AnnouncementForm form, String adminLogin) {
        Instant now = Instant.now();
        if (announcementRepo.existsByCreatedAtAfter(now.minus(DUPLICATE_GUARD))) {
            return QueueResult.TOO_SOON;
        }
        int recipients = Math.toIntExact(userRepo.countWithVerifiedEmail());
        Announcement announcement = announcementRepo.save(new Announcement()
                .setSubject(form.getSubject().strip())
                .setBody(form.getBody())
                .setSentBy(adminLogin)
                .setCreatedAt(now)
                .setRecipientCount(recipients));
        log.info("Service message {} queued by '{}' for {} recipients", announcement.getId(), adminLogin, recipients);
        eventPublisher.publishEvent(
                new AnnouncementQueuedEvent(announcement.getId(), announcement.getSubject(), recipients, adminLogin));
        return QueueResult.QUEUED;
    }
}

package sekankodev.pl.sekankoauth.announcement;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.domain.PageRequest;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.web.util.UriComponentsBuilder;
import sekankodev.pl.sekankoauth.config.AsyncConfig;
import sekankodev.pl.sekankoauth.mail.MailService;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.dto.EmailRecipient;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Sends a queued service message to every account with a confirmed e-mail address, after the commit and on its own
 * single thread (messages are sent one after another and never hold a request thread or the shared executor).
 * Recipients are read in pages by id; a failed e-mail is counted and logged (with a masked address) and never stops
 * the others. The counters are saved after every page, so the admin panel shows the progress; {@code finishedAt}
 * is set at the end. When the application stops in the middle, the message stays unfinished.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AnnouncementSender {
    static final int PAGE_SIZE = 100;
    /**
     * Below every other UUID in the database order (unsigned bytes), so the first page starts after it.
     */
    private static final UUID BEFORE_FIRST = new UUID(0, 0);

    private final AnnouncementRepository announcementRepo;
    private final SekankoUserRepository userRepo;
    private final MailService mailService;

    @Value("${sekanko.public-url}")
    private String publicUrl;

    @Value("${sekanko.legal.contact-email}")
    private String contactEmail;

    @Async(AsyncConfig.ANNOUNCEMENT_EXECUTOR)
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onAnnouncementQueued(AnnouncementQueuedEvent event) {
        Announcement announcement = announcementRepo.findById(event.announcementId()).orElse(null);
        if (announcement == null) {
            log.warn("Service message {} not found, nothing sent", event.announcementId());
            return;
        }
        String text = announcement.getBody() + footer();
        UUID afterId = BEFORE_FIRST;
        List<EmailRecipient> page;
        do {
            if (Thread.currentThread().isInterrupted()) {
                log.warn("Sending of service message {} interrupted after {} sent and {} failed",
                        announcement.getId(), announcement.getSentCount(), announcement.getFailedCount());
                return;
            }
            page = userRepo.findVerifiedEmailsAfter(afterId, PageRequest.of(0, PAGE_SIZE));
            for (EmailRecipient recipient : page) {
                if (mailService.trySendText(recipient.email(), announcement.getSubject(), text)) {
                    announcement.setSentCount(announcement.getSentCount() + 1);
                } else {
                    announcement.setFailedCount(announcement.getFailedCount() + 1);
                }
            }
            if (!page.isEmpty()) {
                afterId = page.getLast().id();
                announcementRepo.save(announcement);
            }
        } while (page.size() == PAGE_SIZE);
        announcementRepo.save(announcement.setFinishedAt(Instant.now()));
        log.info("Service message {} finished: {} sent, {} failed",
                announcement.getId(), announcement.getSentCount(), announcement.getFailedCount());
    }

    /**
     * Why the recipient got the message, so it is clearly a service message and not marketing.
     */
    private String footer() {
        return "\n\n-- \nTo jest wiadomość serwisowa serwisu " + domain() + ", wysłana do wszystkich kont z potwierdzonym "
                + "adresem e-mail. Nie wysyłamy wiadomości marketingowych."
                + "\nRegulamin: " + link("/regulamin")
                + "\nPolityka prywatności: " + link("/polityka-prywatnosci")
                + "\nKontakt: " + contactEmail;
    }

    private String domain() {
        return UriComponentsBuilder.fromUriString(publicUrl).build().getHost();
    }

    private String link(String path) {
        return UriComponentsBuilder.fromUriString(publicUrl).path(path).toUriString();
    }
}

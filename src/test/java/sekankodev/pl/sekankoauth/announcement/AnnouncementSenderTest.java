package sekankodev.pl.sekankoauth.announcement;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.domain.PageRequest;
import org.springframework.test.util.ReflectionTestUtils;
import sekankodev.pl.sekankoauth.mail.MailService;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.dto.EmailRecipient;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AnnouncementSenderTest {
    private static final UUID ID = UUID.randomUUID();
    private static final UUID BEFORE_FIRST = new UUID(0, 0);
    private static final PageRequest PAGE = PageRequest.of(0, AnnouncementSender.PAGE_SIZE);

    @Mock
    private AnnouncementRepository announcementRepo;
    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private MailService mailService;

    private AnnouncementSender sender;
    private Announcement announcement;

    @BeforeEach
    void setUp() {
        sender = new AnnouncementSender(announcementRepo, userRepo, mailService);
        ReflectionTestUtils.setField(sender, "publicUrl", "https://sekankodev.pl");
        ReflectionTestUtils.setField(sender, "contactEmail", "kontakt@sekankodev.pl");
        announcement = new Announcement().setId(ID).setSubject("Koniec Serwisu").setBody("Serwis kończy działanie.")
                .setSentBy("root").setRecipientCount(2);
    }

    private void queued() {
        sender.onAnnouncementQueued(new AnnouncementQueuedEvent(ID, "Koniec Serwisu", 2, "root"));
    }

    private static EmailRecipient recipient(int n) {
        return new EmailRecipient(new UUID(0, n + 1), "user" + n + "@x.pl");
    }

    @Test
    void sendsToEveryRecipientWithServiceFooterAndFinishes() {
        when(announcementRepo.findById(ID)).thenReturn(Optional.of(announcement));
        when(userRepo.findVerifiedEmailsAfter(BEFORE_FIRST, PAGE)).thenReturn(List.of(recipient(1), recipient(2)));
        when(mailService.trySendText(anyString(), anyString(), anyString())).thenReturn(true);

        queued();

        verify(mailService).trySendText(eq("user1@x.pl"), eq("Koniec Serwisu"), anyString());
        verify(mailService).trySendText("user2@x.pl", "Koniec Serwisu", "Serwis kończy działanie.\n\n-- \n"
                + "To jest wiadomość serwisowa serwisu sekankodev.pl, wysłana do wszystkich kont z potwierdzonym adresem "
                + "e-mail. Nie wysyłamy wiadomości marketingowych.\n"
                + "Regulamin: https://sekankodev.pl/regulamin\n"
                + "Polityka prywatności: https://sekankodev.pl/polityka-prywatnosci\n"
                + "Kontakt: kontakt@sekankodev.pl");
        assertThat(announcement.getSentCount()).isEqualTo(2);
        assertThat(announcement.getFailedCount()).isZero();
        assertThat(announcement.getFinishedAt()).isNotNull();
        verify(announcementRepo, times(2)).save(announcement);
    }

    @Test
    void readsNextPageAfterLastIdOfFullPage() {
        List<EmailRecipient> fullPage = IntStream.range(0, AnnouncementSender.PAGE_SIZE).mapToObj(AnnouncementSenderTest::recipient).toList();
        when(announcementRepo.findById(ID)).thenReturn(Optional.of(announcement));
        when(userRepo.findVerifiedEmailsAfter(BEFORE_FIRST, PAGE)).thenReturn(fullPage);
        when(userRepo.findVerifiedEmailsAfter(fullPage.getLast().id(), PAGE)).thenReturn(List.of());
        when(mailService.trySendText(anyString(), anyString(), anyString())).thenReturn(true);

        queued();

        verify(mailService, times(AnnouncementSender.PAGE_SIZE)).trySendText(anyString(), anyString(), anyString());
        assertThat(announcement.getSentCount()).isEqualTo(AnnouncementSender.PAGE_SIZE);
        assertThat(announcement.getFinishedAt()).isNotNull();
    }

    @Test
    void countsFailureAndContinuesWithOthers() {
        when(announcementRepo.findById(ID)).thenReturn(Optional.of(announcement));
        when(userRepo.findVerifiedEmailsAfter(BEFORE_FIRST, PAGE)).thenReturn(List.of(recipient(1), recipient(2)));
        when(mailService.trySendText(eq("user1@x.pl"), anyString(), anyString())).thenReturn(false);
        when(mailService.trySendText(eq("user2@x.pl"), anyString(), anyString())).thenReturn(true);

        queued();

        verify(mailService).trySendText(eq("user2@x.pl"), anyString(), anyString());
        assertThat(announcement.getSentCount()).isEqualTo(1);
        assertThat(announcement.getFailedCount()).isEqualTo(1);
        assertThat(announcement.getFinishedAt()).isNotNull();
    }

    @Test
    void namesTheServiceAfterThePublicAddressInTheFooter() {
        ReflectionTestUtils.setField(sender, "publicUrl", "https://auth.example.com:8443");
        when(announcementRepo.findById(ID)).thenReturn(Optional.of(announcement));
        when(userRepo.findVerifiedEmailsAfter(BEFORE_FIRST, PAGE)).thenReturn(List.of(recipient(1)));

        queued();

        verify(mailService).trySendText(eq("user1@x.pl"), anyString(), contains(
                "wiadomość serwisowa serwisu auth.example.com, wysłana"));
    }

    @Test
    void finishesWithoutRecipients() {
        when(announcementRepo.findById(ID)).thenReturn(Optional.of(announcement));
        when(userRepo.findVerifiedEmailsAfter(BEFORE_FIRST, PAGE)).thenReturn(List.of());

        queued();

        verifyNoInteractions(mailService);
        assertThat(announcement.getFinishedAt()).isNotNull();
        verify(announcementRepo).save(announcement);
    }

    @Test
    void sendsNothingWhenAnnouncementIsMissing() {
        when(announcementRepo.findById(ID)).thenReturn(Optional.empty());

        queued();

        verifyNoInteractions(userRepo, mailService);
        verify(announcementRepo, never()).save(any());
    }

    @Test
    void stopsWithoutFinishingWhenInterrupted() {
        when(announcementRepo.findById(ID)).thenReturn(Optional.of(announcement));
        Thread.currentThread().interrupt();
        try {
            queued();
        } finally {
            Thread.interrupted();
        }

        verifyNoInteractions(userRepo, mailService);
        assertThat(announcement.getFinishedAt()).isNull();
        verify(announcementRepo, never()).save(any());
    }
}

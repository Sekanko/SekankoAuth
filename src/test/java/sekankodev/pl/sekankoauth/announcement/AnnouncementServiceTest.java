package sekankodev.pl.sekankoauth.announcement;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.data.domain.PageRequest;
import sekankodev.pl.sekankoauth.announcement.dto.AnnouncementForm;
import sekankodev.pl.sekankoauth.announcement.dto.AnnouncementRow;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AnnouncementServiceTest {
    @Mock
    private AnnouncementRepository announcementRepo;
    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private ApplicationEventPublisher eventPublisher;

    @InjectMocks
    private AnnouncementService service;

    @Nested
    class RecipientCount {

        @Test
        void countsAccountsWithVerifiedEmail() {
            when(userRepo.countWithVerifiedEmail()).thenReturn(42L);

            assertThat(service.recipientCount()).isEqualTo(42L);
        }
    }

    @Nested
    class History {

        @Test
        void mapsLatestAnnouncementsToRows() {
            Instant created = Instant.parse("2026-12-16T10:00:00Z");
            Instant finished = Instant.parse("2026-12-16T10:05:00Z");
            Announcement announcement = new Announcement().setSubject("Koniec Serwisu").setBody("treść").setSentBy("root")
                    .setCreatedAt(created).setRecipientCount(3).setSentCount(2).setFailedCount(1).setFinishedAt(finished);
            when(announcementRepo.findAllByOrderByCreatedAtDesc(PageRequest.of(0, AnnouncementService.HISTORY_LIMIT)))
                    .thenReturn(List.of(announcement));

            assertThat(service.history())
                    .containsExactly(new AnnouncementRow(created, "Koniec Serwisu", "root", 3, 2, 1, finished));
        }
    }

    @Nested
    class Queue {

        @Test
        void storesAnnouncementAndPublishesEvent() {
            UUID id = UUID.randomUUID();
            when(userRepo.countWithVerifiedEmail()).thenReturn(7L);
            when(announcementRepo.save(any(Announcement.class))).thenAnswer(call -> call.<Announcement>getArgument(0).setId(id));
            AnnouncementForm form = new AnnouncementForm();
            form.setSubject("  Koniec Serwisu ");
            form.setBody("Serwis kończy działanie.");
            form.setConfirmed(true);

            assertThat(service.queue(form, "root")).isEqualTo(AnnouncementService.QueueResult.QUEUED);

            ArgumentCaptor<Announcement> saved = ArgumentCaptor.forClass(Announcement.class);
            verify(announcementRepo).save(saved.capture());
            assertThat(saved.getValue())
                    .returns("Koniec Serwisu", Announcement::getSubject)
                    .returns("Serwis kończy działanie.", Announcement::getBody)
                    .returns("root", Announcement::getSentBy)
                    .returns(7, Announcement::getRecipientCount)
                    .returns(0, Announcement::getSentCount)
                    .returns(0, Announcement::getFailedCount)
                    .returns(null, Announcement::getFinishedAt);
            assertThat(saved.getValue().getCreatedAt()).isCloseTo(Instant.now(), within(5, ChronoUnit.SECONDS));
            verify(eventPublisher).publishEvent(new AnnouncementQueuedEvent(id, "Koniec Serwisu", 7, "root"));
        }

        @Test
        void refusesAnotherMessageWithinTheDuplicateGuard() {
            when(announcementRepo.existsByCreatedAtAfter(any())).thenReturn(true);
            AnnouncementForm form = new AnnouncementForm();
            form.setSubject("Koniec Serwisu");
            form.setBody("Serwis kończy działanie.");
            form.setConfirmed(true);

            assertThat(service.queue(form, "root")).isEqualTo(AnnouncementService.QueueResult.TOO_SOON);

            ArgumentCaptor<Instant> since = ArgumentCaptor.forClass(Instant.class);
            verify(announcementRepo).existsByCreatedAtAfter(since.capture());
            assertThat(since.getValue()).isCloseTo(Instant.now().minus(AnnouncementService.DUPLICATE_GUARD), within(5, ChronoUnit.SECONDS));
            verify(announcementRepo, never()).save(any());
            verifyNoInteractions(eventPublisher);
        }
    }
}

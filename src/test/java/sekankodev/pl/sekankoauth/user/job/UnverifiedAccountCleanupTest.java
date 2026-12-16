package sekankodev.pl.sekankoauth.user.job;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import sekankodev.pl.sekankoauth.common.RetentionProperties;
import sekankodev.pl.sekankoauth.user.event.AccountDeletedEvent;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UnverifiedAccountCleanupTest {
    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private ApplicationEventPublisher eventPublisher;

    @Spy
    private RetentionProperties retention = RetentionProperties.of(Duration.ofDays(7), Duration.ofDays(30), Duration.ofDays(365), Duration.ofDays(7), Duration.ofDays(14));

    @InjectMocks
    private UnverifiedAccountCleanup cleanup;

    @Test
    void looksForAccountsOlderThanGracePeriodPlusTtl() {
        when(userRepo.findUnverifiedCreatedBefore(any())).thenReturn(List.of());
        Instant before = Instant.now();

        cleanup.deleteUnverified();

        ArgumentCaptor<Instant> threshold = ArgumentCaptor.forClass(Instant.class);
        verify(userRepo).findUnverifiedCreatedBefore(threshold.capture());
        assertThat(threshold.getValue())
                .isBetween(before.minus(Duration.ofDays(37)), Instant.now().minus(Duration.ofDays(37)));
    }

    @Test
    void deletesEachAccountAndPublishesEventWithoutEmail() {
        SekankoUser first = new SekankoUser().setId(new UUID(0, 1)).setLogin("first").setUsername("First").setEmail("a@example.com");
        SekankoUser second = new SekankoUser().setId(new UUID(0, 2)).setLogin("second").setUsername("Second").setEmail("b@example.com");
        when(userRepo.findUnverifiedCreatedBefore(any())).thenReturn(List.of(first, second));

        cleanup.deleteUnverified();

        InOrder order = inOrder(userRepo, eventPublisher);
        order.verify(userRepo).delete(first);
        order.verify(eventPublisher).publishEvent(new AccountDeletedEvent(new UUID(0, 1), "first", null, "First", null, null));
        order.verify(userRepo).delete(second);
        order.verify(eventPublisher).publishEvent(new AccountDeletedEvent(new UUID(0, 2), "second", null, "Second", null, null));
    }

    @Test
    void doesNothingWhenThereAreNoSuchAccounts() {
        when(userRepo.findUnverifiedCreatedBefore(any())).thenReturn(List.of());

        cleanup.deleteUnverified();

        verify(userRepo, never()).delete(any());
        verify(eventPublisher, never()).publishEvent(any(Object.class));
    }
}

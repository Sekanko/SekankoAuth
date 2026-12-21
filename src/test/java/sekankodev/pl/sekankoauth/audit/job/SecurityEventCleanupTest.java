package sekankodev.pl.sekankoauth.audit.job;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Duration;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import sekankodev.pl.sekankoauth.audit.repository.SecurityEventRepository;
import sekankodev.pl.sekankoauth.common.RetentionProperties;

@ExtendWith(MockitoExtension.class)
class SecurityEventCleanupTest {
    @Mock
    private SecurityEventRepository eventRepo;

    @Spy
    private RetentionProperties retention = RetentionProperties.of(Duration.ofDays(7), Duration.ofDays(30), Duration.ofDays(365), Duration.ofDays(7), Duration.ofDays(14));

    @InjectMocks
    private SecurityEventCleanup cleanup;

    @Test
    void deletesEventsOlderThanRetention() {
        when(eventRepo.deleteOlderThan(any())).thenReturn(3);
        Instant before = Instant.now();

        cleanup.deleteExpired();

        ArgumentCaptor<Instant> threshold = ArgumentCaptor.forClass(Instant.class);
        verify(eventRepo).deleteOlderThan(threshold.capture());
        assertThat(threshold.getValue())
                .isBetween(before.minus(Duration.ofDays(365)), Instant.now().minus(Duration.ofDays(365)));
    }
}

package sekankodev.pl.sekankoauth.legal;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.test.util.ReflectionTestUtils;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.time.Instant;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TermsAcceptanceServiceTest {
    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private ApplicationEventPublisher eventPublisher;

    @InjectMocks
    private TermsAcceptanceService service;

    @Nested
    class AcceptCurrentTerms {

        @Test
        void storesCurrentVersionAndPublishesEvent() {
            ReflectionTestUtils.setField(service, "termsVersion", "2026-12-15");
            SekankoUser user = new SekankoUser().setLogin("johnny").setTermsVersion("2025-01-01");
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user));
            Instant before = Instant.now();

            assertThat(service.acceptCurrentTerms("johnny")).isTrue();

            assertThat(user.getTermsVersion()).isEqualTo("2026-12-15");
            assertThat(user.getTermsAcceptedAt()).isBetween(before, Instant.now());
            verify(eventPublisher).publishEvent(new TermsAcceptedEvent("johnny", "2026-12-15"));
        }

        @Test
        void returnsFalseForUnknownUser() {
            when(userRepo.findByLogin("ghost")).thenReturn(Optional.empty());

            assertThat(service.acceptCurrentTerms("ghost")).isFalse();

            verify(eventPublisher, never()).publishEvent(any(Object.class));
        }
    }
}

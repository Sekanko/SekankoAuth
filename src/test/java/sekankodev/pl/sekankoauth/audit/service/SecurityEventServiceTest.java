package sekankodev.pl.sekankoauth.audit.service;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.domain.PageRequest;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import sekankodev.pl.sekankoauth.audit.model.SecurityEvent;
import sekankodev.pl.sekankoauth.audit.model.SecurityEventType;
import sekankodev.pl.sekankoauth.audit.repository.SecurityEventRepository;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SecurityEventServiceTest {
    private static final UUID USER_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");

    @Mock
    private SecurityEventRepository eventRepo;
    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private PlatformTransactionManager transactionManager;

    private SecurityEventService service;

    @Captor
    private ArgumentCaptor<SecurityEvent> saved;

    @BeforeEach
    void setUp() {
        service = new SecurityEventService(eventRepo, userRepo, transactionManager);
    }

    @AfterEach
    void clearRequest() {
        RequestContextHolder.resetRequestAttributes();
    }

    private static void bindRequest(MockHttpServletRequest request) {
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
    }

    @Nested
    class Record {

        @Test
        void storesEventWithRequestDataAndUserId() {
            MockHttpServletRequest request = new MockHttpServletRequest();
            request.setRemoteAddr("203.0.113.7");
            request.addHeader("User-Agent", "Firefox");
            bindRequest(request);
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(new SekankoUser().setId(USER_ID)));

            service.record(SecurityEventType.LOGIN_SUCCESS, "johnny", "details");

            verify(eventRepo).save(saved.capture());
            SecurityEvent event = saved.getValue();
            assertThat(event.getType()).isEqualTo(SecurityEventType.LOGIN_SUCCESS);
            assertThat(event.getLogin()).isEqualTo("johnny");
            assertThat(event.getUserId()).isEqualTo(USER_ID);
            assertThat(event.getIp()).isEqualTo("203.0.113.7");
            assertThat(event.getUserAgent()).isEqualTo("Firefox");
            assertThat(event.getDetails()).isEqualTo("details");
            assertThat(event.getCreatedAt()).isNotNull();
        }

        @Test
        void writesInItsOwnTransaction() {
            service.record(SecurityEventType.LOGIN_FAILURE, "ghost", null);

            ArgumentCaptor<TransactionDefinition> definition = ArgumentCaptor.forClass(TransactionDefinition.class);
            verify(transactionManager).getTransaction(definition.capture());
            assertThat(definition.getValue().getPropagationBehavior())
                    .isEqualTo(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        }

        @Test
        void worksWithoutRequestAndForUnknownUser() {
            when(userRepo.findByLogin("ghost")).thenReturn(Optional.empty());

            service.record(SecurityEventType.LOGIN_FAILURE, "ghost", null);

            verify(eventRepo).save(saved.capture());
            assertThat(saved.getValue().getIp()).isNull();
            assertThat(saved.getValue().getUserAgent()).isNull();
            assertThat(saved.getValue().getUserId()).isNull();
        }

        @Test
        void doesNotLookUpUserWithoutLogin() {
            service.record(SecurityEventType.LOGIN_FAILURE, null, null);

            verify(eventRepo).save(saved.capture());
            assertThat(saved.getValue().getUserId()).isNull();
        }

        @Test
        void truncatesLongValues() {
            MockHttpServletRequest request = new MockHttpServletRequest();
            request.addHeader("User-Agent", "x".repeat(400));
            bindRequest(request);

            service.record(SecurityEventType.LOGIN_FAILURE, "l".repeat(400), "d".repeat(900));

            verify(eventRepo).save(saved.capture());
            assertThat(saved.getValue().getUserAgent()).hasSize(SecurityEventService.MAX_USER_AGENT);
            assertThat(saved.getValue().getLogin()).hasSize(SecurityEventService.MAX_LOGIN);
            assertThat(saved.getValue().getDetails()).hasSize(SecurityEventService.MAX_DETAILS);
        }

        @Test
        void neverThrows() {
            doThrow(new IllegalStateException("db down")).when(eventRepo).save(any());

            assertThatNoException().isThrownBy(() -> service.record(SecurityEventType.LOGIN_SUCCESS, "johnny", null));
        }
    }

    @Nested
    class FindForUser {

        @Test
        void returnsNewestFirstLimited() {
            List<SecurityEvent> events = List.of(new SecurityEvent());
            when(eventRepo.findByUserIdOrderByCreatedAtDesc(USER_ID, PageRequest.of(0, 20))).thenReturn(events);

            assertThat(service.findForUser(USER_ID, 20)).isSameAs(events);
        }
    }
}

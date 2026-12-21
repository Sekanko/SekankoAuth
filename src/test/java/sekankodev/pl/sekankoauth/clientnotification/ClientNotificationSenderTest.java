package sekankodev.pl.sekankoauth.clientnotification;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClientException;
import sekankodev.pl.sekankoauth.common.RetentionProperties;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static sekankodev.pl.sekankoauth.clientnotification.AccountDeletionNotifierTest.client;

@ExtendWith(MockitoExtension.class)
class ClientNotificationSenderTest {
    private static final UUID ID = UUID.randomUUID();
    private static final Duration MAX_AGE = Duration.ofDays(7);
    private static final String URI = "https://hoidle.example.com/events";

    @Mock
    private ClientNotificationRepository notificationRepo;
    @Mock
    private RegisteredClientRepository clientRepository;
    @Mock
    private SecurityEventTokenFactory tokenFactory;
    @Mock
    private SecurityEventTransmitter transmitter;
    @Mock
    private PlatformTransactionManager transactionManager;

    private ClientNotificationSender sender;

    @BeforeEach
    void setUp() {
        sender = new ClientNotificationSender(notificationRepo, clientRepository, tokenFactory, transmitter, transactionManager,
                RetentionProperties.of(Duration.ofDays(7), Duration.ofDays(30), Duration.ofDays(365), MAX_AGE, Duration.ofDays(14)));
    }

    @Nested
    class SendDue {

        private ClientNotification due(Instant createdAt, int attempts) {
            ClientNotification notification = new ClientNotification().setId(ID).setClientId("hoi4dle")
                    .setSubject(UUID.randomUUID()).setCreatedAt(createdAt).setNextAttemptAt(createdAt).setAttempts(attempts);
            when(notificationRepo.findDueIds(any(), eq(ClientNotificationSender.BATCH_SIZE))).thenReturn(List.of(ID));
            when(notificationRepo.lockIfDue(eq(ID), any())).thenReturn(Optional.of(notification));
            return notification;
        }

        private void clientWithUri() {
            when(clientRepository.findByClientId("hoi4dle")).thenReturn(client("hoi4dle", URI, false));
        }

        @Test
        void deliversTheTokenAndDeletesTheRow() {
            ClientNotification notification = due(Instant.now(), 0);
            clientWithUri();
            when(tokenFactory.accountDeleted(eq(notification), any())).thenReturn("a.b.c");

            sender.sendDue();

            verify(transmitter).send(URI, "a.b.c");
            verify(notificationRepo).delete(notification);
            verify(notificationRepo, never()).save(any());
        }

        @Test
        void reschedulesWithBackoffAndShortErrorOnFailure() {
            ClientNotification notification = due(Instant.now().minus(Duration.ofHours(1)), 2);
            clientWithUri();
            when(tokenFactory.accountDeleted(eq(notification), any())).thenReturn("a.b.c");
            doThrow(new RestClientException("HTTP 503 " + "x".repeat(600))).when(transmitter).send(anyString(), anyString());

            sender.sendDue();

            verify(notificationRepo).save(notification);
            verify(notificationRepo, never()).delete(any());
            assertThat(notification.getAttempts()).isEqualTo(3);
            assertThat(notification.getLastError()).startsWith("RestClientException: HTTP 503").hasSize(500);
            assertThat(notification.getNextAttemptAt()).isCloseTo(Instant.now().plus(Duration.ofMinutes(4)), within(Duration.ofSeconds(5)));
        }

        @Test
        void purgesNotificationsOlderThanMaxAgeFirst() {
            Instant before = Instant.now();

            sender.sendDue();

            ArgumentCaptor<Instant> cutoff = ArgumentCaptor.forClass(Instant.class);
            verify(notificationRepo).deleteCreatedBefore(cutoff.capture());
            assertThat(cutoff.getValue()).isBetween(before.minus(MAX_AGE), Instant.now().minus(MAX_AGE));
        }

        @Test
        void neverSchedulesTheNextAttemptAfterMaxAge() {
            Instant createdAt = Instant.now().minus(MAX_AGE).plus(Duration.ofHours(1));
            ClientNotification notification = due(createdAt, 20);
            clientWithUri();
            when(tokenFactory.accountDeleted(eq(notification), any())).thenReturn("a.b.c");
            doThrow(new RestClientException("HTTP 500")).when(transmitter).send(anyString(), anyString());

            sender.sendDue();

            verify(notificationRepo).save(notification);
            assertThat(notification.getNextAttemptAt()).isEqualTo(createdAt.plus(MAX_AGE));
        }

        @Test
        void skipsTheOtherRowsOfAnUnreachableClientInThisRun() {
            UUID second = UUID.randomUUID();
            ClientNotification first = new ClientNotification().setId(ID).setClientId("hoi4dle")
                    .setSubject(UUID.randomUUID()).setCreatedAt(Instant.now()).setNextAttemptAt(Instant.now());
            ClientNotification other = new ClientNotification().setId(second).setClientId("hoi4dle")
                    .setSubject(UUID.randomUUID()).setCreatedAt(Instant.now()).setNextAttemptAt(Instant.now());
            when(notificationRepo.findDueIds(any(), eq(ClientNotificationSender.BATCH_SIZE))).thenReturn(List.of(ID, second));
            when(notificationRepo.lockIfDue(eq(ID), any())).thenReturn(Optional.of(first));
            when(notificationRepo.lockIfDue(eq(second), any())).thenReturn(Optional.of(other));
            clientWithUri();
            when(tokenFactory.accountDeleted(any(), any())).thenReturn("a.b.c");
            doThrow(new ResourceAccessException("connect timed out")).when(transmitter).send(anyString(), anyString());

            sender.sendDue();

            verify(transmitter, times(1)).send(anyString(), anyString());
            verify(notificationRepo).save(first);
            verify(notificationRepo, never()).save(other);
            assertThat(other.getAttempts()).isZero();
        }

        @Test
        void triesTheOtherRowsAfterAnErrorAnswer() {
            UUID second = UUID.randomUUID();
            ClientNotification first = new ClientNotification().setId(ID).setClientId("hoi4dle")
                    .setSubject(UUID.randomUUID()).setCreatedAt(Instant.now()).setNextAttemptAt(Instant.now());
            ClientNotification other = new ClientNotification().setId(second).setClientId("hoi4dle")
                    .setSubject(UUID.randomUUID()).setCreatedAt(Instant.now()).setNextAttemptAt(Instant.now());
            when(notificationRepo.findDueIds(any(), eq(ClientNotificationSender.BATCH_SIZE))).thenReturn(List.of(ID, second));
            when(notificationRepo.lockIfDue(eq(ID), any())).thenReturn(Optional.of(first));
            when(notificationRepo.lockIfDue(eq(second), any())).thenReturn(Optional.of(other));
            clientWithUri();
            when(tokenFactory.accountDeleted(any(), any())).thenReturn("a.b.c");
            doThrow(new RestClientException("HTTP 500")).when(transmitter).send(anyString(), anyString());

            sender.sendDue();

            verify(transmitter, times(2)).send(anyString(), anyString());
        }

        @Test
        void givesUpAfterMaxAge() {
            ClientNotification notification = due(Instant.now().minus(Duration.ofDays(7)), 40);
            clientWithUri();
            when(tokenFactory.accountDeleted(eq(notification), any())).thenReturn("a.b.c");
            doThrow(new RestClientException("HTTP 500")).when(transmitter).send(anyString(), anyString());

            sender.sendDue();

            verify(notificationRepo).delete(notification);
            verify(notificationRepo, never()).save(any());
        }

        @Test
        void dropsNotificationOfClientWithoutUri() {
            ClientNotification notification = due(Instant.now(), 0);
            when(clientRepository.findByClientId("hoi4dle")).thenReturn(client("hoi4dle", null, false));

            sender.sendDue();

            verify(notificationRepo).delete(notification);
            verifyNoInteractions(transmitter, tokenFactory);
        }

        @Test
        void dropsNotificationOfDeletedOrDisabledClient() {
            ClientNotification notification = due(Instant.now(), 0);
            when(clientRepository.findByClientId("hoi4dle")).thenReturn(client("hoi4dle", URI, true));

            sender.sendDue();

            verify(notificationRepo).delete(notification);
            verifyNoInteractions(transmitter, tokenFactory);
        }

        @Test
        void skipsRowLockedByAnotherInstance() {
            when(notificationRepo.findDueIds(any(), eq(ClientNotificationSender.BATCH_SIZE))).thenReturn(List.of(ID));
            when(notificationRepo.lockIfDue(eq(ID), any())).thenReturn(Optional.empty());

            sender.sendDue();

            verifyNoInteractions(clientRepository, transmitter, tokenFactory);
            verify(notificationRepo, never()).delete(any());
        }
    }

    @Nested
    class RetryDelay {

        @ParameterizedTest
        @CsvSource({"-1, PT1M", "0, PT1M", "1, PT1M", "2, PT2M", "3, PT4M", "9, PT4H16M", "10, PT6H", "40, PT6H", "1000, PT6H"})
        void doublesFromOneMinuteUpToSixHours(int attempts, Duration expected) {
            assertThat(ClientNotificationSender.retryDelay(attempts)).isEqualTo(expected);
        }
    }
}

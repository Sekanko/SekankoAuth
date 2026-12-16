package sekankodev.pl.sekankoauth.emailverification;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.InOrder;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.test.util.ReflectionTestUtils;
import sekankodev.pl.sekankoauth.common.util.SecureTokens;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.IssueResult;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.IssueStatus;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.IssuedToken;
import sekankodev.pl.sekankoauth.emailverification.EmailVerificationTokenService.VerifyStatus;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.event.EmailChangeRequestedEvent;
import sekankodev.pl.sekankoauth.user.event.EmailChangedEvent;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class EmailVerificationTokenServiceTest {
    private static final UUID USER_ID = UUID.fromString("33333333-3333-3333-3333-333333333333");
    private static final UUID TOKEN_ID = UUID.fromString("44444444-4444-4444-4444-444444444444");
    private static final Duration TOKEN_TTL = Duration.ofHours(24);
    private static final Duration RESEND_COOLDOWN = Duration.ofMinutes(1);

    @Mock
    private EmailVerificationTokenRepository tokenRepo;
    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private ApplicationEventPublisher eventPublisher;

    @InjectMocks
    private EmailVerificationTokenService service;

    @Captor
    private ArgumentCaptor<EmailVerificationToken> savedToken;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(service, "tokenTtl", TOKEN_TTL);
        ReflectionTestUtils.setField(service, "resendCooldown", RESEND_COOLDOWN);
    }

    private static SekankoUser unverifiedUser() {
        return new SekankoUser()
                .setId(USER_ID)
                .setLogin("johnny")
                .setUsername("johnny_b")
                .setEmail("john@example.com");
    }

    private static EmailVerificationToken tokenCreatedAt(Instant createdAt) {
        return new EmailVerificationToken().setCreatedAt(createdAt);
    }

    @Nested
    class Issue {

        private void stubSaveAssigningId() {
            when(tokenRepo.save(any(EmailVerificationToken.class))).thenAnswer(invocation -> {
                EmailVerificationToken token = invocation.getArgument(0);
                return token.setId(TOKEN_ID);
            });
        }

        @Test
        void issuesTokenForUnverifiedEmail() {
            SekankoUser user = unverifiedUser().setNickname("Johnny");
            when(userRepo.findByIdForUpdate(USER_ID)).thenReturn(Optional.of(user));
            when(tokenRepo.findFirstByUser_IdOrderByCreatedAtDesc(USER_ID)).thenReturn(Optional.empty());
            stubSaveAssigningId();
            Instant before = Instant.now();

            IssueResult result = service.issue(USER_ID);

            Instant after = Instant.now();
            verify(tokenRepo).save(savedToken.capture());
            EmailVerificationToken stored = savedToken.getValue();
            assertThat(stored.getUser()).isSameAs(user);
            assertThat(stored.getEmail()).isEqualTo("john@example.com");
            assertThat(stored.getCreatedAt()).isBetween(before, after);
            assertThat(stored.getExpiresAt()).isEqualTo(stored.getCreatedAt().plus(TOKEN_TTL));

            assertThat(result.status()).isEqualTo(IssueStatus.ISSUED);
            IssuedToken issued = result.token();
            assertThat(issued.tokenId()).isEqualTo(TOKEN_ID);
            assertThat(issued.email()).isEqualTo("john@example.com");
            assertThat(issued.displayName()).isEqualTo("Johnny");
            assertThat(issued.expiresAt()).isEqualTo(stored.getExpiresAt());
        }

        @Test
        void storesOnlyHashOfTheRawToken() {
            when(userRepo.findByIdForUpdate(USER_ID)).thenReturn(Optional.of(unverifiedUser()));
            when(tokenRepo.findFirstByUser_IdOrderByCreatedAtDesc(USER_ID)).thenReturn(Optional.empty());
            stubSaveAssigningId();

            IssuedToken issued = service.issue(USER_ID).token();

            verify(tokenRepo).save(savedToken.capture());
            assertThat(issued.rawToken()).hasSize(43);
            assertThat(savedToken.getValue().getTokenHash())
                    .isEqualTo(SecureTokens.sha256Hex(issued.rawToken()))
                    .isNotEqualTo(issued.rawToken())
                    .hasSize(64);
        }

        @Test
        void deletesPreviousTokensBeforeSavingNewOne() {
            when(userRepo.findByIdForUpdate(USER_ID)).thenReturn(Optional.of(unverifiedUser()));
            when(tokenRepo.findFirstByUser_IdOrderByCreatedAtDesc(USER_ID))
                    .thenReturn(Optional.of(tokenCreatedAt(Instant.now().minus(Duration.ofHours(1)))));
            stubSaveAssigningId();

            assertThat(service.issue(USER_ID).status()).isEqualTo(IssueStatus.ISSUED);

            InOrder order = inOrder(userRepo, tokenRepo);
            order.verify(userRepo).findByIdForUpdate(USER_ID);
            order.verify(tokenRepo).deleteAllByUserId(USER_ID);
            order.verify(tokenRepo).save(any());
        }

        @Test
        void issuesWhenPreviousTokenIsJustPastCooldown() {
            when(userRepo.findByIdForUpdate(USER_ID)).thenReturn(Optional.of(unverifiedUser()));
            when(tokenRepo.findFirstByUser_IdOrderByCreatedAtDesc(USER_ID))
                    .thenReturn(Optional.of(tokenCreatedAt(Instant.now().minus(RESEND_COOLDOWN).minusSeconds(1))));
            stubSaveAssigningId();

            assertThat(service.issue(USER_ID).status()).isEqualTo(IssueStatus.ISSUED);
        }

        @Test
        void refusesWithinCooldown() {
            when(userRepo.findByIdForUpdate(USER_ID)).thenReturn(Optional.of(unverifiedUser()));
            when(tokenRepo.findFirstByUser_IdOrderByCreatedAtDesc(USER_ID))
                    .thenReturn(Optional.of(tokenCreatedAt(Instant.now().minus(RESEND_COOLDOWN).plusSeconds(5))));

            IssueResult result = service.issue(USER_ID);

            assertThat(result.status()).isEqualTo(IssueStatus.TOO_SOON);
            assertThat(result.token()).isNull();
            verify(tokenRepo, never()).deleteAllByUserId(any());
            verify(tokenRepo, never()).save(any());
        }

        @Test
        void refusesWhenPreviousTokenIsFromTheFuture() {
            // e.g. clock skew between app instances - treated as "just sent"
            when(userRepo.findByIdForUpdate(USER_ID)).thenReturn(Optional.of(unverifiedUser()));
            when(tokenRepo.findFirstByUser_IdOrderByCreatedAtDesc(USER_ID))
                    .thenReturn(Optional.of(tokenCreatedAt(Instant.now().plus(Duration.ofMinutes(5)))));

            assertThat(service.issue(USER_ID).status()).isEqualTo(IssueStatus.TOO_SOON);
        }

        @Test
        void generatesDifferentTokenEachTime() {
            when(userRepo.findByIdForUpdate(USER_ID)).thenReturn(Optional.of(unverifiedUser()));
            when(tokenRepo.findFirstByUser_IdOrderByCreatedAtDesc(USER_ID)).thenReturn(Optional.empty());
            stubSaveAssigningId();

            String first = service.issue(USER_ID).token().rawToken();
            String second = service.issue(USER_ID).token().rawToken();

            assertThat(first).isNotEqualTo(second);
        }

        @Test
        void notNeededForUnknownUser() {
            when(userRepo.findByIdForUpdate(USER_ID)).thenReturn(Optional.empty());

            IssueResult result = service.issue(USER_ID);

            assertThat(result).isEqualTo(new IssueResult(IssueStatus.NOT_NEEDED, null));
            verifyNoInteractions(tokenRepo);
        }

        @Test
        void notNeededForNullUserId() {
            when(userRepo.findByIdForUpdate(null)).thenReturn(Optional.empty());

            assertThat(service.issue(null).status()).isEqualTo(IssueStatus.NOT_NEEDED);
            verifyNoInteractions(tokenRepo);
        }

        @Test
        void notNeededForUserWithoutEmail() {
            when(userRepo.findByIdForUpdate(USER_ID)).thenReturn(Optional.of(unverifiedUser().setEmail(null)));

            assertThat(service.issue(USER_ID).status()).isEqualTo(IssueStatus.NOT_NEEDED);
            verifyNoInteractions(tokenRepo);
        }

        @Test
        void notNeededForAlreadyVerifiedEmail() {
            when(userRepo.findByIdForUpdate(USER_ID)).thenReturn(Optional.of(unverifiedUser().setEmailVerified(true)));

            assertThat(service.issue(USER_ID).status()).isEqualTo(IssueStatus.NOT_NEEDED);
            verifyNoInteractions(tokenRepo);
        }
    }

    @Nested
    class IssueForEmailChange {

        @Test
        void storesPendingEmailAndPublishesRequestEvent() {
            SekankoUser user = unverifiedUser().setEmailVerified(true);
            when(userRepo.findByIdForUpdate(USER_ID)).thenReturn(Optional.of(user));
            when(tokenRepo.findFirstByUser_IdOrderByCreatedAtDesc(USER_ID)).thenReturn(Optional.empty());
            when(tokenRepo.save(any(EmailVerificationToken.class))).thenAnswer(i -> i.getArgument(0));

            IssueResult result = service.issueForEmailChange(USER_ID, " New@Example.com ");

            assertThat(result.status()).isEqualTo(IssueStatus.ISSUED);
            assertThat(user.getPendingEmail()).isEqualTo("new@example.com");
            verify(eventPublisher).publishEvent(new EmailChangeRequestedEvent("johnny", "new@example.com"));
        }

        @Test
        void publishesNothingWhenAddressIsInUse() {
            when(userRepo.findByIdForUpdate(USER_ID)).thenReturn(Optional.of(unverifiedUser()));
            when(userRepo.existsByEmailAndEmailVerifiedTrue("new@example.com")).thenReturn(true);

            assertThat(service.issueForEmailChange(USER_ID, "new@example.com").status())
                    .isEqualTo(IssueStatus.EMAIL_IN_USE);

            verifyNoInteractions(eventPublisher);
        }
    }

    @Nested
    class Revoke {

        @Test
        void deletesTokenById() {
            service.revoke(TOKEN_ID);

            verify(tokenRepo).deleteById(TOKEN_ID);
            verifyNoInteractions(userRepo);
        }
    }

    @Nested
    class Verify {
        private static final String RAW_TOKEN = "raw-token-from-link";

        private EmailVerificationToken token(SekankoUser user, String email, Instant expiresAt) {
            return new EmailVerificationToken()
                    .setId(TOKEN_ID)
                    .setUser(user)
                    .setEmail(email)
                    .setTokenHash(SecureTokens.sha256Hex(RAW_TOKEN))
                    .setCreatedAt(expiresAt.minus(TOKEN_TTL))
                    .setExpiresAt(expiresAt);
        }

        private void stubLookup(EmailVerificationToken token) {
            when(tokenRepo.findByTokenHash(SecureTokens.sha256Hex(RAW_TOKEN))).thenReturn(Optional.of(token));
        }

        @Test
        void verifiesEmailAndDeletesAllUserTokens() {
            SekankoUser user = unverifiedUser();
            stubLookup(token(user, "john@example.com", Instant.now().plus(Duration.ofHours(1))));

            assertThat(service.verify(RAW_TOKEN)).isEqualTo(VerifyStatus.VERIFIED);

            assertThat(user.isEmailVerified()).isTrue();
            verify(tokenRepo).deleteAllByUserId(USER_ID);
            verify(tokenRepo, never()).delete(any());
        }

        @Test
        void publishesEmailChangedEventWithVerifiedOldAddress() {
            SekankoUser user = unverifiedUser().setEmailVerified(true).setPendingEmail("new@example.com");
            stubLookup(token(user, "new@example.com", Instant.now().plus(Duration.ofHours(1))));

            assertThat(service.verify(RAW_TOKEN)).isEqualTo(VerifyStatus.VERIFIED);

            assertThat(user.getEmail()).isEqualTo("new@example.com");
            verify(eventPublisher).publishEvent(
                    new EmailChangedEvent("johnny", "johnny_b", "john@example.com", "new@example.com"));
        }

        @Test
        void unverifiedOldAddressIsNotReportedInEmailChangedEvent() {
            SekankoUser user = unverifiedUser().setPendingEmail("new@example.com");
            stubLookup(token(user, "new@example.com", Instant.now().plus(Duration.ofHours(1))));

            service.verify(RAW_TOKEN);

            verify(eventPublisher).publishEvent(new EmailChangedEvent("johnny", "johnny_b", null, "new@example.com"));
        }

        @Test
        void confirmingCurrentAddressPublishesNoEvent() {
            SekankoUser user = unverifiedUser();
            stubLookup(token(user, "john@example.com", Instant.now().plus(Duration.ofHours(1))));

            service.verify(RAW_TOKEN);

            verifyNoInteractions(eventPublisher);
        }

        @Test
        void verifiesTokenShortlyBeforeExpiry() {
            SekankoUser user = unverifiedUser();
            stubLookup(token(user, "john@example.com", Instant.now().plusSeconds(30)));

            assertThat(service.verify(RAW_TOKEN)).isEqualTo(VerifyStatus.VERIFIED);
            assertThat(user.isEmailVerified()).isTrue();
        }

        @Test
        void isIdempotentForAlreadyVerifiedUser() {
            SekankoUser user = unverifiedUser().setEmailVerified(true);
            stubLookup(token(user, "john@example.com", Instant.now().plus(Duration.ofHours(1))));

            assertThat(service.verify(RAW_TOKEN)).isEqualTo(VerifyStatus.VERIFIED);
            assertThat(user.isEmailVerified()).isTrue();
        }

        @Test
        void looksTokenUpByItsHash() {
            when(tokenRepo.findByTokenHash(any())).thenReturn(Optional.empty());

            service.verify(RAW_TOKEN);

            verify(tokenRepo).findByTokenHash(SecureTokens.sha256Hex(RAW_TOKEN));
            verify(tokenRepo, never()).findByTokenHash(RAW_TOKEN);
        }

        @Test
        void unknownTokenIsInvalid() {
            when(tokenRepo.findByTokenHash(SecureTokens.sha256Hex(RAW_TOKEN))).thenReturn(Optional.empty());

            assertThat(service.verify(RAW_TOKEN)).isEqualTo(VerifyStatus.INVALID);

            verify(tokenRepo, never()).delete(any());
            verify(tokenRepo, never()).deleteAllByUserId(any());
        }

        @Test
        void expiredTokenIsDeleted() {
            SekankoUser user = unverifiedUser();
            EmailVerificationToken expired = token(user, "john@example.com", Instant.now().minusSeconds(1));
            stubLookup(expired);

            assertThat(service.verify(RAW_TOKEN)).isEqualTo(VerifyStatus.EXPIRED);

            assertThat(user.isEmailVerified()).isFalse();
            verify(tokenRepo).delete(expired);
            verify(tokenRepo, never()).deleteAllByUserId(any());
        }

        @Test
        void tokenForPreviousEmailIsInvalid() {
            SekankoUser user = unverifiedUser().setEmail("new@example.com");
            EmailVerificationToken stale = token(user, "john@example.com", Instant.now().plus(Duration.ofHours(1)));
            stubLookup(stale);

            assertThat(service.verify(RAW_TOKEN)).isEqualTo(VerifyStatus.INVALID);

            assertThat(user.isEmailVerified()).isFalse();
            verify(tokenRepo).delete(stale);
            verify(tokenRepo, never()).deleteAllByUserId(any());
        }

        @Test
        void tokenIsInvalidWhenUserRemovedEmail() {
            SekankoUser user = unverifiedUser().setEmail(null);
            EmailVerificationToken stale = token(user, "john@example.com", Instant.now().plus(Duration.ofHours(1)));
            stubLookup(stale);

            assertThat(service.verify(RAW_TOKEN)).isEqualTo(VerifyStatus.INVALID);

            assertThat(user.isEmailVerified()).isFalse();
            verify(tokenRepo).delete(stale);
        }

        @Test
        void expiryIsCheckedBeforeEmailMatch() {
            SekankoUser user = unverifiedUser().setEmail("new@example.com");
            stubLookup(token(user, "john@example.com", Instant.now().minusSeconds(1)));

            assertThat(service.verify(RAW_TOKEN)).isEqualTo(VerifyStatus.EXPIRED);
        }

        @Test
        void throwsOnNullToken() {
            // EmailVerificationService filters out blank tokens before calling this method
            assertThatNullPointerException().isThrownBy(() -> service.verify(null));

            verifyNoInteractions(tokenRepo, userRepo);
        }
    }
}

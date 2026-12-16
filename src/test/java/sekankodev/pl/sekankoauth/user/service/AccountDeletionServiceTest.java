package sekankodev.pl.sekankoauth.user.service;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;
import sekankodev.pl.sekankoauth.user.event.AccountDeletedEvent;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.service.AccountDeletionService.DeletionResult;

import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AccountDeletionServiceTest {
    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private PasswordEncoder passwordEncoder;
    @Mock
    private ApplicationEventPublisher eventPublisher;

    private static final UUID ID = UUID.randomUUID();

    @InjectMocks
    private AccountDeletionService service;

    private static SekankoUser user() {
        return new SekankoUser().setId(ID).setLogin("johnny").setUsername("Johnny").setPassword("HASH")
                .setEmail("j@x.pl").setEmailVerified(true);
    }

    @Nested
    class DeleteAccount {

        @Test
        void deletesAndCarriesNotificationDataCapturedBeforeDeletion() {
            SekankoUser user = user();
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user));
            when(passwordEncoder.matches("secret", "HASH")).thenReturn(true);

            assertThat(service.deleteAccount("johnny", "secret", null)).isEqualTo(DeletionResult.DELETED);

            verify(userRepo).delete(user);
            verify(eventPublisher).publishEvent(new AccountDeletedEvent(ID, "johnny", "j@x.pl", "Johnny", null, null));
        }

        @Test
        void wrongPasswordDeletesNothing() {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user()));
            when(passwordEncoder.matches("bad", "HASH")).thenReturn(false);

            assertThat(service.deleteAccount("johnny", "bad", null)).isEqualTo(DeletionResult.WRONG_PASSWORD);

            verify(userRepo, never()).delete(any());
            verifyNoInteractions(eventPublisher);
        }

        @Test
        void accountWithoutPasswordNeedsConfirmationPhrase() {
            SekankoUser discordUser = new SekankoUser().setId(ID).setLogin("discord_1").setUsername("neo");
            when(userRepo.findByLogin("discord_1")).thenReturn(Optional.of(discordUser));

            assertThat(service.deleteAccount("discord_1", null, "nope")).isEqualTo(DeletionResult.WRONG_CONFIRMATION);
            assertThat(service.deleteAccount("discord_1", null, " USUŃ ")).isEqualTo(DeletionResult.DELETED);

            verify(eventPublisher).publishEvent(new AccountDeletedEvent(ID, "discord_1", null, "neo", null, null));
        }

        @Test
        void unknownAccountIsNotFound() {
            when(userRepo.findByLogin("ghost")).thenReturn(Optional.empty());

            assertThat(service.deleteAccount("ghost", "x", null)).isEqualTo(DeletionResult.NOT_FOUND);
        }
    }

    @Nested
    class Delete {

        @Test
        void deletesWithoutChecksAndRecordsTheAdministrator() {
            SekankoUser user = user();

            service.delete(user, "boss", "spam");

            verify(userRepo).delete(user);
            verify(eventPublisher).publishEvent(new AccountDeletedEvent(ID, "johnny", "j@x.pl", "Johnny", "boss", "spam"));
            verifyNoInteractions(passwordEncoder);
        }
    }
}

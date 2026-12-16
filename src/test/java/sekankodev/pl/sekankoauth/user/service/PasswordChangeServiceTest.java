package sekankodev.pl.sekankoauth.user.service;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;
import sekankodev.pl.sekankoauth.user.event.CredentialsChangedEvent;
import sekankodev.pl.sekankoauth.user.event.PasswordInvalidatedEvent;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.service.PasswordChangeService.PasswordChangeResult;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class PasswordChangeServiceTest {
    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private PasswordEncoder passwordEncoder;
    @Mock
    private ApplicationEventPublisher eventPublisher;

    @InjectMocks
    private PasswordChangeService service;

    private static SekankoUser user() {
        return new SekankoUser().setLogin("johnny").setUsername("Johnny").setPassword("OLD-HASH")
                .setEmail("j@x.pl").setEmailVerified(true);
    }

    @Nested
    class ChangePassword {

        @Test
        void changesPasswordAndPublishesEventWithNotificationData() {
            SekankoUser user = user();
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user));
            when(passwordEncoder.matches("old", "OLD-HASH")).thenReturn(true);
            when(passwordEncoder.encode("new")).thenReturn("NEW-HASH");

            assertThat(service.changePassword("johnny", "old", "new")).isEqualTo(PasswordChangeResult.CHANGED);

            assertThat(user.getPassword()).isEqualTo("NEW-HASH");
            verify(eventPublisher).publishEvent(new CredentialsChangedEvent("johnny", "j@x.pl", "Johnny", false));
        }

        @Test
        void wrongCurrentPasswordChangesNothing() {
            SekankoUser user = user();
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user));
            when(passwordEncoder.matches("bad", "OLD-HASH")).thenReturn(false);

            assertThat(service.changePassword("johnny", "bad", "new")).isEqualTo(PasswordChangeResult.WRONG_PASSWORD);

            assertThat(user.getPassword()).isEqualTo("OLD-HASH");
            verifyNoInteractions(eventPublisher);
        }

        @Test
        void accountWithoutPasswordIsNotSupported() {
            when(userRepo.findByLogin("discord_1")).thenReturn(Optional.of(new SekankoUser().setLogin("discord_1")));

            assertThat(service.changePassword("discord_1", "x", "new")).isEqualTo(PasswordChangeResult.NOT_SUPPORTED);

            verifyNoInteractions(eventPublisher);
        }
    }

    @Nested
    class InvalidatePassword {

        @Test
        void replacesPasswordWithEncodedRandomSecretAndPublishesEvent() {
            SekankoUser user = user();
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user));
            when(passwordEncoder.encode(anyString())).thenReturn("RANDOM-HASH");

            service.invalidatePassword("johnny", "root");

            assertThat(user.getPassword()).isEqualTo("RANDOM-HASH");
            verify(eventPublisher).publishEvent(new PasswordInvalidatedEvent("johnny", "root"));
        }

        @Test
        void encodesADifferentSecretEachTime() {
            when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user()));
            when(passwordEncoder.encode(anyString())).thenReturn("H");

            service.invalidatePassword("johnny", "root");
            service.invalidatePassword("johnny", "root");

            ArgumentCaptor<String> secrets = ArgumentCaptor.forClass(String.class);
            verify(passwordEncoder, times(2)).encode(secrets.capture());
            assertThat(secrets.getAllValues()).doesNotHaveDuplicates().allSatisfy(secret -> assertThat(secret).hasSizeGreaterThan(20));
        }

        @Test
        void leavesAccountWithoutLocalPasswordAlone() {
            when(userRepo.findByLogin("discord_1")).thenReturn(Optional.of(new SekankoUser().setLogin("discord_1")));

            service.invalidatePassword("discord_1", "root");

            verifyNoInteractions(passwordEncoder, eventPublisher);
        }

        @Test
        void ignoresUnknownAccount() {
            when(userRepo.findByLogin("ghost")).thenReturn(Optional.empty());

            service.invalidatePassword("ghost", "root");

            verifyNoInteractions(passwordEncoder, eventPublisher);
        }
    }
}

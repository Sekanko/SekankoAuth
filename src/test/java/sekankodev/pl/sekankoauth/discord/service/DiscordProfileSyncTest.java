package sekankodev.pl.sekankoauth.discord.service;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import sekankodev.pl.sekankoauth.discord.model.DiscordProfile;
import sekankodev.pl.sekankoauth.user.event.EmailChangedEvent;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class DiscordProfileSyncTest {
    private static final UUID ID = UUID.fromString("11111111-1111-1111-1111-111111111111");

    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private ApplicationEventPublisher eventPublisher;

    @InjectMocks
    private DiscordProfileSync sync;

    private static SekankoUser discordUser() {
        return new SekankoUser().setId(ID).setLogin("johnny").setUsername("Johnny");
    }

    private static DiscordProfile profile(String email) {
        return new DiscordProfile("123", "neo", "Neo", email, "avatarhash");
    }

    @Nested
    class Apply {

        @Test
        void copiesNicknameAndAvatarAlways() {
            SekankoUser user = discordUser();

            sync.apply(user, profile(null));

            assertThat(user.getNickname()).isEqualTo("Neo");
            assertThat(user.getDiscordAvatarHash()).isEqualTo("avatarhash");
            verifyNoInteractions(eventPublisher);
        }

        @Test
        void givesFirstEmailWithoutAnEvent() {
            SekankoUser user = discordUser();

            sync.apply(user, profile("neo@example.com"));

            assertThat(user.getEmail()).isEqualTo("neo@example.com");
            assertThat(user.isEmailVerified()).isTrue();
            verify(userRepo).releaseUnverifiedEmail("neo@example.com", ID);
            verifyNoInteractions(eventPublisher);
        }

        @Test
        void publishesEventWithOldVerifiedAddressWhenDiscordReplacesIt() {
            SekankoUser user = discordUser().setEmail("old@example.com").setEmailVerified(true);

            sync.apply(user, profile("neo@example.com"));

            assertThat(user.getEmail()).isEqualTo("neo@example.com");
            verify(eventPublisher).publishEvent(new EmailChangedEvent("johnny", "Neo", "old@example.com", "neo@example.com"));
        }

        @Test
        void publishesEventWithoutOldAddressWhenTheOldOneWasUnverified() {
            SekankoUser user = discordUser().setEmail("old@example.com").setEmailVerified(false);

            sync.apply(user, profile("neo@example.com"));

            verify(eventPublisher).publishEvent(new EmailChangedEvent("johnny", "Neo", null, "neo@example.com"));
        }

        @Test
        void confirmsTheSameUnverifiedAddressWithoutAnEvent() {
            SekankoUser user = discordUser().setEmail("neo@example.com").setEmailVerified(false);

            sync.apply(user, profile("neo@example.com"));

            assertThat(user.isEmailVerified()).isTrue();
            verify(eventPublisher, never()).publishEvent(any(Object.class));
        }

        @Test
        void keepsAddressVerifiedOnAnotherAccount() {
            SekankoUser user = discordUser();
            when(userRepo.existsByEmailAndEmailVerifiedTrueAndIdNot("neo@example.com", ID)).thenReturn(true);

            sync.apply(user, profile("neo@example.com"));

            assertThat(user.getEmail()).isNull();
            verifyNoInteractions(eventPublisher);
        }

        @Test
        void localAccountWithAddressKeepsIt() {
            SekankoUser user = discordUser().setPassword("hash").setEmail("old@example.com").setEmailVerified(true);

            sync.apply(user, profile("neo@example.com"));

            assertThat(user.getEmail()).isEqualTo("old@example.com");
            verifyNoInteractions(eventPublisher);
        }
    }
}

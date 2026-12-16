package sekankodev.pl.sekankoauth.security.passkey.repository;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.api.ImmutableCredentialRecord;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCose;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.management.MapPublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.MapUserCredentialRepository;
import sekankodev.pl.sekankoauth.security.passkey.event.PasskeyRegisteredEvent;
import sekankodev.pl.sekankoauth.security.passkey.event.PasskeyRemovedEvent;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.time.Instant;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

@ExtendWith(MockitoExtension.class)
class PasskeyCredentialRepositoryTest {
    private final MapUserCredentialRepository delegate = new MapUserCredentialRepository();
    private final MapPublicKeyCredentialUserEntityRepository userEntities = new MapPublicKeyCredentialUserEntityRepository();
    private final PublicKeyCredentialUserEntity johnny = ImmutablePublicKeyCredentialUserEntity.builder()
            .id(Bytes.random()).name("johnny").displayName("johnny").build();

    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private ApplicationEventPublisher eventPublisher;

    private PasskeyCredentialRepository repository;

    @BeforeEach
    void setUp() {
        userEntities.save(johnny);
        repository = new PasskeyCredentialRepository(delegate, userEntities, userRepo, eventPublisher);
        SekankoUser user = new SekankoUser().setLogin("johnny").setUsername("Johnny")
                .setEmail("j@x.pl").setEmailVerified(true);
        lenient().when(userRepo.findByLogin("johnny")).thenReturn(Optional.of(user));
    }

    private CredentialRecord credential(Bytes owner, long signatureCount) {
        return credential(owner, signatureCount, "Telefon");
    }

    private CredentialRecord credential(Bytes owner, long signatureCount, String label) {
        return ImmutableCredentialRecord.builder()
                .credentialId(new Bytes(new byte[]{7, 7, 7}))
                .userEntityUserId(owner)
                .publicKey(new ImmutablePublicKeyCose(new byte[]{1, 2, 3}))
                .signatureCount(signatureCount)
                .label(label)
                .created(Instant.parse("2026-01-01T10:00:00Z"))
                .build();
    }

    @Nested
    class Save {

        @Test
        void publishesNewPasskey() {
            repository.save(credential(johnny.getId(), 0));

            assertThat(delegate.findByCredentialId(new Bytes(new byte[]{7, 7, 7}))).isNotNull();
            verify(eventPublisher).publishEvent(new PasskeyRegisteredEvent("johnny", "Telefon", "j@x.pl", "Johnny"));
        }

        @Test
        void publishesNothingWhenUpdatingAfterUse() {
            delegate.save(credential(johnny.getId(), 0));

            repository.save(credential(johnny.getId(), 5));

            assertThat(delegate.findByCredentialId(new Bytes(new byte[]{7, 7, 7})).getSignatureCount()).isEqualTo(5);
            verifyNoInteractions(eventPublisher);
        }

        @Test
        void storesTrimmedLabelOfNewPasskey() {
            repository.save(credential(johnny.getId(), 0, "  Klucz USB  "));

            assertThat(delegate.findByCredentialId(new Bytes(new byte[]{7, 7, 7})).getLabel()).isEqualTo("Klucz USB");
            verify(eventPublisher).publishEvent(new PasskeyRegisteredEvent("johnny", "Klucz USB", "j@x.pl", "Johnny"));
        }

        @ParameterizedTest
        @ValueSource(strings = {"", "   ", "Telefon\nSubject: x", "Tab\tlabel", "Null\u0000", "C1\u0085"})
        void rejectsBlankLabelOrLabelWithControlCharacters(String label) {
            assertThatThrownBy(() -> repository.save(credential(johnny.getId(), 0, label)))
                    .isInstanceOf(PasskeyCredentialRepository.InvalidPasskeyLabelException.class);

            assertThat(delegate.findByCredentialId(new Bytes(new byte[]{7, 7, 7}))).isNull();
            verifyNoInteractions(eventPublisher);
        }

        @Test
        void acceptsLabelOfMaxLengthButNotLonger() {
            String max = "x".repeat(PasskeyCredentialRepository.MAX_LABEL_LENGTH);

            assertThatThrownBy(() -> repository.save(credential(johnny.getId(), 0, max + "x")))
                    .isInstanceOf(PasskeyCredentialRepository.InvalidPasskeyLabelException.class);
            repository.save(credential(johnny.getId(), 0, max));

            assertThat(delegate.findByCredentialId(new Bytes(new byte[]{7, 7, 7})).getLabel()).isEqualTo(max);
        }

        @Test
        void doesNotCheckLabelOfExistingPasskey() {
            // stored before the check existed; the counter update after a passkey check must still work
            delegate.save(credential(johnny.getId(), 0, ""));

            repository.save(credential(johnny.getId(), 5, ""));

            assertThat(delegate.findByCredentialId(new Bytes(new byte[]{7, 7, 7})).getSignatureCount()).isEqualTo(5);
        }

        @Test
        void publishesNothingWithoutUserEntity() {
            repository.save(credential(Bytes.random(), 0));

            verify(eventPublisher, never()).publishEvent(any(Object.class));
        }
    }

    @Nested
    class Delete {

        @Test
        void publishesRemovedPasskey() {
            delegate.save(credential(johnny.getId(), 0));

            repository.delete(new Bytes(new byte[]{7, 7, 7}));

            assertThat(delegate.findByCredentialId(new Bytes(new byte[]{7, 7, 7}))).isNull();
            verify(eventPublisher).publishEvent(new PasskeyRemovedEvent("johnny", "Telefon", "j@x.pl", "Johnny"));
        }

        @Test
        void publishesNothingForUnknownPasskey() {
            repository.delete(new Bytes(new byte[]{7, 7, 7}));

            verifyNoInteractions(eventPublisher);
        }
    }

    @Nested
    class FindByCredentialId {

        @Test
        void delegates() {
            CredentialRecord saved = credential(johnny.getId(), 0);
            delegate.save(saved);

            assertThat(repository.findByCredentialId(saved.getCredentialId())).isSameAs(saved);
        }
    }

    @Nested
    class FindByUserId {

        @Test
        void delegates() {
            CredentialRecord saved = credential(johnny.getId(), 0);
            delegate.save(saved);

            assertThat(repository.findByUserId(johnny.getId())).containsExactly(saved);
        }
    }
}

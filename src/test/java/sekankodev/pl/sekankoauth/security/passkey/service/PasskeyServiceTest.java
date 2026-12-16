package sekankodev.pl.sekankoauth.security.passkey.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutableCredentialRecord;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCose;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.management.MapPublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.MapUserCredentialRepository;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * On Spring's in-memory repositories, which behave like the JDBC ones (except the database cascade of
 * {@link PasskeyService#deleteAll}).
 */
class PasskeyServiceTest {
    private static final Instant OLDER = Instant.parse("2026-01-01T10:00:00Z");
    private static final Instant NEWER = Instant.parse("2026-02-01T10:00:00Z");

    private final MapPublicKeyCredentialUserEntityRepository userEntities = new MapPublicKeyCredentialUserEntityRepository();
    private final MapUserCredentialRepository credentials = new MapUserCredentialRepository();
    private final PasskeyService service = new PasskeyService(userEntities, credentials);

    private PublicKeyCredentialUserEntity johnny;
    private PublicKeyCredentialUserEntity other;

    @BeforeEach
    void setUp() {
        johnny = entity("johnny");
        other = entity("other");
    }

    private PublicKeyCredentialUserEntity entity(String login) {
        PublicKeyCredentialUserEntity entity = ImmutablePublicKeyCredentialUserEntity.builder()
                .id(Bytes.random()).name(login).displayName(login).build();
        userEntities.save(entity);
        return entity;
    }

    private Bytes credential(PublicKeyCredentialUserEntity owner, String label, Instant created) {
        Bytes id = Bytes.random();
        credentials.save(ImmutableCredentialRecord.builder()
                .credentialId(id)
                .userEntityUserId(owner.getId())
                .publicKey(new ImmutablePublicKeyCose(new byte[]{1, 2, 3}))
                .label(label)
                .created(created)
                .lastUsed(created)
                .build());
        return id;
    }

    @Nested
    class ListPasskeys {

        @Test
        void listsOwnPasskeysOldestFirst() {
            Bytes newer = credential(johnny, "Laptop", NEWER);
            Bytes older = credential(johnny, "Telefon", OLDER);
            credential(other, "Cudzy", OLDER);

            assertThat(service.list("johnny")).containsExactly(
                    new PasskeyService.Passkey(older.toBase64UrlString(), "Telefon", OLDER, OLDER),
                    new PasskeyService.Passkey(newer.toBase64UrlString(), "Laptop", NEWER, NEWER));
        }

        @Test
        void isEmptyForAccountWithoutUserEntity() {
            assertThat(service.list("ghost")).isEmpty();
        }
    }

    @Nested
    class HasPasskeys {

        @Test
        void isTrueWithACredential() {
            credential(johnny, "Telefon", OLDER);

            assertThat(service.hasPasskeys("johnny")).isTrue();
        }

        @Test
        void isFalseForUserEntityWithoutCredentials() {
            // the entity is created already when the registration options are requested
            assertThat(service.hasPasskeys("johnny")).isFalse();
        }

        @Test
        void isFalseWithoutUserEntity() {
            assertThat(service.hasPasskeys("ghost")).isFalse();
        }
    }

    @Nested
    class Delete {

        @Test
        void deletesOwnPasskey() {
            Bytes id = credential(johnny, "Telefon", OLDER);

            assertThat(service.delete("johnny", id.toBase64UrlString())).isTrue();

            assertThat(credentials.findByCredentialId(id)).isNull();
        }

        @Test
        void neverDeletesPasskeyOfAnotherAccount() {
            Bytes foreign = credential(other, "Cudzy", OLDER);

            assertThat(service.delete("johnny", foreign.toBase64UrlString())).isFalse();

            assertThat(credentials.findByCredentialId(foreign)).isNotNull();
        }

        @Test
        void isFalseForUnknownPasskey() {
            assertThat(service.delete("johnny", Bytes.random().toBase64UrlString())).isFalse();
        }

        @Test
        void isFalseForAccountWithoutUserEntity() {
            Bytes id = credential(johnny, "Telefon", OLDER);

            assertThat(service.delete("ghost", id.toBase64UrlString())).isFalse();
        }

        @Test
        void isFalseForMalformedId() {
            assertThat(service.delete("johnny", "not base64url!")).isFalse();
        }
    }

    @Nested
    class DeleteAll {

        @Test
        void deletesUserEntityOfTheAccountOnly() {
            credential(johnny, "Telefon", OLDER);

            service.deleteAll("johnny");

            assertThat(userEntities.findByUsername("johnny")).isNull();
            assertThat(service.hasPasskeys("johnny")).isFalse();
            assertThat(userEntities.findByUsername("other")).isNotNull();
        }

        @Test
        void doesNothingWithoutUserEntity() {
            service.deleteAll("ghost");

            assertThat(userEntities.findByUsername("johnny")).isNotNull();
        }
    }
}

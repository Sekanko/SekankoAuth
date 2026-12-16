package sekankodev.pl.sekankoauth.security.passkey.repository;

import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.Nullable;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.api.ImmutableCredentialRecord;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import sekankodev.pl.sekankoauth.security.passkey.event.PasskeyRegisteredEvent;
import sekankodev.pl.sekankoauth.security.passkey.event.PasskeyRemovedEvent;
import sekankodev.pl.sekankoauth.security.passkey.filter.PasskeyRegistrationGuardFilter;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.util.List;
import java.util.regex.Pattern;

/**
 * The credential store of Spring Security (JDBC) that also tells the rest of the application about added and removed
 * passkeys ({@link PasskeyRegisteredEvent}, {@link PasskeyRemovedEvent}: security log, e-mail to the owner).
 * Registration and Spring's delete endpoint run in Spring's filters, which have no other hook. Saving an existing
 * credential (signature counter and last use, after every passkey check) publishes nothing.
 * <p>
 * The label of a new passkey comes straight from the browser, so it is checked here, before anything is stored:
 * trimmed, 1 to {@value #MAX_LABEL_LENGTH} characters, no control characters (it goes into e-mails and the security
 * log). A wrong one is an {@link InvalidPasskeyLabelException} (400, see {@link PasskeyRegistrationGuardFilter}).
 */
@RequiredArgsConstructor
public class PasskeyCredentialRepository implements UserCredentialRepository {
    static final int MAX_LABEL_LENGTH = 100;
    private static final Pattern CONTROL_CHARACTERS = Pattern.compile("\\p{Cc}");

    private final UserCredentialRepository delegate;
    private final PublicKeyCredentialUserEntityRepository userEntities;
    private final SekankoUserRepository userRepo;
    private final ApplicationEventPublisher eventPublisher;

    @Override
    public void save(CredentialRecord credentialRecord) {
        boolean added = delegate.findByCredentialId(credentialRecord.getCredentialId()) == null;
        CredentialRecord saved = added ? withValidLabel(credentialRecord) : credentialRecord;
        delegate.save(saved);
        if (added) {
            publish(saved, PasskeyRegisteredEvent::new);
        }
    }

    private static CredentialRecord withValidLabel(CredentialRecord credentialRecord) {
        String label = credentialRecord.getLabel() == null ? "" : credentialRecord.getLabel().strip();
        if (label.isEmpty() || label.length() > MAX_LABEL_LENGTH || CONTROL_CHARACTERS.matcher(label).find()) {
            throw new InvalidPasskeyLabelException();
        }
        return ImmutableCredentialRecord.fromCredentialRecord(credentialRecord).label(label).build();
    }

    @Override
    public void delete(Bytes credentialId) {
        CredentialRecord removed = delegate.findByCredentialId(credentialId);
        delegate.delete(credentialId);
        if (removed != null) {
            publish(removed, PasskeyRemovedEvent::new);
        }
    }

    @Override
    public @Nullable CredentialRecord findByCredentialId(Bytes credentialId) {
        return delegate.findByCredentialId(credentialId);
    }

    @Override
    public List<CredentialRecord> findByUserId(Bytes userId) {
        return delegate.findByUserId(userId);
    }

    private void publish(CredentialRecord credentialRecord, EventFactory eventFactory) {
        PublicKeyCredentialUserEntity owner = userEntities.findById(credentialRecord.getUserEntityUserId());
        if (owner == null) {
            return;
        }
        userRepo.findByLogin(owner.getName()).ifPresent(user -> eventPublisher.publishEvent(eventFactory.create(
                user.getLogin(), credentialRecord.getLabel(), user.verifiedEmail(), user.getDisplayName())));
    }

    /**
     * The label of a new passkey is empty, too long or has control characters; nothing was stored.
     */
    public static class InvalidPasskeyLabelException extends IllegalArgumentException {
        public InvalidPasskeyLabelException() {
            super("Invalid passkey label");
        }
    }

    @FunctionalInterface
    private interface EventFactory {
        Object create(String login, String label, String email, String displayName);
    }
}

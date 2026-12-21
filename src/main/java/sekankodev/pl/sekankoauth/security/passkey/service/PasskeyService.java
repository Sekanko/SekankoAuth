package sekankodev.pl.sekankoauth.security.passkey.service;

import lombok.RequiredArgsConstructor;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Comparator;
import java.util.List;

/**
 * The passkeys of one account, found by its login (the name of its WebAuthn user entity). Registering goes through
 * Spring Security's endpoints ({@code /webauthn/register/**}).
 */
@Service
@RequiredArgsConstructor
public class PasskeyService {
    private final PublicKeyCredentialUserEntityRepository userEntities;
    private final UserCredentialRepository credentials;

    /**
     * @param id the credential id, base64url
     */
    public record Passkey(String id, String label, Instant created, Instant lastUsed) {
    }

    /**
     * Oldest first.
     */
    public List<Passkey> list(String login) {
        return records(login).stream()
                .map(passkey -> new Passkey(passkey.getCredentialId().toBase64UrlString(), passkey.getLabel(),
                        passkey.getCreated(), passkey.getLastUsed()))
                .sorted(Comparator.comparing(Passkey::created, Comparator.nullsLast(Comparator.naturalOrder())))
                .toList();
    }

    public boolean hasPasskeys(String login) {
        return !records(login).isEmpty();
    }

    /**
     * @param credentialId base64url, as in {@link Passkey#id()}
     * @return {@code false} when the account has no such passkey (also when it belongs to another account)
     */
    public boolean delete(String login, String credentialId) {
        PublicKeyCredentialUserEntity owner = userEntities.findByUsername(login);
        Bytes id = parse(credentialId);
        if (owner == null || id == null) {
            return false;
        }
        CredentialRecord credential = credentials.findByCredentialId(id);
        if (credential == null || !owner.getId().equals(credential.getUserEntityUserId())) {
            return false;
        }
        credentials.delete(id);
        return true;
    }

    /**
     * Removes the WebAuthn user entity of the account; its credentials go with it (database cascade), without
     * {@link sekankodev.pl.sekankoauth.security.passkey.event.PasskeyRemovedEvent}s.
     */
    public void deleteAll(String login) {
        PublicKeyCredentialUserEntity owner = userEntities.findByUsername(login);
        if (owner != null) {
            userEntities.delete(owner.getId());
        }
    }

    private List<CredentialRecord> records(String login) {
        PublicKeyCredentialUserEntity owner = userEntities.findByUsername(login);
        return owner == null ? List.of() : credentials.findByUserId(owner.getId());
    }

    private static Bytes parse(String credentialId) {
        try {
            return Bytes.fromBase64(credentialId);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}

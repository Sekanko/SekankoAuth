package sekankodev.pl.sekankoauth.passwordreset;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.common.util.SecureTokens;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.event.CredentialsChangedEvent;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/**
 * Database part of the password reset. Each method runs in its own transaction, so e-mails are sent
 * by {@link PasswordResetService} outside of any transaction.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class PasswordResetTokenService {
    public enum ResetStatus { RESET, INVALID, EXPIRED }

    /**
     * @param rawToken the token for the link; never stored, only its hash is
     */
    public record IssuedResetToken(UUID tokenId, UUID userId, String rawToken, String email, String displayName,
                                   Instant expiresAt) {
    }

    /**
     * @param login the login of the account whose password was changed, {@code null} unless {@code RESET}
     */
    public record ResetResult(ResetStatus status, String login) {
        static ResetResult of(ResetStatus status) {
            return new ResetResult(status, null);
        }
    }

    private final PasswordResetTokenRepository tokenRepo;
    private final SekankoUserRepository userRepo;
    private final PasswordEncoder passwordEncoder;
    private final ApplicationEventPublisher eventPublisher;

    @Value("${sekanko.password-reset.token-ttl}")
    private Duration tokenTtl;

    @Value("${sekanko.password-reset.request-cooldown}")
    private Duration requestCooldown;

    /**
     * Issues a token only for an account that owns the address (verified) and has a password of its own
     * (not a Discord account), and not more often than the cooldown. Returns empty in every other case;
     * the caller must not reveal which one it was.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public Optional<IssuedResetToken> issue(String email) {
        SekankoUser owner = userRepo.findByEmailAndEmailVerifiedTrue(email).orElse(null);
        if (owner == null || !owner.hasLocalPassword() || !owner.isEnabled()) {
            return Optional.empty();
        }
        // locked, so two parallel requests cannot both pass the cooldown check
        SekankoUser user = userRepo.findByIdForUpdate(owner.getId()).orElse(null);
        if (user == null) {
            return Optional.empty();
        }

        Instant now = Instant.now();
        boolean tooSoon = tokenRepo.findFirstByUser_IdOrderByCreatedAtDesc(user.getId())
                .map(last -> last.getCreatedAt().plus(requestCooldown).isAfter(now))
                .orElse(false);
        if (tooSoon) {
            return Optional.empty();
        }

        tokenRepo.deleteAllByUserId(user.getId());
        String rawToken = SecureTokens.newToken();
        PasswordResetToken token = tokenRepo.save(new PasswordResetToken()
                .setUser(user)
                .setTokenHash(SecureTokens.sha256Hex(rawToken))
                .setCreatedAt(now)
                .setExpiresAt(now.plus(tokenTtl)));
        return Optional.of(new IssuedResetToken(
                token.getId(), user.getId(), rawToken, user.getEmail(), user.getDisplayName(), token.getExpiresAt()));
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void revoke(UUID tokenId) {
        tokenRepo.deleteById(tokenId);
    }

    /**
     * Expired tokens can no longer be used; they are only removed here, or when the user gets a new one.
     */
    @Scheduled(cron = "${sekanko.cleanup.cron}")
    @Transactional
    public void deleteExpired() {
        int deleted = tokenRepo.deleteExpired(Instant.now());
        if (deleted > 0) {
            log.info("Removed {} expired password reset tokens", deleted);
        }
    }

    /**
     * Whether the link can still be used, to show the form or an error right away (the token is not consumed).
     */
    @Transactional(readOnly = true)
    public ResetStatus check(String rawToken) {
        return tokenRepo.findByTokenHash(SecureTokens.sha256Hex(rawToken))
                .map(token -> token.getExpiresAt().isBefore(Instant.now()) ? ResetStatus.EXPIRED : ResetStatus.RESET)
                .orElse(ResetStatus.INVALID);
    }

    /**
     * Sets the new password. The token is single-use: on success all the user's reset tokens are deleted,
     * an expired token is deleted as well.
     */
    @Transactional
    public ResetResult resetPassword(String rawToken, String newPassword) {
        PasswordResetToken token = tokenRepo.findByTokenHash(SecureTokens.sha256Hex(rawToken)).orElse(null);
        if (token == null) {
            return ResetResult.of(ResetStatus.INVALID);
        }
        if (token.getExpiresAt().isBefore(Instant.now())) {
            tokenRepo.delete(token);
            return ResetResult.of(ResetStatus.EXPIRED);
        }

        SekankoUser user = token.getUser();
        user.setPassword(passwordEncoder.encode(newPassword));
        // someone who knew the old password must not stay logged in
        eventPublisher.publishEvent(new CredentialsChangedEvent(user.getLogin(), user.verifiedEmail(), user.getDisplayName(), true));
        // after the password change, which deleteAllByUserId flushes before clearing the persistence context
        tokenRepo.deleteAllByUserId(user.getId());
        return new ResetResult(ResetStatus.RESET, user.getLogin());
    }
}

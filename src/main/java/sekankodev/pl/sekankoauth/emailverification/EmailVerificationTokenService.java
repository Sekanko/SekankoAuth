package sekankodev.pl.sekankoauth.emailverification;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.common.util.SecureTokens;
import sekankodev.pl.sekankoauth.user.SekankoUser;
import sekankodev.pl.sekankoauth.user.SekankoUserRepository;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

/**
 * Database part of e-mail verification. Each method runs in its own transaction, so e-mails are sent
 * by {@link EmailVerificationService} outside of any transaction (also after the registration commit).
 */
@Service
@RequiredArgsConstructor
public class EmailVerificationTokenService {
    public enum IssueStatus { ISSUED, NOT_NEEDED, TOO_SOON }

    public enum VerifyStatus { VERIFIED, INVALID, EXPIRED }

    /**
     * @param rawToken the token for the link; never stored, only its hash is
     */
    public record IssuedToken(UUID tokenId, String rawToken, String email, String displayName, Instant expiresAt) {
    }

    public record IssueResult(IssueStatus status, IssuedToken token) {
        static IssueResult of(IssueStatus status) {
            return new IssueResult(status, null);
        }
    }

    private final EmailVerificationTokenRepository tokenRepo;
    private final SekankoUserRepository userRepo;

    @Value("${sekanko.mail.verification.token-ttl}")
    private Duration tokenTtl;

    @Value("${sekanko.mail.verification.resend-cooldown}")
    private Duration resendCooldown;

    /**
     * Replaces the user's previous token with a new one, unless the e-mail does not need verification
     * or the previous token is younger than the resend cooldown. The user row is locked, so two parallel
     * requests cannot both pass the cooldown check.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public IssueResult issue(UUID userId) {
        SekankoUser user = userRepo.findByIdForUpdate(userId).orElse(null);
        if (user == null || user.getEmail() == null || user.isEmailVerified()) {
            return IssueResult.of(IssueStatus.NOT_NEEDED);
        }

        Instant now = Instant.now();
        boolean tooSoon = tokenRepo.findFirstByUser_IdOrderByCreatedAtDesc(userId)
                .map(last -> last.getCreatedAt().plus(resendCooldown).isAfter(now))
                .orElse(false);
        if (tooSoon) {
            return IssueResult.of(IssueStatus.TOO_SOON);
        }

        tokenRepo.deleteAllByUserId(userId);
        String rawToken = SecureTokens.newToken();
        EmailVerificationToken token = tokenRepo.save(new EmailVerificationToken()
                .setUser(user)
                .setTokenHash(SecureTokens.sha256Hex(rawToken))
                .setEmail(user.getEmail())
                .setCreatedAt(now)
                .setExpiresAt(now.plus(tokenTtl)));

        return new IssueResult(IssueStatus.ISSUED, new IssuedToken(
                token.getId(), rawToken, user.getEmail(), user.getDisplayName(), token.getExpiresAt()));
    }

    /**
     * Removes a token whose e-mail could not be sent, so it does not block an immediate retry.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void revoke(UUID tokenId) {
        tokenRepo.deleteById(tokenId);
    }

    /**
     * Confirms the e-mail address. The token is single-use: on success all the user's tokens are deleted,
     * an expired token is deleted as well.
     */
    @Transactional
    public VerifyStatus verify(String rawToken) {
        EmailVerificationToken token = tokenRepo.findByTokenHash(SecureTokens.sha256Hex(rawToken)).orElse(null);
        if (token == null) {
            return VerifyStatus.INVALID;
        }

        SekankoUser user = token.getUser();
        if (token.getExpiresAt().isBefore(Instant.now())) {
            tokenRepo.delete(token);
            return VerifyStatus.EXPIRED;
        }
        if (!token.getEmail().equals(user.getEmail())) {
            tokenRepo.delete(token);
            return VerifyStatus.INVALID;
        }

        user.setEmailVerified(true);
        tokenRepo.deleteAllByUserId(user.getId());
        return VerifyStatus.VERIFIED;
    }
}

package sekankodev.pl.sekankoauth.emailverification;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.common.util.EmailNormalizer;
import sekankodev.pl.sekankoauth.common.util.SecureTokens;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.event.EmailChangeRequestedEvent;
import sekankodev.pl.sekankoauth.user.event.EmailChangedEvent;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

/**
 * Database part of e-mail verification. Each method runs in its own transaction, so e-mails are sent
 * by {@link EmailVerificationService} outside of any transaction (also after the registration commit).
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class EmailVerificationTokenService {
    public enum IssueStatus { ISSUED, NOT_NEEDED, TOO_SOON, SAME_AS_CURRENT, EMAIL_IN_USE }

    /**
     * {@code EMAIL_TAKEN}: someone else confirmed the address first.
     */
    public enum VerifyStatus { VERIFIED, INVALID, EXPIRED, EMAIL_TAKEN }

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
    private final ApplicationEventPublisher eventPublisher;

    @Value("${sekanko.mail.verification.token-ttl}")
    private Duration tokenTtl;

    @Value("${sekanko.mail.verification.resend-cooldown}")
    private Duration resendCooldown;

    /**
     * Replaces the user's previous token with a new one for the address that needs confirming: the pending new
     * address if there is one, otherwise the current unverified address. Nothing is issued when there is nothing
     * to confirm or the previous token is younger than the resend cooldown. The user row is locked, so two parallel
     * requests cannot both pass the cooldown check.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public IssueResult issue(UUID userId) {
        SekankoUser user = userRepo.findByIdForUpdate(userId).orElse(null);
        if (user == null) {
            return IssueResult.of(IssueStatus.NOT_NEEDED);
        }
        String address = addressToConfirm(user);
        if (address == null) {
            return IssueResult.of(IssueStatus.NOT_NEEDED);
        }

        Instant now = Instant.now();
        if (isTooSoon(userId, now)) {
            return IssueResult.of(IssueStatus.TOO_SOON);
        }
        return new IssueResult(IssueStatus.ISSUED, newToken(user, address, now));
    }

    /**
     * Stores {@code newEmail} as the pending address and issues a token for it. The current address stays
     * in use until the new one is confirmed, so a typo cannot cut the user off their account.
     * Shares the resend cooldown with {@link #issue}: otherwise it could be used to send e-mails to any address.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public IssueResult issueForEmailChange(UUID userId, String newEmail) {
        SekankoUser user = userRepo.findByIdForUpdate(userId).orElse(null);
        String email = EmailNormalizer.normalize(newEmail);
        if (user == null || email == null) {
            return IssueResult.of(IssueStatus.NOT_NEEDED);
        }
        if (email.equals(user.getEmail())) {
            // changing back to the current address cancels a pending change
            if (user.getPendingEmail() != null) {
                user.setPendingEmail(null);
                tokenRepo.deleteAllByUserId(userId);
            }
            return IssueResult.of(IssueStatus.SAME_AS_CURRENT);
        }
        if (userRepo.existsByEmailAndEmailVerifiedTrue(email)) {
            return IssueResult.of(IssueStatus.EMAIL_IN_USE);
        }

        Instant now = Instant.now();
        if (isTooSoon(userId, now)) {
            return IssueResult.of(IssueStatus.TOO_SOON);
        }
        user.setPendingEmail(email);
        eventPublisher.publishEvent(new EmailChangeRequestedEvent(user.getLogin(), email));
        return new IssueResult(IssueStatus.ISSUED, newToken(user, email, now));
    }

    /**
     * @return {@code true} if there was a pending change to cancel
     */
    @Transactional
    public boolean cancelEmailChange(UUID userId) {
        SekankoUser user = userRepo.findByIdForUpdate(userId).orElse(null);
        if (user == null || user.getPendingEmail() == null) {
            return false;
        }
        user.setPendingEmail(null);
        tokenRepo.deleteAllByUserId(userId);
        return true;
    }

    private static String addressToConfirm(SekankoUser user) {
        if (user.getPendingEmail() != null) {
            return user.getPendingEmail();
        }
        return user.getEmail() != null && !user.isEmailVerified() ? user.getEmail() : null;
    }

    private boolean isTooSoon(UUID userId, Instant now) {
        return tokenRepo.findFirstByUser_IdOrderByCreatedAtDesc(userId)
                .map(last -> last.getCreatedAt().plus(resendCooldown).isAfter(now))
                .orElse(false);
    }

    private IssuedToken newToken(SekankoUser user, String address, Instant now) {
        tokenRepo.deleteAllByUserId(user.getId());
        String rawToken = SecureTokens.newToken();
        EmailVerificationToken token = tokenRepo.save(new EmailVerificationToken()
                .setUser(user)
                .setTokenHash(SecureTokens.sha256Hex(rawToken))
                .setEmail(address)
                .setCreatedAt(now)
                .setExpiresAt(now.plus(tokenTtl)));
        return new IssuedToken(token.getId(), rawToken, address, user.getDisplayName(), token.getExpiresAt());
    }

    /**
     * Removes a token whose e-mail could not be sent, so it does not block an immediate retry.
     */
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
            log.info("Removed {} expired e-mail verification tokens", deleted);
        }
    }

    /**
     * Confirms the address the token was issued for: the current address, or the pending one (which then replaces
     * the current address). The token is single-use: on success all the user's tokens are deleted, an expired token
     * is deleted as well. The confirmed address is removed from other accounts where it was not verified.
     * <p>
     * Two users confirming the same address at the same time: the second one fails on the unique index of verified
     * addresses at commit ({@code DataIntegrityViolationException}, handled by the caller).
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
        String address = token.getEmail();
        boolean pendingChange = address.equals(user.getPendingEmail());
        if (!pendingChange && !address.equals(user.getEmail())) {
            tokenRepo.delete(token);
            return VerifyStatus.INVALID;
        }
        // user changes must come before deleteAllByUserId, which flushes and clears the persistence context
        if (userRepo.existsByEmailAndEmailVerifiedTrueAndIdNot(address, user.getId())) {
            if (pendingChange) {
                user.setPendingEmail(null);
            } else {
                // the address belongs to someone else now, there is nothing left to confirm
                user.setEmail(null);
            }
            tokenRepo.deleteAllByUserId(user.getId());
            return VerifyStatus.EMAIL_TAKEN;
        }

        if (pendingChange) {
            // the owner is warned at the old address, but only if it was confirmed (an unconfirmed one may be a typo)
            String oldVerifiedEmail = user.verifiedEmail();
            user.setEmail(address).setPendingEmail(null);
            eventPublisher.publishEvent(new EmailChangedEvent(user.getLogin(), user.getDisplayName(), oldVerifiedEmail, address));
        }
        user.setEmailVerified(true);
        tokenRepo.deleteAllByUserId(user.getId());
        userRepo.releaseUnverifiedEmail(address, user.getId());
        return VerifyStatus.VERIFIED;
    }
}

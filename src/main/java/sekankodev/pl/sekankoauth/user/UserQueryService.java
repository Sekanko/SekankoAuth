package sekankodev.pl.sekankoauth.user;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.user.dto.AccountSummary;
import sekankodev.pl.sekankoauth.user.dto.UserTokenClaims;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * Read-only views of a user, looked up by login (the principal name).
 */
@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class UserQueryService {
    private final SekankoUserRepository userRepo;

    /**
     * How long a new account may use client applications before confirming its e-mail address.
     */
    @Value("${sekanko.mail.verification.grace-period}")
    private Duration verificationGracePeriod;

    /**
     * Data for access token claims, loaded in a single query (roles via entity graph).
     */
    public Optional<UserTokenClaims> findTokenClaims(String login) {
        Instant now = Instant.now();
        return userRepo.findByLogin(login)
                .map(user -> new UserTokenClaims(
                        user.getId(),
                        user.getLogin(),
                        UserAuthorities.roleNames(user),
                        user.isEnabled(),
                        user.isEmailVerificationOverdue(verificationGracePeriod, now)
                ));
    }

    /**
     * Unknown users are not overdue (the caller decides what to do with them).
     */
    public boolean isEmailVerificationOverdue(String login) {
        Instant now = Instant.now();
        return userRepo.findByLogin(login)
                .map(user -> user.isEmailVerificationOverdue(verificationGracePeriod, now))
                .orElse(false);
    }

    public AccountSummary getAccountSummary(String login) {
        Instant now = Instant.now();
        return userRepo.findByLogin(login)
                .map(user -> new AccountSummary(
                        user.getDisplayName(),
                        user.getEmail() != null && !user.isEmailVerified() ? user.getEmail() : null,
                        user.emailVerificationDeadline(verificationGracePeriod),
                        user.isEmailVerificationOverdue(verificationGracePeriod, now),
                        user.getEmail(),
                        user.getPendingEmail(),
                        user.hasLocalPassword(),
                        user.isDiscordLinked()
                ))
                .orElseGet(() -> AccountSummary.unknown(login));
    }
}

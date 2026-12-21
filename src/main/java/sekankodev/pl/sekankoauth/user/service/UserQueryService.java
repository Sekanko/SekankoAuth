package sekankodev.pl.sekankoauth.user.service;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.common.RetentionProperties;
import sekankodev.pl.sekankoauth.user.dto.AccountSummary;
import sekankodev.pl.sekankoauth.user.dto.UserTokenClaims;
import sekankodev.pl.sekankoauth.user.model.UserAuthorities;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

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

    private final RetentionProperties retention;

    @Value("${sekanko.terms.version}")
    private String termsVersion;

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
                        user.isEmailVerificationOverdue(retention.verificationGracePeriod(), now)
                ));
    }

    /**
     * Unknown users are not overdue (the caller decides what to do with them).
     */
    public boolean isEmailVerificationOverdue(String login) {
        Instant now = Instant.now();
        return userRepo.findByLogin(login)
                .map(user -> user.isEmailVerificationOverdue(retention.verificationGracePeriod(), now))
                .orElse(false);
    }

    /**
     * True when the user has not accepted the current terms version (also for accounts that never recorded an
     * acceptance). Unknown users are not asked: the caller decides what to do with them.
     */
    public boolean isTermsAcceptanceRequired(String login) {
        return userRepo.findByLogin(login)
                .map(user -> !termsVersion.equals(user.getTermsVersion()))
                .orElse(false);
    }

    public AccountSummary getAccountSummary(String login) {
        Instant now = Instant.now();
        return userRepo.findByLogin(login)
                .map(user -> new AccountSummary(
                        user.getDisplayName(),
                        user.getEmail() != null && !user.isEmailVerified() ? user.getEmail() : null,
                        user.emailVerificationDeadline(retention.verificationGracePeriod()),
                        user.isEmailVerificationOverdue(retention.verificationGracePeriod(), now),
                        user.getEmail(),
                        user.getPendingEmail(),
                        user.hasLocalPassword(),
                        user.isDiscordLinked()
                ))
                .orElseGet(() -> AccountSummary.unknown(login));
    }
}

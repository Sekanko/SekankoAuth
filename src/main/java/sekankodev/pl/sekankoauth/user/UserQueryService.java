package sekankodev.pl.sekankoauth.user;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.user.dto.AccountSummary;
import sekankodev.pl.sekankoauth.user.dto.UserTokenClaims;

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
     * Data for access token claims, loaded in a single query (roles via entity graph).
     */
    public Optional<UserTokenClaims> findTokenClaims(String login) {
        return userRepo.findByLogin(login)
                .map(user -> new UserTokenClaims(
                        user.getId(), user.getLogin(), UserAuthorities.roleNames(user), user.isEnabled()));
    }

    public AccountSummary getAccountSummary(String login) {
        return userRepo.findByLogin(login)
                .map(user -> new AccountSummary(
                        user.getDisplayName(),
                        user.getEmail() != null && !user.isEmailVerified() ? user.getEmail() : null
                ))
                .orElseGet(() -> new AccountSummary(login, null));
    }
}

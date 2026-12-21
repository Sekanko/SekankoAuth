package sekankodev.pl.sekankoauth.audit.listener;

import lombok.RequiredArgsConstructor;
import org.apache.commons.lang3.StringUtils;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2LoginAuthenticationToken;
import org.springframework.stereotype.Component;
import sekankodev.pl.sekankoauth.audit.model.SecurityEventType;
import sekankodev.pl.sekankoauth.audit.service.SecurityEventService;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

/**
 * Logs interactive logins. Spring Security publishes a success event for every authentication that passes through
 * a {@code ProviderManager}, including client authentication and JWT validation at the token endpoints; those are
 * not logins of a user, so only the two token types of a login are recorded: the login form
 * ({@link UsernamePasswordAuthenticationToken}) and the Discord login ({@link OAuth2LoginAuthenticationToken}, which
 * is named after the local account). A Discord account linked from /account passes the same way and is logged as a login too.
 * <p>
 * A failed Discord login has no username to record, so only failed form logins are logged. The password is never read.
 * The name of a failed login that matches no account is masked ({@code j***}), see {@link #loggableLogin}.
 */
@Component
@RequiredArgsConstructor
public class AuthenticationAuditListener {
    private static final String MASK = "***";

    private final SecurityEventService events;
    private final SekankoUserRepository userRepo;

    @EventListener
    public void onSuccess(AuthenticationSuccessEvent event) {
        Authentication authentication = event.getAuthentication();
        if (isUserLogin(authentication)) {
            events.record(SecurityEventType.LOGIN_SUCCESS, authentication.getName(), null);
        }
    }

    @EventListener
    public void onFailure(AbstractAuthenticationFailureEvent event) {
        Authentication authentication = event.getAuthentication();
        if (authentication instanceof UsernamePasswordAuthenticationToken) {
            events.record(SecurityEventType.LOGIN_FAILURE, loggableLogin(authentication.getName()),
                    event.getException().getClass().getSimpleName());
        }
    }

    /**
     * People type passwords into the login field, so a name that matches no account is not stored as typed: only
     * its first character stays, whatever its length. An existing login is a real one and stays verbatim.
     */
    private String loggableLogin(String typed) {
        if (StringUtils.isBlank(typed) || userRepo.existsByLogin(typed)) {
            return typed;
        }
        return typed.substring(0, typed.offsetByCodePoints(0, 1)) + MASK;
    }

    private static boolean isUserLogin(Authentication authentication) {
        return authentication instanceof UsernamePasswordAuthenticationToken
                || authentication instanceof OAuth2LoginAuthenticationToken;
    }
}

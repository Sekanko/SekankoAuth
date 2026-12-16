package sekankodev.pl.sekankoauth.security.passkey.config;

import org.jspecify.annotations.Nullable;
import org.springframework.security.authorization.AllRequiredFactorsAuthorizationManager;
import org.springframework.security.authorization.AuthorityAuthorizationManager;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import sekankodev.pl.sekankoauth.security.passkey.service.PasskeyService;

import java.time.Duration;
import java.util.function.Supplier;

/**
 * Who may add and remove passkeys: administrators only, and once the account has a passkey, only after confirming
 * one in this session. Otherwise a stolen password would be enough to add an own passkey and pass the second factor.
 * The first passkey of an account needs only the login. A confirmation is valid for {@code validity} (the same
 * period as for the admin panel), then the passkey has to be confirmed again.
 * <p>
 * A missing passkey confirmation is a missing {@link org.springframework.security.core.authority.FactorGrantedAuthority#WEBAUTHN_AUTHORITY},
 * so the user is sent to the passkey page like for the admin panel; a missing role is a plain 403.
 */
public class PasskeyManagementAuthorizationManager<T> implements AuthorizationManager<T> {
    private final AuthorizationManager<T> admin;
    private final AuthorizationManager<T> passkeyConfirmed;
    private final PasskeyService passkeyService;

    /**
     * @param validity how long a passkey confirmation counts ({@code sekanko.admin.passkey-factor-validity})
     */
    public PasskeyManagementAuthorizationManager(String adminRole, Duration validity, PasskeyService passkeyService) {
        this.admin = AuthorityAuthorizationManager.hasAuthority(adminRole);
        this.passkeyConfirmed = AllRequiredFactorsAuthorizationManager.<T>builder()
                .requireFactor(factor -> factor.webauthnAuthority().validDuration(validity))
                .build();
        this.passkeyService = passkeyService;
    }

    @Override
    public @Nullable AuthorizationResult authorize(Supplier<? extends @Nullable Authentication> authentication, T object) {
        AuthorizationResult result = admin.authorize(authentication, object);
        if (result == null || !result.isGranted()) {
            return result;
        }
        if (!passkeyService.hasPasskeys(authentication.get().getName())) {
            return new AuthorizationDecision(true);
        }
        return passkeyConfirmed.authorize(authentication, object);
    }
}

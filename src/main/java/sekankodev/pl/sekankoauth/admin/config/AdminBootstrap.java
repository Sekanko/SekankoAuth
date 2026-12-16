package sekankodev.pl.sekankoauth.admin.config;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;
import sekankodev.pl.sekankoauth.admin.service.AdminRoleService.RoleResult;
import sekankodev.pl.sekankoauth.admin.service.AdminRoleService;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

/**
 * Makes the first administrator: at startup gives the admin role to the existing account named by
 * {@code sekanko.bootstrap.admin-login} (the account has to be registered first; nothing is created, no password
 * is set). Nothing happens when either property is empty.
 * <p>
 * Guards against login squatting (someone registering the configured login before the owner): the role is granted
 * only when no account is an administrator yet (one-shot), and only when the account has a verified e-mail address
 * equal (case-insensitive) to {@code sekanko.bootstrap.admin-email}, which the owner of the deployment controls.
 * Clear both properties after the first successful start.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AdminBootstrap implements ApplicationRunner {
    static final String BOOTSTRAP_ACTOR = "bootstrap";

    private final SekankoUserRepository userRepo;
    private final AdminRoleService adminRoleService;

    @Value("${sekanko.bootstrap.admin-login:}")
    private String adminLogin;

    @Value("${sekanko.bootstrap.admin-email:}")
    private String adminEmail;

    @Value("${sekanko.admin.role}")
    private String adminRole;

    @Override
    public void run(ApplicationArguments args) {
        boolean hasLogin = StringUtils.isNotBlank(adminLogin);
        boolean hasEmail = StringUtils.isNotBlank(adminEmail);
        if (!hasLogin && !hasEmail) {
            return;
        }
        if (!hasLogin || !hasEmail) {
            log.warn("Both sekanko.bootstrap.admin-login and sekanko.bootstrap.admin-email are required; "
                    + "no administrator was created");
            return;
        }
        if (userRepo.existsByRoles_Name(adminRole)) {
            log.info("An administrator already exists; sekanko.bootstrap.admin-* is ignored (clear it)");
            return;
        }
        String login = adminLogin.strip();
        userRepo.findByLogin(login).ifPresentOrElse(
                user -> grantIfEmailMatches(user, login),
                () -> log.warn("sekanko.bootstrap.admin-login is set, but there is no account '{}' yet; "
                        + "register it and restart", login));
    }

    private void grantIfEmailMatches(SekankoUser user, String login) {
        String verified = user.verifiedEmail();
        if (verified == null || !verified.equalsIgnoreCase(adminEmail.strip())) {
            log.warn("Account '{}' has no verified e-mail address equal to sekanko.bootstrap.admin-email; "
                    + "no administrator was created", login);
            return;
        }
        RoleResult result = adminRoleService.grant(user.getId(), adminRole, BOOTSTRAP_ACTOR);
        if (result == RoleResult.CHANGED) {
            log.info("Account '{}' made an administrator (sekanko.bootstrap.admin-login); clear sekanko.bootstrap.admin-*", login);
        }
    }
}

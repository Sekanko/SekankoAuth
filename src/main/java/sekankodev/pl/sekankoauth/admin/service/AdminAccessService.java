package sekankodev.pl.sekankoauth.admin.service;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import sekankodev.pl.sekankoauth.authserver.service.ClientAccessService;
import sekankodev.pl.sekankoauth.passwordreset.PasswordResetService;
import sekankodev.pl.sekankoauth.security.session.service.UserSessionService;
import sekankodev.pl.sekankoauth.user.service.PasswordChangeService;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.util.UUID;

/**
 * What an administrator can do to the access of another account from its page in the panel: log it out everywhere,
 * take back what it granted to a client application, and force a password reset. The work is done by the services
 * the account uses itself ({@link UserSessionService}, {@link ClientAccessService}, {@link PasswordResetService}).
 */
@Service
@RequiredArgsConstructor
public class AdminAccessService {
    public enum AccessResult { DONE, USER_NOT_FOUND, CLIENT_NOT_FOUND }

    public enum ResetResult {
        /** sessions and authorizations were revoked, a reset link was mailed and the old password was invalidated */
        MAIL_SENT,
        /** revoked, but no mail went out (no password of its own, a link was sent a moment ago, or the mail server failed); the old password still works */
        MAIL_NOT_SENT,
        /** revoked; the account has no verified address to send a link to; the old password still works */
        NO_VERIFIED_EMAIL,
        USER_NOT_FOUND
    }

    private final SekankoUserRepository userRepo;
    private final UserSessionService userSessionService;
    private final ClientAccessService clientAccessService;
    private final PasswordResetService passwordResetService;
    private final PasswordChangeService passwordChangeService;

    public AccessResult logoutEverywhere(UUID userId, String adminLogin) {
        SekankoUser user = userRepo.findById(userId).orElse(null);
        if (user == null) {
            return AccessResult.USER_NOT_FOUND;
        }
        userSessionService.logoutEverywhere(user.getLogin(), adminLogin);
        return AccessResult.DONE;
    }

    public AccessResult revokeClientAccess(UUID userId, String clientId, String adminLogin) {
        SekankoUser user = userRepo.findById(userId).orElse(null);
        if (user == null) {
            return AccessResult.USER_NOT_FOUND;
        }
        return clientAccessService.revoke(user.getLogin(), clientId) ? AccessResult.DONE : AccessResult.CLIENT_NOT_FOUND;
    }

    /**
     * Ends all sessions and client authorizations, mails a reset link to the verified address and, once the mail
     * is out, invalidates the current password (a compromised password stops working; the user gets back in only
     * through the link). When no mail can be sent the password is left alone, so the user is not locked out with no
     * way back: the old password keeps working and blocking the account is the containment action.
     */
    public ResetResult forcePasswordReset(UUID userId, String adminLogin) {
        SekankoUser user = userRepo.findById(userId).orElse(null);
        if (user == null) {
            return ResetResult.USER_NOT_FOUND;
        }
        userSessionService.logoutEverywhere(user.getLogin(), adminLogin + ", forced password reset");
        String email = user.verifiedEmail();
        if (email == null) {
            return ResetResult.NO_VERIFIED_EMAIL;
        }
        if (!passwordResetService.sendReset(email)) {
            return ResetResult.MAIL_NOT_SENT;
        }
        passwordChangeService.invalidatePassword(user.getLogin(), adminLogin);
        return ResetResult.MAIL_SENT;
    }
}

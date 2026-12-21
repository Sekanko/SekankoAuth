package sekankodev.pl.sekankoauth.discord.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Component;
import sekankodev.pl.sekankoauth.common.util.EmailNormalizer;
import sekankodev.pl.sekankoauth.discord.model.DiscordProfile;
import sekankodev.pl.sekankoauth.user.event.EmailChangedEvent;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

/**
 * Copies Discord data onto a linked account, on every Discord login and when linking.
 * <ul>
 *     <li>nickname and avatar: always (also cleared when removed on Discord);</li>
 *     <li>e-mail, only when Discord marks it as verified: accounts created by a Discord login follow it,
 *     local accounts take it only when they have no address yet, or when it confirms their unverified one -
 *     the user manages the address of a local account on /account;</li>
 *     <li>username: never (it is the account's public handle, unique, chosen once).</li>
 * </ul>
 * An address verified on another account is never taken over. Replacing an address by a different one publishes
 * an {@link EmailChangedEvent} (security event log, warning to the old address if it was verified).
 */
@Slf4j
@Component
@RequiredArgsConstructor
class DiscordProfileSync {
    private final SekankoUserRepository userRepo;
    private final ApplicationEventPublisher eventPublisher;

    /**
     * Must run inside the caller's transaction, on a managed {@code user}. When the e-mail changes, the address
     * is removed from other accounts where it was not verified; this clears the persistence context,
     * so {@code user} is detached afterwards (its roles are loaded already).
     */
    void apply(SekankoUser user, DiscordProfile profile) {
        user.setNickname(profile.globalName())
                .setDiscordAvatarHash(profile.avatar());

        String email = EmailNormalizer.normalize(profile.verifiedEmail());
        if (email == null || !shouldTakeEmail(user, email)) {
            return;
        }
        if (userRepo.existsByEmailAndEmailVerifiedTrueAndIdNot(email, user.getId())) {
            log.info("Discord e-mail of user {} not copied: verified on another account", user.getId());
            return;
        }

        String login = user.getLogin();
        String displayName = user.getDisplayName();
        String oldVerifiedEmail = user.verifiedEmail();
        boolean replaced = user.getEmail() != null && !email.equals(user.getEmail());

        user.setEmail(email).setEmailVerified(true);
        if (email.equals(user.getPendingEmail())) {
            user.setPendingEmail(null);
        }
        userRepo.releaseUnverifiedEmail(email, user.getId());
        if (replaced) {
            eventPublisher.publishEvent(new EmailChangedEvent(login, displayName, oldVerifiedEmail, email));
        }
        log.info("E-mail of user {} updated from Discord", user.getId());
    }

    private static boolean shouldTakeEmail(SekankoUser user, String email) {
        if (email.equals(user.getEmail())) {
            return !user.isEmailVerified();
        }
        return !user.hasLocalPassword() || user.getEmail() == null;
    }
}

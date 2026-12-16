package sekankodev.pl.sekankoauth.discord.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.common.util.EmailNormalizer;
import sekankodev.pl.sekankoauth.discord.event.DiscordLinkedEvent;
import sekankodev.pl.sekankoauth.discord.event.DiscordUnlinkedEvent;
import sekankodev.pl.sekankoauth.discord.exception.DiscordEmailAlreadyInUseException;
import sekankodev.pl.sekankoauth.discord.model.DiscordProfile;
import sekankodev.pl.sekankoauth.role.RoleService;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;

/**
 * Local accounts of Discord users: created on the first Discord login, or a local account (with a password)
 * linked from /account. After linking, "Log in with Discord" logs into the local account. Accounts are never merged:
 * a Discord account that already has its own account here cannot be linked to another one.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class DiscordAccountService {
    public enum LinkStatus {
        LINKED,
        /** the Discord account is already linked to another account (e.g. one created by a Discord login) */
        DISCORD_IN_USE,
        /** this account is linked to a different Discord account, it has to be unlinked first */
        OTHER_DISCORD_LINKED,
        /** the account does not exist or has no password */
        NOT_SUPPORTED
    }

    /**
     * @param user the linked account with its roles loaded, {@code null} unless {@code LINKED}
     */
    public record LinkResult(LinkStatus status, SekankoUser user) {
        static LinkResult of(LinkStatus status) {
            return new LinkResult(status, null);
        }
    }

    private final SekankoUserRepository userRepo;
    private final RoleService roleService;
    private final DiscordProfileSync discordProfileSync;
    private final ApplicationEventPublisher eventPublisher;

    /**
     * The Discord button on /login states that continuing accepts the terms.
     */
    @Value("${sekanko.terms.version}")
    private String termsVersion;

    /**
     * Returns the account linked to the Discord id (created by a Discord login or a linked local account),
     * creating it on the first login; an existing account gets the current Discord data ({@link DiscordProfileSync}).
     * The returned user has its roles loaded. A new account has a technical login ({@code discord_<id>})
     * and no password, so it cannot be used with the login form.
     *
     * A verified Discord e-mail claims the address: it is removed from other accounts where it was not verified.
     *
     * @throws DiscordEmailAlreadyInUseException when creating an account and the Discord e-mail is verified
     *                                           on another account
     */
    @Transactional
    public SekankoUser findOrRegisterDiscordUser(DiscordProfile profile) {
        return userRepo.findByDiscordId(profile.id())
                .map(user -> {
                    discordProfileSync.apply(user, profile);
                    return user;
                })
                .orElseGet(() -> registerDiscordUser(profile));
    }

    /**
     * Linking the Discord account that is already linked to this account only refreshes its data.
     * Two accounts linking the same Discord account at once: the second fails on the unique discord_id
     * ({@code DataIntegrityViolationException}, handled by the caller).
     */
    @Transactional
    public LinkResult link(String login, DiscordProfile profile) {
        SekankoUser user = userRepo.findByLogin(login).orElse(null);
        if (user == null || !user.hasLocalPassword()) {
            return LinkResult.of(LinkStatus.NOT_SUPPORTED);
        }
        if (user.isDiscordLinked() && !profile.id().equals(user.getDiscordId())) {
            return LinkResult.of(LinkStatus.OTHER_DISCORD_LINKED);
        }
        if (!user.isDiscordLinked()) {
            if (userRepo.findByDiscordId(profile.id()).isPresent()) {
                return LinkResult.of(LinkStatus.DISCORD_IN_USE);
            }
            user.setDiscordId(profile.id());
            eventPublisher.publishEvent(new DiscordLinkedEvent(user.getLogin(), user.verifiedEmail(), user.getDisplayName()));
            log.info("User {} linked a Discord account", user.getId());
        }
        discordProfileSync.apply(user, profile);
        return new LinkResult(LinkStatus.LINKED, user);
    }

    /**
     * Only accounts with a password, otherwise the account could not be logged into anymore. The Discord data
     * (nickname, avatar) is removed with the link; the e-mail stays.
     *
     * @return {@code true} if a Discord account was unlinked
     */
    @Transactional
    public boolean unlink(String login) {
        SekankoUser user = userRepo.findByLogin(login).orElse(null);
        if (user == null || !user.hasLocalPassword() || !user.isDiscordLinked()) {
            return false;
        }
        user.setDiscordId(null)
                .setNickname(null)
                .setDiscordAvatarHash(null);
        eventPublisher.publishEvent(new DiscordUnlinkedEvent(user.getLogin(), user.verifiedEmail(), user.getDisplayName()));
        log.info("User {} unlinked the Discord account", user.getId());
        return true;
    }

    private SekankoUser registerDiscordUser(DiscordProfile profile) {
        String email = EmailNormalizer.normalize(profile.verifiedEmail());
        if (email != null && userRepo.existsByEmailAndEmailVerifiedTrue(email)) {
            throw new DiscordEmailAlreadyInUseException();
        }
        String username = userRepo.existsByUsername(profile.username())
                ? profile.username() + "_" + profile.id()
                : profile.username();

        SekankoUser newUser = new SekankoUser()
                .setDiscordId(profile.id())
                .setUsername(username)
                .setNickname(profile.globalName())
                .setEmail(email)
                .setEmailVerified(email != null)
                .setDiscordAvatarHash(profile.avatar())
                .setLogin(SekankoUser.DISCORD_LOGIN_PREFIX + profile.id())
                .setEnabled(true)
                .setRoles(new HashSet<>(Set.of(roleService.getBaseRole())))
                .acceptTerms(termsVersion, Instant.now());
        SekankoUser saved = userRepo.saveAndFlush(newUser);
        if (email != null) {
            userRepo.releaseUnverifiedEmail(email, saved.getId());
        }
        return saved;
    }
}

package sekankodev.pl.sekankoauth.user;

import lombok.RequiredArgsConstructor;
import org.apache.commons.lang3.StringUtils;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.common.util.EmailNormalizer;
import sekankodev.pl.sekankoauth.role.Role;
import sekankodev.pl.sekankoauth.role.RoleService;
import sekankodev.pl.sekankoauth.user.dto.DiscordProfile;
import sekankodev.pl.sekankoauth.user.dto.RegisterRequest;
import sekankodev.pl.sekankoauth.user.event.UserRegisteredEvent;
import sekankodev.pl.sekankoauth.user.exception.DiscordEmailAlreadyInUseException;
import sekankodev.pl.sekankoauth.user.exception.UserAlreadyExistsException;

import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

/**
 * Creates accounts: local (login + password) and from the first Discord login.
 */
@Service
@RequiredArgsConstructor
public class UserRegistrationService {
    private static final String DISCORD_LOGIN_PREFIX = "discord_";

    private final SekankoUserRepository userRepo;
    private final RoleService roleService;
    private final PasswordEncoder passwordEncoder;
    private final ApplicationEventPublisher eventPublisher;

    /**
     * Publishes {@link UserRegisteredEvent} when the account has an e-mail address (it needs verification).
     *
     * @throws UserAlreadyExistsException when the login, username or e-mail is taken
     */
    @Transactional
    public void register(RegisterRequest request) {
        String login = request.login();
        String username = StringUtils.isBlank(request.username()) ? login : request.username().strip();
        String email = EmailNormalizer.normalize(request.email());

        if (userRepo.existsByLoginOrUsernameOrEmail(login, username, email)) {
            throw new UserAlreadyExistsException();
        }

        SekankoUser newUser = new SekankoUser()
                .setLogin(login)
                .setUsername(username)
                .setEmail(email)
                .setPassword(passwordEncoder.encode(request.password()))
                .setEnabled(true)
                .setRoles(baseRoles());

        try {
            userRepo.saveAndFlush(newUser);
        } catch (DataIntegrityViolationException e) {
            throw new UserAlreadyExistsException(e);
        }

        if (newUser.getEmail() != null) {
            eventPublisher.publishEvent(new UserRegisteredEvent(newUser.getId()));
        }
    }

    /**
     * Returns the account linked to the Discord id, creating it on the first login. The returned user has its
     * roles loaded. The local login is technical ({@code discord_<id>}) and the password random, so the account
     * cannot be used with the login form.
     *
     * @throws DiscordEmailAlreadyInUseException when the Discord e-mail already belongs to another account
     */
    @Transactional
    public SekankoUser findOrRegisterDiscordUser(DiscordProfile profile) {
        return userRepo.findByDiscordId(profile.id())
                .orElseGet(() -> registerDiscordUser(profile));
    }

    private SekankoUser registerDiscordUser(DiscordProfile profile) {
        String email = EmailNormalizer.normalize(profile.verifiedEmail());
        if (email != null && userRepo.existsByEmail(email)) {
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
                .setAvatarUrl(profile.avatar())
                .setLogin(DISCORD_LOGIN_PREFIX + profile.id())
                .setPassword(passwordEncoder.encode(UUID.randomUUID().toString()))
                .setEnabled(true)
                .setRoles(baseRoles());
        return userRepo.saveAndFlush(newUser);
    }

    private Set<Role> baseRoles() {
        return new HashSet<>(Set.of(roleService.getBaseRole()));
    }
}

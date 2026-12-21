package sekankodev.pl.sekankoauth.user.service;

import lombok.RequiredArgsConstructor;
import org.apache.commons.lang3.StringUtils;
import org.apache.commons.lang3.Strings;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.common.util.EmailNormalizer;
import sekankodev.pl.sekankoauth.role.Role;
import sekankodev.pl.sekankoauth.role.RoleService;
import sekankodev.pl.sekankoauth.user.dto.RegisterRequest;
import sekankodev.pl.sekankoauth.user.event.RegistrationOnTakenEmailEvent;
import sekankodev.pl.sekankoauth.user.event.UserRegisteredEvent;
import sekankodev.pl.sekankoauth.user.exception.UserAlreadyExistsException;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;

/**
 * Creates local accounts (login + password). Accounts created by a Discord login are in
 * {@code discord.DiscordAccountService}.
 */
@Service
@RequiredArgsConstructor
public class UserRegistrationService {
    private final SekankoUserRepository userRepo;
    private final RoleService roleService;
    private final PasswordEncoder passwordEncoder;
    private final ApplicationEventPublisher eventPublisher;
    private final ReservedLogins reservedLogins;

    @Value("${sekanko.terms.version}")
    private String termsVersion;

    /**
     * The caller has checked that the terms were accepted ({@link RegisterRequest#terms()}); the current version is stored.
     * Publishes {@link UserRegisteredEvent} when the account has an e-mail address (it needs verification).
     *
     * An e-mail address only counts as taken once its owner has verified it, so an address typed in by someone
     * else does not lock the real owner out. When only the e-mail is taken the call returns normally and creates
     * nothing (the form must not reveal which addresses have an account); the owner gets a notice instead
     * ({@link RegistrationOnTakenEmailEvent}).
     * <p>
     * This hides the taken e-mail only partially: the first attempt creates an account for the new login, so
     * repeating the registration with the same login throws {@link UserAlreadyExistsException} and thereby shows
     * whether the first attempt created an account (and so whether the address was free). Closing that would need
     * a pending-registration flow (nothing is created until the address is confirmed).
     *
     * @throws UserAlreadyExistsException when the login (case-insensitive) or username is taken,
     *                                    the login uses the prefix reserved for Discord accounts,
     *                                    or it is reserved ({@link ReservedLogins}, e.g. a client id)
     */
    @Transactional
    public void register(RegisterRequest request) {
        String login = request.login();
        String username = StringUtils.isBlank(request.username()) ? login : request.username().strip();
        String email = EmailNormalizer.normalize(request.email());

        if (Strings.CI.startsWith(login, SekankoUser.DISCORD_LOGIN_PREFIX)
                || reservedLogins.isReserved(login)
                || userRepo.existsByLoginOrUsername(login, username)) {
            throw new UserAlreadyExistsException();
        }

        SekankoUser emailOwner = email == null ? null : userRepo.findByEmailAndEmailVerifiedTrue(email).orElse(null);
        if (emailOwner != null) {
            // same work as a real registration, so the response time does not give the address away
            passwordEncoder.encode(request.password());
            eventPublisher.publishEvent(new RegistrationOnTakenEmailEvent(email, emailOwner.getDisplayName()));
            return;
        }

        SekankoUser newUser = new SekankoUser()
                .setLogin(login)
                .setUsername(username)
                .setEmail(email)
                .setPassword(passwordEncoder.encode(request.password()))
                .setEnabled(true)
                .setRoles(baseRoles())
                .acceptTerms(termsVersion, Instant.now());

        try {
            userRepo.saveAndFlush(newUser);
        } catch (DataIntegrityViolationException e) {
            throw new UserAlreadyExistsException(e);
        }

        if (newUser.getEmail() != null) {
            eventPublisher.publishEvent(new UserRegisteredEvent(newUser.getId()));
        }
    }

    private Set<Role> baseRoles() {
        return new HashSet<>(Set.of(roleService.getBaseRole()));
    }
}

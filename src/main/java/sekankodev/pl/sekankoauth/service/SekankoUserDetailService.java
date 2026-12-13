package sekankodev.pl.sekankoauth.service;

import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.NonNull;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.exceptions.DiscordEmailAlreadyInUseException;
import sekankodev.pl.sekankoauth.exceptions.UserAlreadyExistsException;
import sekankodev.pl.sekankoauth.model.Role;
import sekankodev.pl.sekankoauth.model.SekankoUser;
import sekankodev.pl.sekankoauth.records.RegisterRequest;
import sekankodev.pl.sekankoauth.records.RegisterResponse;
import sekankodev.pl.sekankoauth.records.UserTokenClaims;
import sekankodev.pl.sekankoauth.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.util.EmailNormalizer;
import org.apache.commons.lang3.StringUtils;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class SekankoUserDetailService implements UserDetailsService {
    /**
     * Attribute added to the Discord {@link OAuth2User}; its value (the local login) becomes the principal name.
     */
    public static final String LOCAL_LOGIN_ATTRIBUTE = "sekanko_login";

    private final SekankoUserRepository userRepo;
    private final RoleService roleService;
    private final PasswordEncoder passwordEncoder;

    @Transactional
    public RegisterResponse register(RegisterRequest request) {
        String login = request.login();
        String username = StringUtils.isBlank(request.username()) ? login : request.username().strip();
        String email = EmailNormalizer.normalize(request.email());
        String rawPassword = request.password();

        if (userRepo.existsByLoginOrUsernameOrEmail(login, username, email)) {
            throw new UserAlreadyExistsException();
        }

        SekankoUser newUser = new SekankoUser()
                .setLogin(login)
                .setUsername(username)
                .setEmail(email)
                .setPassword(passwordEncoder.encode(rawPassword))
                .setEnabled(true)
                .setRoles(new HashSet<>(Set.of(roleService.getBaseRole())));

        try {
            userRepo.saveAndFlush(newUser);
        } catch (DataIntegrityViolationException e) {
            throw new UserAlreadyExistsException(e);
        }
        return RegisterResponse.SUCCESS;
    }

    @Override
    public UserDetails loadUserByUsername(@NonNull String login) throws UsernameNotFoundException {
        SekankoUser user = userRepo.findByLogin(login).orElseThrow(() -> new UsernameNotFoundException("User not found:" + login));
        return User.withUsername(user.getLogin())
                .password(user.getPassword())
                .authorities(toAuthorities(user))
                .build();
    }

    /**
     * Returns a short-lived {@link OAuth2User} for the Discord login flow. Its name is the local login
     * (see {@link #LOCAL_LOGIN_ATTRIBUTE}), so {@code DiscordLoginSuccessHandler} can swap it for a plain {@link User}
     * before anything is stored in the session or in oauth2_authorization.
     */
    @Transactional
    public OAuth2User loadOrRegisterFromDiscord(
            String discordId,
            String discordUsername,
            String globalName,
            String email,
            String avatar,
            Map<String, Object> attributes
    ) {
        SekankoUser user = userRepo.findByDiscordId(discordId).orElseGet(() -> {
            String normalizedEmail = EmailNormalizer.normalize(email);
            if (normalizedEmail != null && userRepo.existsByEmail(normalizedEmail)) {
                throw new DiscordEmailAlreadyInUseException();
            }
            String username = userRepo.existsByUsername(discordUsername)
                    ? discordUsername + "_" + discordId
                    : discordUsername;
            SekankoUser newUser = new SekankoUser()
                    .setDiscordId(discordId)
                    .setUsername(username)
                    .setNickname(globalName)
                    .setEmail(email)
                    .setEmailVerified(email != null)
                    .setAvatarUrl(avatar)
                    .setLogin("discord_" + discordId)
                    .setPassword(passwordEncoder.encode(UUID.randomUUID().toString()))
                    .setEnabled(true)
                    .setRoles(new HashSet<>(Set.of(roleService.getBaseRole())));

            return userRepo.saveAndFlush(newUser);
        });

        Map<String, Object> oauthAttributes = new HashMap<>(attributes);
        oauthAttributes.put(LOCAL_LOGIN_ATTRIBUTE, user.getLogin());
        return new DefaultOAuth2User(toAuthorities(user), oauthAttributes, LOCAL_LOGIN_ATTRIBUTE);
    }

    /**
     * Data for access token claims, loaded by login in a single query (roles via entity graph).
     */
    public Optional<UserTokenClaims> findTokenClaims(String login) {
        return userRepo.findByLogin(login)
                .map(user -> new UserTokenClaims(
                        user.getId(),
                        user.getLogin(),
                        user.getRoles().stream().map(Role::getName).collect(Collectors.toSet())
                ));
    }

    /**
     * Discord accounts have a technical login (discord_&lt;id&gt;), so the nickname is preferred when present.
     */
    public String getDisplayName(String login) {
        return userRepo.findByLogin(login)
                .map(user -> StringUtils.isNotBlank(user.getNickname()) ? user.getNickname() : user.getUsername())
                .orElse(login);
    }

    private static List<GrantedAuthority> toAuthorities(SekankoUser user) {
        return user.getRoles().stream()
                .<GrantedAuthority>map(role -> new SimpleGrantedAuthority(role.getName()))
                .toList();
    }
}

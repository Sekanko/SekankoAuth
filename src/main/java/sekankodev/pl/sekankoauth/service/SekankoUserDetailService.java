package sekankodev.pl.sekankoauth.service;

import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.NonNull;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.exceptions.DiscordEmailAlreadyInUseException;
import sekankodev.pl.sekankoauth.exceptions.UserAlreadyExistsException;
import sekankodev.pl.sekankoauth.model.SekankoUser;
import sekankodev.pl.sekankoauth.records.RegisterRequest;
import sekankodev.pl.sekankoauth.records.RegisterResponse;
import sekankodev.pl.sekankoauth.records.SekankoUserDetails;
import sekankodev.pl.sekankoauth.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.util.EmailNormalizer;
import org.apache.commons.lang3.StringUtils;

import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class SekankoUserDetailService implements UserDetailsService {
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
        return userToUserDetails(user);
    }

    @Transactional
    public SekankoUserDetails loadOrRegisterFromDiscord(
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

        return userToUserDetails(user, attributes);
    }

    private SekankoUserDetails userToUserDetails(SekankoUser user){
        return userToUserDetails(user, Map.of());
    }
    private SekankoUserDetails userToUserDetails(SekankoUser user, Map<String, Object> attributes) {
    return new SekankoUserDetails(
            user.getLogin(),
            user.getPassword(),
            user.getRoles().stream()
                .map(role -> new SimpleGrantedAuthority(role.getName()))
                .toList(),
            user.getId(),
            attributes
    );
}
}

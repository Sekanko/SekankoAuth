package sekankodev.pl.sekankoauth.service;

import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.NonNull;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.model.SekankoUser;
import sekankodev.pl.sekankoauth.records.RegisterRequest;
import sekankodev.pl.sekankoauth.records.RegisterResponse;
import sekankodev.pl.sekankoauth.records.SekankoUserDetails;
import sekankodev.pl.sekankoauth.repository.SekankoUserRepository;

import java.util.Map;
import java.util.Set;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class SekankoUserDetailService implements UserDetailsService {
    private final SekankoUserRepository sekankoUserRepository;
    private final RoleService roleService;
    private final PasswordEncoder passwordEncoder;

    @Transactional
    public RegisterResponse register(RegisterRequest request) {
        String login = request.login();
        String username = request.username().isBlank() ? login : request.username();
        String email = request.email().isBlank() ? null : request.email();
        String rawPassword = request.password();

        if (sekankoUserRepository.existsByLogin(login) ||
            sekankoUserRepository.existsByUsername(username) ||
            (email != null && sekankoUserRepository.existsByEmail(email))) {

            return RegisterResponse.FAILURE;
        }

        SekankoUser newUser = new SekankoUser()
                .setLogin(login)
                .setUsername(username)
                .setEmail(email)
                .setPassword(passwordEncoder.encode(rawPassword))
                .setEnabled(true)
                .setRoles(Set.of(roleService.getBaseRole()));

        sekankoUserRepository.save(newUser);
        return RegisterResponse.SUCCESS;
    }

    @Override
    public UserDetails loadUserByUsername(@NonNull String login) throws UsernameNotFoundException {
        SekankoUser user = sekankoUserRepository.findByLogin(login).orElseThrow(() -> new UsernameNotFoundException("User not found:" + login));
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
        SekankoUser user = sekankoUserRepository.findByDiscordId(discordId).orElseGet(() -> {
            String username = sekankoUserRepository.existsByUsername(discordUsername)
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
                    .setRoles(Set.of(roleService.getBaseRole()));

            return sekankoUserRepository.save(newUser);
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

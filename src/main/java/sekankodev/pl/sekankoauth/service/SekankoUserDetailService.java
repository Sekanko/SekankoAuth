package sekankodev.pl.sekankoauth.service;

import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.NonNull;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.model.SekankoUser;
import sekankodev.pl.sekankoauth.records.RegisterRequest;
import sekankodev.pl.sekankoauth.records.RegisterResponse;
import sekankodev.pl.sekankoauth.repository.SekankoUserRepository;

import java.util.Set;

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
        String username = request.username();
        String email = request.email();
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
        return User.builder()
                .username(user.getUsername())
                .password(user.getPassword())
                .disabled(!user.isEnabled())
                .authorities(user.getRoles().stream()
                        .map(role -> new SimpleGrantedAuthority(role.getName())).toList())
                .build();
    }
}

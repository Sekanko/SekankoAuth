package sekankodev.pl.sekankoauth.user;

import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.NonNull;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Loads local accounts for the login form.
 */
@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class SekankoUserDetailsService implements UserDetailsService {
    private final SekankoUserRepository userRepo;

    @Override
    public UserDetails loadUserByUsername(@NonNull String login) throws UsernameNotFoundException {
        SekankoUser user = userRepo.findByLogin(login)
                .orElseThrow(() -> new UsernameNotFoundException("User not found: " + login));
        return User.withUsername(user.getLogin())
                .password(user.getPassword())
                .authorities(UserAuthorities.of(user))
                .disabled(!user.isEnabled())
                .build();
    }
}

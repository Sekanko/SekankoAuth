package sekankodev.pl.sekankoauth.user.service;

import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.NonNull;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.model.UserAuthorities;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

/**
 * Loads local accounts for the login form. Accounts without a password (created by a Discord login) are treated
 * as not found, so the form answers "bad credentials" for them like for any unknown login.
 */
@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class SekankoUserDetailsService implements UserDetailsService {
    private final SekankoUserRepository userRepo;

    @Override
    public UserDetails loadUserByUsername(@NonNull String login) throws UsernameNotFoundException {
        SekankoUser user = userRepo.findByLogin(login)
                .filter(SekankoUser::hasLocalPassword)
                .orElseThrow(() -> new UsernameNotFoundException("User not found: " + login));
        return User.withUsername(user.getLogin())
                .password(user.getPassword())
                .authorities(UserAuthorities.of(user))
                .disabled(!user.isEnabled())
                .build();
    }
}

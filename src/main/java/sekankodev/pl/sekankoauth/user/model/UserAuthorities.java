package sekankodev.pl.sekankoauth.user.model;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import sekankodev.pl.sekankoauth.role.Role;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Converts the user's roles to Spring Security authorities / token claims.
 * The roles must be loaded: call inside a transaction, or load the user with the roles entity graph (or use a freshly
 * created user). Open-in-view is off, so lazy roles cannot be loaded later in the request.
 */
public final class UserAuthorities {
    private UserAuthorities() {
    }

    public static List<GrantedAuthority> of(SekankoUser user) {
        return user.getRoles().stream()
                .<GrantedAuthority>map(role -> new SimpleGrantedAuthority(role.getName()))
                .toList();
    }

    public static Set<String> roleNames(SekankoUser user) {
        return user.getRoles().stream()
                .map(Role::getName)
                .collect(Collectors.toSet());
    }
}

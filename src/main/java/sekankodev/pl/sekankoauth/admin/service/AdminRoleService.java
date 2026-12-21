package sekankodev.pl.sekankoauth.admin.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.role.Role;
import sekankodev.pl.sekankoauth.role.RoleGrantedEvent;
import sekankodev.pl.sekankoauth.role.RoleRepository;
import sekankodev.pl.sekankoauth.role.RoleRevokedEvent;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.util.Comparator;
import java.util.List;
import java.util.UUID;

/**
 * Granting and revoking roles from the user page of the admin panel. Roles are the rows of the roles table.
 * <p>
 * Two roles are protected: the base role cannot be taken away (an account without it could not use anything), and the
 * admin role cannot be revoked in the panel at all, neither from oneself nor from another administrator: a hijacked
 * administrator account could otherwise remove the others. The admin role is granted here (or by
 * {@code sekanko.bootstrap.admin-login}) and removed only directly in the database.
 * <p>
 * A granted role is in the claims of access tokens from the next token refresh and in the session after the next login;
 * a revoked role ends the sessions of the account ({@link RoleRevokedEvent}) and disappears from tokens at their refresh.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AdminRoleService {
    public enum RoleResult {
        CHANGED,
        /** the account already had (or already lacked) the role */
        UNCHANGED,
        USER_NOT_FOUND, ROLE_NOT_FOUND,
        /** the base role cannot be revoked */
        BASE_ROLE,
        /** an administrator cannot revoke the admin role from themselves */
        OWN_ADMIN_ROLE,
        /** the admin role of another administrator cannot be revoked in the panel */
        OTHER_ADMIN_ROLE
    }

    /**
     * @param revocable the role may be taken away from this account by this administrator
     */
    public record RoleOption(String name, boolean granted, boolean revocable) {
    }

    private final SekankoUserRepository userRepo;
    private final RoleRepository roleRepo;
    private final ApplicationEventPublisher eventPublisher;

    @Value("${sekanko.base.role}")
    private String baseRole;

    @Value("${sekanko.admin.role}")
    private String adminRole;

    @Transactional
    public RoleResult grant(UUID userId, String roleName, String adminLogin) {
        SekankoUser user = userRepo.findById(userId).orElse(null);
        if (user == null) {
            return RoleResult.USER_NOT_FOUND;
        }
        Role role = roleRepo.findByName(roleName).orElse(null);
        if (role == null) {
            return RoleResult.ROLE_NOT_FOUND;
        }
        if (hasRole(user, roleName)) {
            return RoleResult.UNCHANGED;
        }
        user.getRoles().add(role);
        eventPublisher.publishEvent(new RoleGrantedEvent(user.getLogin(), roleName, adminLogin));
        log.info("Role {} granted to account {} by '{}'", roleName, user.getId(), adminLogin);
        return RoleResult.CHANGED;
    }

    @Transactional
    public RoleResult revoke(UUID userId, String roleName, String adminLogin) {
        SekankoUser user = userRepo.findById(userId).orElse(null);
        if (user == null) {
            return RoleResult.USER_NOT_FOUND;
        }
        if (roleRepo.findByName(roleName).isEmpty()) {
            return RoleResult.ROLE_NOT_FOUND;
        }
        if (roleName.equals(baseRole)) {
            return RoleResult.BASE_ROLE;
        }
        if (roleName.equals(adminRole) && hasRole(user, roleName)) {
            return user.getLogin().equalsIgnoreCase(adminLogin) ? RoleResult.OWN_ADMIN_ROLE : RoleResult.OTHER_ADMIN_ROLE;
        }
        if (!user.getRoles().removeIf(role -> role.getName().equals(roleName))) {
            return RoleResult.UNCHANGED;
        }
        eventPublisher.publishEvent(new RoleRevokedEvent(user.getLogin(), roleName, adminLogin));
        log.info("Role {} revoked from account {} by '{}'", roleName, user.getId(), adminLogin);
        return RoleResult.CHANGED;
    }

    /**
     * Every role with whether the account has it; empty for an unknown account.
     */
    @Transactional(readOnly = true)
    public List<RoleOption> options(UUID userId, String adminLogin) {
        SekankoUser user = userRepo.findById(userId).orElse(null);
        if (user == null) {
            return List.of();
        }
        return roleRepo.findAll().stream()
                .map(Role::getName)
                .sorted(Comparator.naturalOrder())
                .map(name -> new RoleOption(name, hasRole(user, name), isRevocable(user, name, adminLogin)))
                .toList();
    }

    private boolean isRevocable(SekankoUser user, String roleName, String adminLogin) {
        return hasRole(user, roleName) && !roleName.equals(baseRole) && !roleName.equals(adminRole);
    }

    private static boolean hasRole(SekankoUser user, String roleName) {
        return user.getRoles().stream().anyMatch(role -> role.getName().equals(roleName));
    }
}

package sekankodev.pl.sekankoauth.admin;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.admin.dto.AdminUserRow;
import sekankodev.pl.sekankoauth.user.SekankoUser;
import sekankodev.pl.sekankoauth.user.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.UserAuthorities;
import sekankodev.pl.sekankoauth.user.event.AccountBlockedEvent;
import sekankodev.pl.sekankoauth.user.event.AccountUnblockedEvent;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

/**
 * Account administration from /admin/users: searching, looking up one account and blocking. A blocked account ({@code enabled = false})
 * cannot log in, gets no tokens, and loses its sessions and client authorizations ({@link AccountBlockedEvent}).
 * The administrator has to give a reason; it is kept on the account and sent to the user.
 * Admin accounts cannot be blocked here, so the panel cannot lock out the last administrator.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AdminUserService {
    public enum BlockResult {
        CHANGED, NOT_FOUND, ADMIN_ACCOUNT,
        /** the reason is blank */
        REASON_REQUIRED,
        /** the reason is longer than {@link #MAX_REASON_LENGTH} */
        REASON_TOO_LONG
    }

    static final int MAX_REASON_LENGTH = 500;

    static final int PAGE_SIZE = 50;

    private final SekankoUserRepository userRepo;
    private final ApplicationEventPublisher eventPublisher;

    @Value("${sekanko.admin.role}")
    private String adminRole;

    @Transactional(readOnly = true)
    public List<AdminUserRow> search(String query) {
        String normalized = StringUtils.strip(StringUtils.defaultString(query)).toLowerCase(Locale.ROOT);
        return userRepo.search(normalized, PageRequest.of(0, PAGE_SIZE)).stream()
                .map(this::toRow)
                .toList();
    }

    @Transactional(readOnly = true)
    public Optional<AdminUserRow> find(UUID userId) {
        return userRepo.findById(userId).map(this::toRow);
    }

    @Transactional
    public BlockResult block(UUID userId, String adminLogin, String reason) {
        String trimmedReason = StringUtils.strip(reason);
        if (StringUtils.isEmpty(trimmedReason)) {
            return BlockResult.REASON_REQUIRED;
        }
        if (trimmedReason.length() > MAX_REASON_LENGTH) {
            return BlockResult.REASON_TOO_LONG;
        }
        SekankoUser user = userRepo.findById(userId).orElse(null);
        if (user == null) {
            return BlockResult.NOT_FOUND;
        }
        if (isAdmin(user)) {
            return BlockResult.ADMIN_ACCOUNT;
        }
        if (user.isEnabled()) {
            user.block(trimmedReason, Instant.now());
            eventPublisher.publishEvent(new AccountBlockedEvent(
                    user.getLogin(), user.verifiedEmail(), user.getDisplayName(), trimmedReason, adminLogin));
            log.info("Account {} blocked by '{}'", user.getId(), adminLogin);
        }
        return BlockResult.CHANGED;
    }

    @Transactional
    public BlockResult unblock(UUID userId, String adminLogin) {
        SekankoUser user = userRepo.findById(userId).orElse(null);
        if (user == null) {
            return BlockResult.NOT_FOUND;
        }
        if (!user.isEnabled()) {
            user.unblock();
            eventPublisher.publishEvent(new AccountUnblockedEvent(user.getLogin(), adminLogin));
            log.info("Account {} unblocked by '{}'", user.getId(), adminLogin);
        }
        return BlockResult.CHANGED;
    }

    private boolean isAdmin(SekankoUser user) {
        return UserAuthorities.roleNames(user).contains(adminRole);
    }

    private AdminUserRow toRow(SekankoUser user) {
        return new AdminUserRow(user.getId(), user.getLogin(), user.getUsername(), user.getEmail(),
                user.isEmailVerified(), user.isDiscordLinked(), user.isEnabled(), isAdmin(user), user.getCreatedAt(), user.getBlockedReason());
    }
}

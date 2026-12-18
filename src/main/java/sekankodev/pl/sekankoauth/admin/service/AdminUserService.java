package sekankodev.pl.sekankoauth.admin.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.admin.dto.AdminUserRow;
import sekankodev.pl.sekankoauth.user.service.AccountDeletionService;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.model.UserAuthorities;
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
 * <p>
 * Deleting an account (a breach of the terms, or a deletion request sent by e-mail) needs the login typed again as
 * confirmation; the reason is optional. It is the same deletion as from the account page
 * ({@link AccountDeletionService#delete}), recorded with the administrator. An administrator cannot delete their own
 * account here, and neither can the account of another administrator (a hijacked administrator account could
 * otherwise remove the others).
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

    public enum DeleteResult {
        DELETED, NOT_FOUND,
        /** the administrator tried to delete their own account */
        OWN_ACCOUNT,
        /** the account is another administrator's; administrators are not deleted in the panel */
        ADMIN_ACCOUNT,
        /** the typed login does not match */
        WRONG_CONFIRMATION,
        /** the reason is longer than {@link #MAX_REASON_LENGTH} */
        REASON_TOO_LONG
    }

    static final int MAX_REASON_LENGTH = 500;

    static final int PAGE_SIZE = 50;

    private final SekankoUserRepository userRepo;
    private final ApplicationEventPublisher eventPublisher;
    private final AccountDeletionService accountDeletionService;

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

    /**
     * @param confirmation the login of the account, typed by the administrator
     * @param reason       optional, sent to the user and recorded
     */
    @Transactional
    public DeleteResult delete(UUID userId, String adminLogin, String confirmation, String reason) {
        String trimmedReason = StringUtils.trimToNull(reason);
        if (trimmedReason != null && trimmedReason.length() > MAX_REASON_LENGTH) {
            return DeleteResult.REASON_TOO_LONG;
        }
        SekankoUser user = userRepo.findById(userId).orElse(null);
        if (user == null) {
            return DeleteResult.NOT_FOUND;
        }
        if (user.getLogin().equalsIgnoreCase(adminLogin)) {
            return DeleteResult.OWN_ACCOUNT;
        }
        if (isAdmin(user)) {
            return DeleteResult.ADMIN_ACCOUNT;
        }
        if (!user.getLogin().equals(StringUtils.strip(confirmation))) {
            return DeleteResult.WRONG_CONFIRMATION;
        }
        accountDeletionService.delete(user, adminLogin, trimmedReason);
        return DeleteResult.DELETED;
    }

    private boolean isAdmin(SekankoUser user) {
        return UserAuthorities.roleNames(user).contains(adminRole);
    }

    private AdminUserRow toRow(SekankoUser user) {
        return new AdminUserRow(user.getId(), user.getLogin(), user.getUsername(), user.getEmail(),
                user.isEmailVerified(), user.isDiscordLinked(), user.isEnabled(), isAdmin(user), user.getCreatedAt(), user.getBlockedReason());
    }
}

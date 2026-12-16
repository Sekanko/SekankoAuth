package sekankodev.pl.sekankoauth.audit.service;

import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import sekankodev.pl.sekankoauth.audit.model.SecurityEvent;
import sekankodev.pl.sekankoauth.audit.model.SecurityEventType;
import sekankodev.pl.sekankoauth.audit.repository.SecurityEventRepository;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Writes and reads the security event log.
 * <p>
 * {@link #record} never throws: the log must not break the action it describes. It writes in its own transaction,
 * because it is also called after the commit of the action (the transaction of the caller is already finished then,
 * so joining it would lose the row). The IP address and User-Agent come from the current request; without one
 * (scheduled jobs, asynchronous code) they stay empty. The IP is {@code getRemoteAddr()}, which is the client address
 * once the forwarded headers are processed by the container.
 */
@Slf4j
@Service
public class SecurityEventService {
    static final int MAX_LOGIN = 255;
    static final int MAX_IP = 45;
    static final int MAX_USER_AGENT = 255;
    static final int MAX_DETAILS = 500;
    static final int MAX_ACTOR = 100;

    private final SecurityEventRepository eventRepo;
    private final SekankoUserRepository userRepo;
    private final TransactionTemplate requiresNew;

    public SecurityEventService(SecurityEventRepository eventRepo, SekankoUserRepository userRepo,
                                PlatformTransactionManager transactionManager) {
        this.eventRepo = eventRepo;
        this.userRepo = userRepo;
        this.requiresNew = new TransactionTemplate(transactionManager);
        this.requiresNew.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    /**
     * @param login   the login the event is about (for a failed login: as typed); may be unknown
     * @param details short free text without secrets, may be {@code null}
     */
    public void record(SecurityEventType type, String login, String details) {
        record(type, login, null, details);
    }

    /**
     * @param actor who did it when it is not the subject (an administrator), may be {@code null}; kept out of the
     *              personal data export
     */
    public void record(SecurityEventType type, String login, String actor, String details) {
        try {
            SecurityEvent event = newEvent(type, login, details).setActor(StringUtils.truncate(actor, MAX_ACTOR));
            requiresNew.executeWithoutResult(status -> {
                event.setUserId(findUserId(login));
                eventRepo.save(event);
            });
        } catch (RuntimeException e) {
            log.warn("Could not record security event {} for '{}'", type, login, e);
        }
    }

    @Transactional(readOnly = true)
    public List<SecurityEvent> findForUser(UUID userId, int limit) {
        return eventRepo.findByUserIdOrderByCreatedAtDesc(userId, PageRequest.of(0, limit));
    }

    private SecurityEvent newEvent(SecurityEventType type, String login, String details) {
        HttpServletRequest request = currentRequest();
        return new SecurityEvent()
                .setType(type)
                .setLogin(StringUtils.truncate(login, MAX_LOGIN))
                .setIp(request == null ? null : StringUtils.truncate(request.getRemoteAddr(), MAX_IP))
                .setUserAgent(request == null ? null : StringUtils.truncate(request.getHeader("User-Agent"), MAX_USER_AGENT))
                .setDetails(StringUtils.truncate(details, MAX_DETAILS))
                .setCreatedAt(Instant.now());
    }

    private UUID findUserId(String login) {
        return StringUtils.isBlank(login) ? null : userRepo.findByLogin(login).map(SekankoUser::getId).orElse(null);
    }

    private static HttpServletRequest currentRequest() {
        RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        return attributes instanceof ServletRequestAttributes servlet ? servlet.getRequest() : null;
    }
}

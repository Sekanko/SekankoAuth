package sekankodev.pl.sekankoauth.gdpr;

import lombok.RequiredArgsConstructor;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import sekankodev.pl.sekankoauth.audit.model.SecurityEvent;
import sekankodev.pl.sekankoauth.audit.service.SecurityEventService;
import sekankodev.pl.sekankoauth.audit.model.SecurityEventType;
import sekankodev.pl.sekankoauth.authserver.repository.ClientAccessQueries;
import sekankodev.pl.sekankoauth.security.passkey.service.PasskeyService;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.model.UserAuthorities;
import sekankodev.pl.sekankoauth.user.event.PersonalDataExportedEvent;

import java.time.Instant;
import java.util.Optional;

/**
 * Collects the personal data of one user for download. The download itself is recorded in the security event log
 * (by {@link PersonalDataExportedEvent}).
 * <p>
 * The security events leave out what belongs to someone else: the {@code actor} (an administrator who blocked the
 * account or granted a role) is never exported, and a failed login ({@code LOGIN_FAILURE}) comes without IP address
 * and User-Agent, because whoever typed the wrong password is not necessarily the account owner.
 */
@Service
@RequiredArgsConstructor
public class PersonalDataExportService {
    /**
     * Upper bound of exported events; the log is cleaned up after {@code sekanko.audit.retention}, so it stays far below.
     */
    static final int MAX_EVENTS = 10_000;

    private final SekankoUserRepository userRepo;
    private final ClientAccessQueries clientAccessQueries;
    private final SecurityEventService securityEventService;
    private final PasskeyService passkeyService;
    private final ApplicationEventPublisher eventPublisher;

    public Optional<PersonalDataExport> export(String login) {
        Optional<PersonalDataExport> export = userRepo.findByLogin(login).map(this::collect);
        export.ifPresent(data -> eventPublisher.publishEvent(new PersonalDataExportedEvent(login)));
        return export;
    }

    private PersonalDataExport collect(SekankoUser user) {
        return new PersonalDataExport(
                Instant.now(),
                new PersonalDataExport.Account(
                        user.getId(), user.getLogin(), user.getUsername(), user.getEmail(), user.isEmailVerified(),
                        user.getPendingEmail(), user.getDiscordId(), user.getNickname(), user.getDiscordAvatarHash(),
                        user.isEnabled(), user.getBlockedReason(), user.getBlockedAt(), user.getCreatedAt(),
                        user.getTermsVersion(), user.getTermsAcceptedAt()),
                UserAuthorities.roleNames(user),
                clientAccessQueries.findByPrincipal(user.getLogin()),
                passkeyService.list(user.getLogin()).stream()
                        .map(passkey -> new PersonalDataExport.Passkey(
                                passkey.id(), passkey.label(), passkey.created(), passkey.lastUsed()))
                        .toList(),
                securityEventService.findForUser(user.getId(), MAX_EVENTS).stream()
                        .map(PersonalDataExportService::toEntry)
                        .toList());
    }

    private static PersonalDataExport.SecurityEventEntry toEntry(SecurityEvent event) {
        boolean thirdParty = event.getType() == SecurityEventType.LOGIN_FAILURE;
        return new PersonalDataExport.SecurityEventEntry(
                event.getType().name(), event.getCreatedAt(),
                thirdParty ? null : event.getIp(), thirdParty ? null : event.getUserAgent(), event.getDetails());
    }
}

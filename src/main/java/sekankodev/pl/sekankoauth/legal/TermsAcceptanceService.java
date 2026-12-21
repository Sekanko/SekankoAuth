package sekankodev.pl.sekankoauth.legal;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;

import java.time.Instant;

/**
 * Stores the acceptance of the current terms by a user who accepted an older version (or none) before.
 */
@Service
@RequiredArgsConstructor
public class TermsAcceptanceService {
    private final SekankoUserRepository userRepo;
    private final ApplicationEventPublisher eventPublisher;

    @Value("${sekanko.terms.version}")
    private String termsVersion;

    /**
     * @return {@code false} when the user does not exist
     */
    @Transactional
    public boolean acceptCurrentTerms(String login) {
        return userRepo.findByLogin(login)
                .map(user -> {
                    user.acceptTerms(termsVersion, Instant.now());
                    eventPublisher.publishEvent(new TermsAcceptedEvent(login, termsVersion));
                    return true;
                })
                .orElse(false);
    }
}

package sekankodev.pl.sekankoauth.legal;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import sekankodev.pl.sekankoauth.authserver.config.TokenProperties;
import sekankodev.pl.sekankoauth.common.RetentionProperties;
import sekankodev.pl.sekankoauth.common.util.DurationFormatter;

import java.time.Duration;

/**
 * Terms of service and privacy policy (public). The terms version shown is the one stored with each acceptance.
 * The contact address of the administrator and the names of the processors come from {@code sekanko.legal.*},
 * the periods (retention, grace period, token lifetimes, backups) from the properties that enforce them, so the text
 * cannot drift from the behavior.
 */
@Controller
@RequiredArgsConstructor
public class LegalViewController {
    private final RetentionProperties retention;
    private final TokenProperties tokenProperties;

    @Value("${sekanko.mail.verification.token-ttl}")
    private Duration verificationTokenTtl;

    @Value("${sekanko.password-reset.token-ttl}")
    private Duration passwordResetTokenTtl;

    @Value("${sekanko.terms.version}")
    private String termsVersion;

    @Value("${sekanko.legal.contact-email}")
    private String contactEmail;

    @Value("${sekanko.legal.hosting-provider}")
    private String hostingProvider;

    @Value("${sekanko.legal.mail-provider}")
    private String mailProvider;

    @GetMapping("/regulamin")
    public String terms(Model model) {
        addLegalAttributes(model);
        return "legal/terms";
    }

    @GetMapping("/polityka-prywatnosci")
    public String privacyPolicy(Model model) {
        addLegalAttributes(model);
        return "legal/privacy-policy";
    }

    /**
     * Both documents are updated together, so the terms version is also the update date of the privacy policy.
     */
    private void addLegalAttributes(Model model) {
        model.addAttribute("termsVersion", termsVersion);
        model.addAttribute("contactEmail", contactEmail);
        model.addAttribute("hostingProvider", hostingProvider);
        model.addAttribute("mailProvider", mailProvider);
        model.addAttribute("auditRetentionDays", retention.auditRetention().toDays());
        model.addAttribute("verificationGrace", DurationFormatter.format(retention.verificationGracePeriod()));
        model.addAttribute("verificationTokenTtl", DurationFormatter.format(verificationTokenTtl));
        model.addAttribute("passwordResetTokenTtl", DurationFormatter.format(passwordResetTokenTtl));
        model.addAttribute("refreshTokenTtl", DurationFormatter.format(tokenProperties.refreshTokenTtl()));
        model.addAttribute("backupRetention", DurationFormatter.format(retention.backupRetention()));
        model.addAttribute("clientNotificationMaxAge", DurationFormatter.format(retention.clientNotificationMaxAge()));
        model.addAttribute("unverifiedAccountDays", retention.verificationGracePeriod().plus(retention.unverifiedAccountTtl()).toDays());
    }
}

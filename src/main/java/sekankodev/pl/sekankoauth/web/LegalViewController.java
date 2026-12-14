package sekankodev.pl.sekankoauth.web;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Terms of service and privacy policy (public). The terms version shown is the one stored with each acceptance.
 * The contact address of the administrator comes from {@code sekanko.legal.contact-email}.
 */
@Controller
public class LegalViewController {
    @Value("${sekanko.terms.version}")
    private String termsVersion;

    @Value("${sekanko.legal.contact-email}")
    private String contactEmail;

    @GetMapping("/regulamin")
    public String terms(Model model) {
        addLegalAttributes(model);
        return "terms";
    }

    @GetMapping("/polityka-prywatnosci")
    public String privacyPolicy(Model model) {
        addLegalAttributes(model);
        return "privacy-policy";
    }

    /**
     * Both documents are updated together, so the terms version is also the update date of the privacy policy.
     */
    private void addLegalAttributes(Model model) {
        model.addAttribute("termsVersion", termsVersion);
        model.addAttribute("contactEmail", contactEmail);
    }
}

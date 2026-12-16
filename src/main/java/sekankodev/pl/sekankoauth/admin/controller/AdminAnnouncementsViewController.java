package sekankodev.pl.sekankoauth.admin.controller;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import sekankodev.pl.sekankoauth.announcement.AnnouncementService;
import sekankodev.pl.sekankoauth.announcement.AnnouncementService.QueueResult;
import sekankodev.pl.sekankoauth.announcement.dto.AnnouncementForm;

import java.time.ZoneId;

/**
 * Service messages to all accounts in the admin panel ({@code /admin/**} requires the admin role, see SecurityConfig):
 * the form with the number of recipients and the history of sent messages. A valid message is queued and sent in the
 * background; the page redirects back with a flash message (Post/Redirect/Get). A message right after another one is
 * refused with a form error.
 */
@Controller
@RequiredArgsConstructor
public class AdminAnnouncementsViewController {
    static final String ANNOUNCEMENTS_URL = "/admin/announcements";
    static final String FORM = "announcementForm";

    private static final String VIEW = "admin/announcements";

    private final AnnouncementService announcementService;

    @Value("${sekanko.mail.time-zone}")
    private ZoneId timeZone;

    @GetMapping(ANNOUNCEMENTS_URL)
    public String announcements(Model model) {
        model.addAttribute(FORM, new AnnouncementForm());
        return page(model);
    }

    @PostMapping(ANNOUNCEMENTS_URL)
    public String send(@Valid @ModelAttribute(FORM) AnnouncementForm form, BindingResult bindingResult, Model model,
                       Authentication authentication, RedirectAttributes redirectAttributes) {
        if (bindingResult.hasErrors()) {
            return page(model);
        }
        if (announcementService.queue(form, authentication.getName()) == QueueResult.TOO_SOON) {
            bindingResult.reject("admin.announcements.tooSoon",
                    new Object[]{AnnouncementService.DUPLICATE_GUARD.toMinutes()}, null);
            return page(model);
        }
        redirectAttributes.addFlashAttribute("adminMessage", "admin.announcements.queued");
        redirectAttributes.addFlashAttribute("adminSuccess", true);
        return "redirect:" + ANNOUNCEMENTS_URL;
    }

    private String page(Model model) {
        model.addAttribute("recipientCount", announcementService.recipientCount());
        model.addAttribute("announcements", announcementService.history());
        model.addAttribute("timeZone", timeZone);
        model.addAttribute("maxSubjectLength", AnnouncementForm.MAX_SUBJECT_LENGTH);
        model.addAttribute("maxBodyLength", AnnouncementForm.MAX_BODY_LENGTH);
        return VIEW;
    }
}

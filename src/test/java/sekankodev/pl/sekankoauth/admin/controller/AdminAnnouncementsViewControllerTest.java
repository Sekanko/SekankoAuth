package sekankodev.pl.sekankoauth.admin.controller;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.ui.ExtendedModelMap;
import org.springframework.validation.BeanPropertyBindingResult;
import org.springframework.validation.BindingResult;
import org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap;
import sekankodev.pl.sekankoauth.MessageKeys;
import sekankodev.pl.sekankoauth.announcement.AnnouncementService;
import sekankodev.pl.sekankoauth.announcement.dto.AnnouncementForm;
import sekankodev.pl.sekankoauth.announcement.dto.AnnouncementRow;

import java.time.Instant;
import java.time.ZoneId;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AdminAnnouncementsViewControllerTest {
    private static final Authentication ADMIN = UsernamePasswordAuthenticationToken.authenticated("root", null, List.of());
    private static final ZoneId WARSAW = ZoneId.of("Europe/Warsaw");
    private static final List<AnnouncementRow> HISTORY = List.of(
            new AnnouncementRow(Instant.parse("2026-12-16T10:00:00Z"), "Koniec Serwisu", "root", 3, 3, 0, null));

    @Mock
    private AnnouncementService announcementService;

    private AdminAnnouncementsViewController controller;

    private final ExtendedModelMap model = new ExtendedModelMap();
    private final RedirectAttributesModelMap redirectAttributes = new RedirectAttributesModelMap();
    private final AnnouncementForm form = new AnnouncementForm();
    private final BindingResult bindingResult = new BeanPropertyBindingResult(form, AdminAnnouncementsViewController.FORM);

    @BeforeEach
    void setUp() {
        controller = new AdminAnnouncementsViewController(announcementService);
        ReflectionTestUtils.setField(controller, "timeZone", WARSAW);
    }

    private void givenPageData() {
        when(announcementService.recipientCount()).thenReturn(3L);
        when(announcementService.history()).thenReturn(HISTORY);
    }

    private void assertPageModel() {
        assertThat(model)
                .containsEntry("recipientCount", 3L)
                .containsEntry("announcements", HISTORY)
                .containsEntry("timeZone", WARSAW)
                .containsEntry("maxSubjectLength", AnnouncementForm.MAX_SUBJECT_LENGTH)
                .containsEntry("maxBodyLength", AnnouncementForm.MAX_BODY_LENGTH);
    }

    @Test
    void everyMessageKeyExists() {
        assertThat(MessageKeys.all()).contains("admin.announcements.title", "admin.announcements.queued",
                "admin.announcements.tooSoon", "admin.announcements.inProgress",
                "NotBlank.announcementForm.subject", "Size.announcementForm.subject", "Pattern.announcementForm.subject",
                "NotBlank.announcementForm.body", "Size.announcementForm.body", "AssertTrue.announcementForm.confirmed");
    }

    @Nested
    class Announcements {

        @Test
        void showsBlankFormRecipientCountAndHistory() {
            givenPageData();

            assertThat(controller.announcements(model)).isEqualTo("admin/announcements");

            assertPageModel();
            assertThat(model.get(AdminAnnouncementsViewController.FORM)).isEqualTo(new AnnouncementForm());
        }
    }

    @Nested
    class Send {

        @Test
        void queuesValidMessageAndRedirects() {
            when(announcementService.queue(form, "root")).thenReturn(AnnouncementService.QueueResult.QUEUED);

            String view = controller.send(form, bindingResult, model, ADMIN, redirectAttributes);

            assertThat(view).isEqualTo("redirect:/admin/announcements");
            verify(announcementService).queue(form, "root");
            assertThat(Map.<String, Object>copyOf(redirectAttributes.getFlashAttributes()))
                    .containsEntry("adminMessage", "admin.announcements.queued")
                    .containsEntry("adminSuccess", true);
        }

        @Test
        void showsFormErrorWhenAnotherMessageWasJustQueued() {
            givenPageData();
            when(announcementService.queue(form, "root")).thenReturn(AnnouncementService.QueueResult.TOO_SOON);

            assertThat(controller.send(form, bindingResult, model, ADMIN, redirectAttributes)).isEqualTo("admin/announcements");

            assertPageModel();
            assertThat(bindingResult.getGlobalErrors()).singleElement().satisfies(error -> {
                assertThat(error.getCode()).isEqualTo("admin.announcements.tooSoon");
                assertThat(error.getArguments()).containsExactly(10L);
            });
            assertThat(redirectAttributes.getFlashAttributes()).isEmpty();
        }

        @Test
        void showsFormAgainWhenInvalid() {
            givenPageData();
            bindingResult.rejectValue("confirmed", "AssertTrue");

            assertThat(controller.send(form, bindingResult, model, ADMIN, redirectAttributes)).isEqualTo("admin/announcements");

            assertPageModel();
            verify(announcementService, never()).queue(any(), anyString());
        }
    }
}

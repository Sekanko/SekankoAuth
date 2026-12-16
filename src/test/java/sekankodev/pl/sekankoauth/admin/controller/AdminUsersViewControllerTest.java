package sekankodev.pl.sekankoauth.admin.controller;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap;
import sekankodev.pl.sekankoauth.MessageKeys;
import sekankodev.pl.sekankoauth.admin.service.AdminUserService.BlockResult;
import sekankodev.pl.sekankoauth.admin.service.AdminUserService;

import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AdminUsersViewControllerTest {
    private static final UUID ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final Authentication ADMIN = UsernamePasswordAuthenticationToken.authenticated("root", null, List.of());

    @Mock
    private AdminUserService adminUserService;

    @InjectMocks
    private AdminUsersViewController controller;

    @Nested
    class Block {
        private final RedirectAttributesModelMap redirectAttributes = new RedirectAttributesModelMap();

        @ParameterizedTest
        @CsvSource({
                "CHANGED,         admin.users.blocked,        true",
                "NOT_FOUND,       admin.users.notFound,       false",
                "ADMIN_ACCOUNT,   admin.users.adminAccount,   false",
                "REASON_REQUIRED, admin.users.reasonRequired, false",
                "REASON_TOO_LONG, admin.users.reasonTooLong, false"
        })
        void redirectsWithResultMessage(BlockResult result, String messageKey, boolean success) {
            when(adminUserService.block(ID, "root", "spam")).thenReturn(result);

            assertThat(controller.block(ID, "spam", null, null, ADMIN, redirectAttributes)).isEqualTo("redirect:/admin/users");

            assertThat(redirectAttributes.getFlashAttributes().get("adminMessage")).isEqualTo(messageKey);
            assertThat(redirectAttributes.getFlashAttributes().get("adminSuccess")).isEqualTo(success);
            assertThat(MessageKeys.all()).contains(messageKey);
        }

        @Test
        void passesReasonAndKeepsSearch() {
            when(adminUserService.block(ID, "root", "spam")).thenReturn(BlockResult.CHANGED);

            assertThat(controller.block(ID, "spam", "jan kowalski", null, ADMIN, redirectAttributes))
                    .isEqualTo("redirect:/admin/users?q=jan%20kowalski");

            verify(adminUserService).block(ID, "root", "spam");
        }

        @Test
        void returnsToTheAccountPageWhenStartedThere() {
            when(adminUserService.block(ID, "root", "spam")).thenReturn(BlockResult.CHANGED);

            assertThat(controller.block(ID, "spam", "jan", "detail", ADMIN, redirectAttributes))
                    .isEqualTo("redirect:/admin/users/" + ID);
        }

        @Test
        void ignoresAnyOtherReturnTarget() {
            when(adminUserService.block(ID, "root", "spam")).thenReturn(BlockResult.CHANGED);

            assertThat(controller.block(ID, "spam", null, "https://evil.example", ADMIN, redirectAttributes))
                    .isEqualTo("redirect:/admin/users");
        }
    }

    @Nested
    class Unblock {

        @Test
        void redirectsWithSuccessMessage() {
            RedirectAttributesModelMap redirectAttributes = new RedirectAttributesModelMap();
            when(adminUserService.unblock(ID, "root")).thenReturn(BlockResult.CHANGED);

            assertThat(controller.unblock(ID, null, null, ADMIN, redirectAttributes)).isEqualTo("redirect:/admin/users");

            assertThat(redirectAttributes.getFlashAttributes().get("adminMessage")).isEqualTo("admin.users.unblocked");
            assertThat(MessageKeys.all()).contains("admin.users.unblocked");
        }

        @Test
        void returnsToTheAccountPageWhenStartedThere() {
            when(adminUserService.unblock(ID, "root")).thenReturn(BlockResult.CHANGED);

            assertThat(controller.unblock(ID, null, "detail", ADMIN, new RedirectAttributesModelMap()))
                    .isEqualTo("redirect:/admin/users/" + ID);
        }
    }
}

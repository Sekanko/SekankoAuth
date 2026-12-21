package sekankodev.pl.sekankoauth.admin.controller;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.ui.ExtendedModelMap;
import org.springframework.validation.BeanPropertyBindingResult;
import org.springframework.validation.BindingResult;
import org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap;
import sekankodev.pl.sekankoauth.MessageKeys;
import sekankodev.pl.sekankoauth.admin.dto.AdminClientForm;
import sekankodev.pl.sekankoauth.admin.dto.AdminClientRow;
import sekankodev.pl.sekankoauth.admin.service.AdminClientService.FieldProblem;
import sekankodev.pl.sekankoauth.admin.service.AdminClientService.SaveResult;
import sekankodev.pl.sekankoauth.admin.service.AdminClientService.SecretResult;
import sekankodev.pl.sekankoauth.admin.service.AdminClientService.SecretStatus;
import sekankodev.pl.sekankoauth.admin.service.AdminClientService.Status;
import sekankodev.pl.sekankoauth.admin.service.AdminClientService;
import sekankodev.pl.sekankoauth.role.Role;
import sekankodev.pl.sekankoauth.role.RoleRepository;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AdminClientsViewControllerTest {
    private static final Authentication ADMIN = UsernamePasswordAuthenticationToken.authenticated("root", null, List.of());
    private static final AdminClientForm FORM = AdminClientForm.blank();

    @Mock
    private AdminClientService adminClientService;
    @Mock
    private RoleRepository roleRepository;

    @InjectMocks
    private AdminClientsViewController controller;

    private final ExtendedModelMap model = new ExtendedModelMap();
    private final RedirectAttributesModelMap redirectAttributes = new RedirectAttributesModelMap();
    private final BindingResult bindingResult = new BeanPropertyBindingResult(FORM, AdminClientsViewController.FORM);

    private void assertFlash(String message, boolean success) {
        assertThat(Map.<String, Object>copyOf(redirectAttributes.getFlashAttributes()))
                .containsEntry("adminMessage", message)
                .containsEntry("adminSuccess", success);
        assertThat(MessageKeys.all()).contains(message);
    }

    private static Role role(String name) {
        Role role = new Role();
        role.setName(name);
        return role;
    }

    @Test
    void everyValidationMessageExists() {
        assertThat(MessageKeys.all()).contains("admin.clients.error.clientId", "admin.clients.error.clientIdTaken",
                "admin.clients.error.clientIdIsLogin", "admin.clients.error.clientName", "admin.clients.error.redirectUrisRequired",
                "admin.clients.error.uri", "admin.clients.error.scope", "admin.clients.error.role");
    }

    @Nested
    class Clients {

        @Test
        void listsClients() {
            List<AdminClientRow> rows = List.of(new AdminClientRow("hub", "Hub", true, false, Set.of("openid"), null, null));
            when(adminClientService.list()).thenReturn(rows);

            assertThat(controller.clients(model)).isEqualTo("admin/clients");

            assertThat(model).containsEntry("clients", rows);
        }
    }

    @Nested
    class NewClient {

        @Test
        void showsBlankFormWithRoleNamesSorted() {
            when(roleRepository.findAll()).thenReturn(List.of(role("ROLE_USER"), role("ROLE_ADMIN")));

            assertThat(controller.newClient(model)).isEqualTo("admin/client-form");

            assertThat(model)
                    .containsEntry("clientForm", AdminClientForm.blank())
                    .containsEntry("creating", true)
                    .containsEntry("roleNames", List.of("ROLE_ADMIN", "ROLE_USER"));
        }
    }

    @Nested
    class Create {

        @Test
        void showsGeneratedSecretOnceInFlashAttributes() {
            when(adminClientService.create(FORM, "root")).thenReturn(new SaveResult(Status.SAVED, List.of(), "s3cret"));

            assertThat(controller.create(FORM, bindingResult, model, ADMIN, redirectAttributes)).isEqualTo("redirect:/admin/clients");

            assertFlash("admin.clients.created", true);
            assertThat(Map.<String, Object>copyOf(redirectAttributes.getFlashAttributes())).containsEntry("clientSecret", "s3cret");
            assertThat(redirectAttributes.asMap()).doesNotContainKey("clientSecret");
        }

        @Test
        void publicClientHasNoSecretToShow() {
            when(adminClientService.create(FORM, "root")).thenReturn(new SaveResult(Status.SAVED, List.of(), null));

            controller.create(FORM, bindingResult, model, ADMIN, redirectAttributes);

            assertThat(Map.<String, Object>copyOf(redirectAttributes.getFlashAttributes())).doesNotContainKey("clientSecret");
        }

        @Test
        void redisplaysTheFormWithFieldErrors() {
            when(adminClientService.create(FORM, "root")).thenReturn(new SaveResult(Status.INVALID,
                    List.of(new FieldProblem("clientName", "admin.clients.error.clientName")), null));
            when(roleRepository.findAll()).thenReturn(List.of());

            assertThat(controller.create(FORM, bindingResult, model, ADMIN, redirectAttributes)).isEqualTo("admin/client-form");

            assertThat(bindingResult.getFieldError("clientName").getCode()).isEqualTo("admin.clients.error.clientName");
            assertThat(MessageKeys.all()).contains("admin.clients.error.clientName");
            assertThat(model).containsEntry("creating", true);
        }
    }

    @Nested
    class Edit {

        @Test
        void showsTheClientForm() {
            when(adminClientService.find("hub")).thenReturn(Optional.of(FORM));
            when(roleRepository.findAll()).thenReturn(List.of());

            assertThat(controller.edit("hub", model, redirectAttributes)).isEqualTo("admin/client-form");

            assertThat(model).containsEntry("clientForm", FORM).containsEntry("creating", false).containsEntry("clientId", "hub");
        }

        @Test
        void redirectsForUnknownClient() {
            when(adminClientService.find("nope")).thenReturn(Optional.empty());

            assertThat(controller.edit("nope", model, redirectAttributes)).isEqualTo("redirect:/admin/clients");

            assertFlash("admin.clients.notFound", false);
        }
    }

    @Nested
    class Update {

        @Test
        void redirectsWithSuccessMessage() {
            when(adminClientService.update("hub", FORM, "root")).thenReturn(new SaveResult(Status.SAVED, List.of(), null));

            assertThat(controller.update("hub", FORM, bindingResult, model, ADMIN, redirectAttributes)).isEqualTo("redirect:/admin/clients");

            assertFlash("admin.clients.updated", true);
        }

        @Test
        void redirectsForUnknownClient() {
            when(adminClientService.update("hub", FORM, "root")).thenReturn(new SaveResult(Status.NOT_FOUND, List.of(), null));

            controller.update("hub", FORM, bindingResult, model, ADMIN, redirectAttributes);

            assertFlash("admin.clients.notFound", false);
        }

        @Test
        void redisplaysTheFormWithFieldErrors() {
            when(adminClientService.update("hub", FORM, "root")).thenReturn(new SaveResult(Status.INVALID,
                    List.of(new FieldProblem("redirectUris", "admin.clients.error.uri")), null));
            when(roleRepository.findAll()).thenReturn(List.of());

            assertThat(controller.update("hub", FORM, bindingResult, model, ADMIN, redirectAttributes)).isEqualTo("admin/client-form");

            assertThat(bindingResult.hasFieldErrors("redirectUris")).isTrue();
            assertThat(model).containsEntry("creating", false).containsEntry("clientId", "hub");
        }
    }

    @Nested
    class ResetSecret {

        @Test
        void showsNewSecretOnce() {
            when(adminClientService.resetSecret("hub", "root")).thenReturn(new SecretResult(SecretStatus.RESET, "n3w"));

            assertThat(controller.resetSecret("hub", ADMIN, redirectAttributes)).isEqualTo("redirect:/admin/clients");

            assertFlash("admin.clients.secretReset", true);
            assertThat(Map.<String, Object>copyOf(redirectAttributes.getFlashAttributes()))
                    .containsEntry("clientSecret", "n3w").containsEntry("secretClientId", "hub");
        }

        @Test
        void explainsWhyAPublicClientHasNone() {
            when(adminClientService.resetSecret("hub", "root")).thenReturn(new SecretResult(SecretStatus.PUBLIC_CLIENT, null));

            controller.resetSecret("hub", ADMIN, redirectAttributes);

            assertFlash("admin.clients.publicNoSecret", false);
            assertThat(Map.<String, Object>copyOf(redirectAttributes.getFlashAttributes())).doesNotContainKey("clientSecret");
        }

        @Test
        void reportsUnknownClient() {
            when(adminClientService.resetSecret("hub", "root")).thenReturn(new SecretResult(SecretStatus.NOT_FOUND, null));

            controller.resetSecret("hub", ADMIN, redirectAttributes);

            assertFlash("admin.clients.notFound", false);
        }
    }

    @Nested
    class Disable {

        @Test
        void disablesTheClient() {
            when(adminClientService.setDisabled("hub", true, "root")).thenReturn(true);

            assertThat(controller.disable("hub", ADMIN, redirectAttributes)).isEqualTo("redirect:/admin/clients");

            assertFlash("admin.clients.disabled", true);
        }

        @Test
        void reportsUnknownClient() {
            when(adminClientService.setDisabled("hub", true, "root")).thenReturn(false);

            controller.disable("hub", ADMIN, redirectAttributes);

            assertFlash("admin.clients.notFound", false);
        }
    }

    @Nested
    class Enable {

        @Test
        void enablesTheClient() {
            when(adminClientService.setDisabled("hub", false, "root")).thenReturn(true);

            assertThat(controller.enable("hub", ADMIN, redirectAttributes)).isEqualTo("redirect:/admin/clients");

            assertFlash("admin.clients.enabled", true);
            verify(adminClientService).setDisabled("hub", false, "root");
        }
    }
}

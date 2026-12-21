package sekankodev.pl.sekankoauth.admin.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import sekankodev.pl.sekankoauth.admin.dto.AdminClientForm;
import sekankodev.pl.sekankoauth.admin.service.AdminClientService.SaveResult;
import sekankodev.pl.sekankoauth.admin.service.AdminClientService.SecretResult;
import sekankodev.pl.sekankoauth.admin.service.AdminClientService;
import sekankodev.pl.sekankoauth.role.Role;
import sekankodev.pl.sekankoauth.role.RoleRepository;

import java.util.List;

/**
 * OAuth2 clients in the admin panel ({@code /admin/**} requires the admin role, see SecurityConfig).
 * A generated client secret is passed to the next page as a flash attribute: it is shown once and exists nowhere in
 * plain text after that.
 */
@Controller
@RequiredArgsConstructor
public class AdminClientsViewController {
    static final String CLIENTS_URL = "/admin/clients";
    static final String NEW_CLIENT_URL = CLIENTS_URL + "/new";
    static final String CLIENT_URL = CLIENTS_URL + "/{clientId}";

    static final String FORM = "clientForm";

    private static final String LIST_VIEW = "admin/clients";
    private static final String FORM_VIEW = "admin/client-form";
    private static final String REDIRECT_TO_LIST = "redirect:" + CLIENTS_URL;

    private final AdminClientService adminClientService;
    private final RoleRepository roleRepository;

    @GetMapping(CLIENTS_URL)
    public String clients(Model model) {
        model.addAttribute("clients", adminClientService.list());
        return LIST_VIEW;
    }

    @GetMapping(NEW_CLIENT_URL)
    public String newClient(Model model) {
        model.addAttribute(FORM, AdminClientForm.blank());
        return form(model, true, null);
    }

    @PostMapping(CLIENTS_URL)
    public String create(@ModelAttribute(FORM) AdminClientForm form, BindingResult bindingResult, Model model,
                         Authentication authentication, RedirectAttributes redirectAttributes) {
        SaveResult result = adminClientService.create(form, authentication.getName());
        if (result.status() == AdminClientService.Status.INVALID) {
            result.problems().forEach(problem -> bindingResult.rejectValue(problem.field(), problem.messageKey()));
            return form(model, true, null);
        }
        flash(redirectAttributes, "admin.clients.created", true);
        showSecretOnce(redirectAttributes, form.getClientId(), result.secret());
        return REDIRECT_TO_LIST;
    }

    @GetMapping(CLIENT_URL + "/edit")
    public String edit(@PathVariable String clientId, Model model, RedirectAttributes redirectAttributes) {
        AdminClientForm form = adminClientService.find(clientId).orElse(null);
        if (form == null) {
            flash(redirectAttributes, "admin.clients.notFound", false);
            return REDIRECT_TO_LIST;
        }
        model.addAttribute(FORM, form);
        return form(model, false, clientId);
    }

    @PostMapping(CLIENT_URL)
    public String update(@PathVariable String clientId, @ModelAttribute(FORM) AdminClientForm form,
                         BindingResult bindingResult, Model model, Authentication authentication,
                         RedirectAttributes redirectAttributes) {
        SaveResult result = adminClientService.update(clientId, form, authentication.getName());
        switch (result.status()) {
            case INVALID -> {
                result.problems().forEach(problem -> bindingResult.rejectValue(problem.field(), problem.messageKey()));
                return form(model, false, clientId);
            }
            case NOT_FOUND -> flash(redirectAttributes, "admin.clients.notFound", false);
            case SAVED -> flash(redirectAttributes, "admin.clients.updated", true);
        }
        return REDIRECT_TO_LIST;
    }

    @PostMapping(CLIENT_URL + "/secret")
    public String resetSecret(@PathVariable String clientId, Authentication authentication, RedirectAttributes redirectAttributes) {
        SecretResult result = adminClientService.resetSecret(clientId, authentication.getName());
        switch (result.status()) {
            case RESET -> {
                flash(redirectAttributes, "admin.clients.secretReset", true);
                showSecretOnce(redirectAttributes, clientId, result.secret());
            }
            case PUBLIC_CLIENT -> flash(redirectAttributes, "admin.clients.publicNoSecret", false);
            case NOT_FOUND -> flash(redirectAttributes, "admin.clients.notFound", false);
        }
        return REDIRECT_TO_LIST;
    }

    @PostMapping(CLIENT_URL + "/disable")
    public String disable(@PathVariable String clientId, Authentication authentication, RedirectAttributes redirectAttributes) {
        return setDisabled(clientId, true, "admin.clients.disabled", authentication, redirectAttributes);
    }

    @PostMapping(CLIENT_URL + "/enable")
    public String enable(@PathVariable String clientId, Authentication authentication, RedirectAttributes redirectAttributes) {
        return setDisabled(clientId, false, "admin.clients.enabled", authentication, redirectAttributes);
    }

    private String setDisabled(String clientId, boolean disabled, String successMessage, Authentication authentication,
                               RedirectAttributes redirectAttributes) {
        boolean found = adminClientService.setDisabled(clientId, disabled, authentication.getName());
        flash(redirectAttributes, found ? successMessage : "admin.clients.notFound", found);
        return REDIRECT_TO_LIST;
    }

    /**
     * @param clientId {@code null} when creating
     */
    private String form(Model model, boolean creating, String clientId) {
        List<String> roleNames = roleRepository.findAll().stream().map(Role::getName).sorted().toList();
        model.addAttribute("creating", creating);
        model.addAttribute("clientId", clientId);
        model.addAttribute("roleNames", roleNames);
        return FORM_VIEW;
    }

    private static void showSecretOnce(RedirectAttributes redirectAttributes, String clientId, String secret) {
        if (secret != null) {
            redirectAttributes.addFlashAttribute("secretClientId", clientId);
            redirectAttributes.addFlashAttribute("clientSecret", secret);
        }
    }

    private static void flash(RedirectAttributes redirectAttributes, String message, boolean success) {
        redirectAttributes.addFlashAttribute("adminMessage", message);
        redirectAttributes.addFlashAttribute("adminSuccess", success);
    }
}

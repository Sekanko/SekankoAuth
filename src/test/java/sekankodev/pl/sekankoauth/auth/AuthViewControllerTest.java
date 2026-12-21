package sekankodev.pl.sekankoauth.auth;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.propertyeditors.StringTrimmerEditor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.web.WebAttributes;
import org.springframework.ui.ExtendedModelMap;
import org.springframework.validation.BeanPropertyBindingResult;
import org.springframework.validation.BindingResult;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.WebDataBinder;
import sekankodev.pl.sekankoauth.MessageKeys;
import sekankodev.pl.sekankoauth.user.service.UserRegistrationService;
import sekankodev.pl.sekankoauth.user.dto.RegisterRequest;
import sekankodev.pl.sekankoauth.user.exception.UserAlreadyExistsException;

import java.beans.PropertyEditor;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

@ExtendWith(MockitoExtension.class)
class AuthViewControllerTest {
    private static final String REDIRECT_TO_ACCOUNT = "redirect:/account";

    @Mock
    private UserRegistrationService registrationService;

    @InjectMocks
    private AuthViewController controller;

    private static Authentication loggedIn() {
        return UsernamePasswordAuthenticationToken.authenticated("johnny", null, AuthorityUtils.createAuthorityList("ROLE_USER"));
    }

    private static Authentication anonymous() {
        return new AnonymousAuthenticationToken("key", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
    }

    /**
     * Not logged in: no authentication at all, an anonymous one, or an unauthenticated token.
     */
    static Stream<Arguments> notLoggedIn() {
        return Stream.of(
                arguments("null", null),
                arguments("anonymous", anonymous()),
                arguments("unauthenticated", UsernamePasswordAuthenticationToken.unauthenticated("johnny", "secret"))
        );
    }

    @Nested
    class TrimRegisterForm {
        private final WebDataBinder binder = new WebDataBinder(null, AuthViewController.REGISTER_FORM);

        private PropertyEditor editorFor(String field) {
            controller.trimRegisterForm(binder);
            return binder.findCustomEditor(String.class, field);
        }

        @ParameterizedTest
        @ValueSource(strings = {"login", "username", "email"})
        void trimsTextFields(String field) {
            PropertyEditor editor = editorFor(field);

            assertThat(editor).isInstanceOf(StringTrimmerEditor.class);
            editor.setAsText("  johnny  ");
            assertThat(editor.getValue()).isEqualTo("johnny");
        }

        @ParameterizedTest
        @ValueSource(strings = {"login", "username", "email"})
        void turnsBlankIntoNull(String field) {
            PropertyEditor editor = editorFor(field);

            editor.setAsText("   ");
            assertThat(editor.getValue()).isNull();
        }

        @Test
        void leavesPasswordUntouched() {
            // leading/trailing spaces are part of a password
            assertThat(editorFor("password")).isNull();
        }
    }

    @Nested
    class Home {

        @Test
        void sendsLoggedInUserToAccount() {
            assertThat(controller.home(loggedIn())).isEqualTo(REDIRECT_TO_ACCOUNT);
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("sekankodev.pl.sekankoauth.auth.AuthViewControllerTest#notLoggedIn")
        void sendsOthersToLogin(String description, Authentication authentication) {
            assertThat(controller.home(authentication)).isEqualTo("redirect:/login");
        }
    }

    @Nested
    class LoginPage {
        private final MockHttpServletRequest request = new MockHttpServletRequest();
        private final ExtendedModelMap model = new ExtendedModelMap();

        private String loginPage() {
            return controller.loginPage(anonymous(), request, model);
        }

        @Test
        void redirectsLoggedInUserToAccount() {
            assertThat(controller.loginPage(loggedIn(), request, model)).isEqualTo(REDIRECT_TO_ACCOUNT);
            assertThat(model).isEmpty();
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("sekankodev.pl.sekankoauth.auth.AuthViewControllerTest#notLoggedIn")
        void showsLoginPageWithoutError(String description, Authentication authentication) {
            assertThat(controller.loginPage(authentication, request, model)).isEqualTo("auth/login");
            assertThat(model).doesNotContainKey("loginError");
        }

        @Test
        void showsMessageForSavedException() {
            request.setParameter("error", "");
            MockHttpSession session = new MockHttpSession();
            session.setAttribute(WebAttributes.AUTHENTICATION_EXCEPTION, new BadCredentialsException("bad"));
            request.setSession(session);

            assertThat(loginPage()).isEqualTo("auth/login");
            assertThat(model).containsEntry("loginError", "login.error.badCredentials");
        }

        @Test
        void showsMessageOnlyOnce() {
            request.setParameter("error", "");
            MockHttpSession session = new MockHttpSession();
            session.setAttribute(WebAttributes.AUTHENTICATION_EXCEPTION, new DisabledException("disabled"));
            request.setSession(session);

            loginPage();

            assertThat(session.getAttribute(WebAttributes.AUTHENTICATION_EXCEPTION)).isNull();
            ExtendedModelMap refreshed = new ExtendedModelMap();
            controller.loginPage(anonymous(), request, refreshed);
            assertThat(refreshed).containsEntry("loginError", "login.error.generic");
        }

        @Test
        void showsGenericMessageWithoutSession() {
            // ?error typed by hand, or the session expired
            request.setParameter("error", "");

            loginPage();

            assertThat(model).containsEntry("loginError", "login.error.generic");
            assertThat(request.getSession(false)).isNull();
        }

        @Test
        void showsGenericMessageForUnexpectedSessionValue() {
            request.setParameter("error", "");
            MockHttpSession session = new MockHttpSession();
            session.setAttribute(WebAttributes.AUTHENTICATION_EXCEPTION, "not an exception");
            request.setSession(session);

            loginPage();

            assertThat(model).containsEntry("loginError", "login.error.generic");
            assertThat(session.getAttribute(WebAttributes.AUTHENTICATION_EXCEPTION)).isNull();
        }

        @Test
        void doesNotConsumeExceptionWithoutErrorParameter() {
            MockHttpSession session = new MockHttpSession();
            BadCredentialsException saved = new BadCredentialsException("bad");
            session.setAttribute(WebAttributes.AUTHENTICATION_EXCEPTION, saved);
            request.setSession(session);

            loginPage();

            assertThat(model).doesNotContainKey("loginError");
            assertThat(session.getAttribute(WebAttributes.AUTHENTICATION_EXCEPTION)).isSameAs(saved);
        }
    }

    @Nested
    class RegisterPage {
        private final ExtendedModelMap model = new ExtendedModelMap();

        @Test
        void redirectsLoggedInUserToAccount() {
            assertThat(controller.registerPage(loggedIn(), model)).isEqualTo(REDIRECT_TO_ACCOUNT);
            assertThat(model).isEmpty();
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("sekankodev.pl.sekankoauth.auth.AuthViewControllerTest#notLoggedIn")
        void showsEmptyForm(String description, Authentication authentication) {
            assertThat(controller.registerPage(authentication, model)).isEqualTo("auth/register");
            assertThat(model).containsEntry(AuthViewController.REGISTER_FORM, new RegisterRequest(null, null, null, null, false));
        }
    }

    @Nested
    class Register {
        private final RegisterRequest form = new RegisterRequest("johnny", "secret123", null, "john@example.com", true);
        private final BindingResult bindingResult = new BeanPropertyBindingResult(form, AuthViewController.REGISTER_FORM);

        @Test
        void registersAndRedirectsToLogin() {
            assertThat(controller.register(form, bindingResult)).isEqualTo("redirect:/login?registered");

            verify(registrationService).register(form);
            assertThat(bindingResult.hasErrors()).isFalse();
        }

        @Test
        void showsFormAgainOnValidationErrors() {
            bindingResult.addError(new FieldError(AuthViewController.REGISTER_FORM, "login", "Login cannot be blank"));

            assertThat(controller.register(form, bindingResult)).isEqualTo("auth/register");

            verifyNoInteractions(registrationService);
        }

        @Test
        void showsGlobalErrorWhenUserExists() {
            doThrow(new UserAlreadyExistsException()).when(registrationService).register(form);

            assertThat(controller.register(form, bindingResult)).isEqualTo("auth/register");

            assertThat(bindingResult.getGlobalErrors()).singleElement().satisfies(error -> {
                assertThat(error.getCode()).isEqualTo("register.error.userAlreadyExists");
                assertThat(error.getDefaultMessage()).isEqualTo("Login, username or email is already in use");
            });
            // the message does not point at a field, so it does not reveal which one is taken
            assertThat(bindingResult.getFieldErrors()).isEmpty();
            assertThat(MessageKeys.all()).contains("register.error.userAlreadyExists");
        }

        @Test
        void propagatesOtherErrors() {
            IllegalStateException unexpected = new IllegalStateException("db down");
            doThrow(unexpected).when(registrationService).register(any());

            assertThatThrownBy(() -> controller.register(form, bindingResult)).isSameAs(unexpected);
        }
    }
}

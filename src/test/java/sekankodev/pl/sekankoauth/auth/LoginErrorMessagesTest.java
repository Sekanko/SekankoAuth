package sekankodev.pl.sekankoauth.auth;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.security.authentication.AccountExpiredException;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.CredentialsExpiredException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.authentication.InternalAuthenticationServiceException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import sekankodev.pl.sekankoauth.MessageKeys;
import sekankodev.pl.sekankoauth.discord.model.DiscordErrorCodes;

import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.params.provider.Arguments.arguments;

class LoginErrorMessagesTest {

    private static OAuth2AuthenticationException oauth2(String errorCode) {
        return new OAuth2AuthenticationException(new OAuth2Error(errorCode));
    }

    static Stream<Arguments> exceptionsAndKeys() {
        return Stream.of(
                arguments(null, "login.error.generic"),
                arguments(new BadCredentialsException("bad"), "login.error.badCredentials"),
                // same message as a wrong password, so the page does not reveal which logins exist
                arguments(new UsernameNotFoundException("missing"), "login.error.badCredentials"),
                arguments(new DisabledException("disabled"), "login.error.accountInactive"),
                arguments(new LockedException("locked"), "login.error.accountInactive"),
                arguments(new AccountExpiredException("expired"), "login.error.accountInactive"),
                arguments(new CredentialsExpiredException("expired"), "login.error.credentialsExpired"),
                arguments(new InternalAuthenticationServiceException("db down"), "login.error.generic"),
                arguments(new AuthenticationServiceException("other"), "login.error.generic"),
                arguments(new InsufficientAuthenticationException("other"), "login.error.generic"),

                arguments(oauth2(DiscordErrorCodes.EMAIL_IN_USE), "login.error.discord.emailInUse"),
                arguments(oauth2(DiscordErrorCodes.INVALID_USER_INFO), "login.error.discord.invalidUserInfo"),
                arguments(oauth2(DiscordErrorCodes.ACCOUNT_CONFLICT), "login.error.discord.accountConflict"),
                arguments(oauth2(DiscordErrorCodes.ACCOUNT_DISABLED), "login.error.accountInactive"),
                arguments(oauth2(OAuth2ErrorCodes.ACCESS_DENIED), "login.error.discord.cancelled"),
                arguments(oauth2(DiscordErrorCodes.LOGIN_FAILED), "login.error.discord.failed"),
                arguments(oauth2(DiscordErrorCodes.MISSING_LOCAL_LOGIN), "login.error.discord.failed"),
                arguments(oauth2("invalid_user_info_response"), "login.error.discord.failed"),
                arguments(oauth2("some_unknown_code"), "login.error.discord.failed")
        );
    }

    @ParameterizedTest(name = "{0} -> {1}")
    @MethodSource("exceptionsAndKeys")
    void mapsExceptionToMessageKey(AuthenticationException exception, String expectedKey) {
        assertThat(LoginErrorMessages.resolve(exception)).isEqualTo(expectedKey);
    }

    @ParameterizedTest(name = "{1} exists")
    @MethodSource("exceptionsAndKeys")
    void everyReturnedKeyHasAMessage(AuthenticationException exception, String expectedKey) {
        assertThat(MessageKeys.all()).contains(LoginErrorMessages.resolve(exception));
    }
}

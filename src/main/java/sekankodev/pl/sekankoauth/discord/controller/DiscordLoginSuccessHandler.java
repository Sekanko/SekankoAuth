package sekankodev.pl.sekankoauth.discord.controller;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.stereotype.Component;
import sekankodev.pl.sekankoauth.discord.model.DiscordErrorCodes;
import sekankodev.pl.sekankoauth.discord.model.DiscordLinkRequest;
import sekankodev.pl.sekankoauth.discord.service.DiscordOAuth2Service;

import java.io.IOException;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * After linking Discord to the logged-in account ({@link DiscordLinkRequest}) goes back to /account,
 * otherwise to the saved authorization request.
 * <p>
 * Replaces the Discord {@link OAuth2AuthenticationToken} with a local authentication whose principal is a plain
 * {@link User}. The authorization server serializes the principal into oauth2_authorization with an allowlist
 * of Spring Security classes, so custom principal types cannot be stored there.
 */
@Slf4j
@Component
public class DiscordLoginSuccessHandler extends SavedRequestAwareAuthenticationSuccessHandler {
    private final SecurityContextRepository securityContextRepository;
    private final SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

    public DiscordLoginSuccessHandler(RequestCache requestCache, SecurityContextRepository securityContextRepository) {
        this.securityContextRepository = securityContextRepository;
        setRequestCache(requestCache);
        setDefaultTargetUrl("/");
    }

    @Override
    public void onAuthenticationSuccess(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication
    ) throws ServletException, IOException {
        boolean linking = DiscordLinkRequest.finish(request);
        Authentication localAuth;
        try {
            localAuth = toLocalAuthentication(authentication);
        } catch (AuthenticationException ex) {
            // The filter saved the Discord token in the session before calling this handler. Remove it, otherwise
            // the user would stay logged in with it and it would end up in oauth2_authorization. The filter then
            // treats the exception as a failed login (redirect to /login?error).
            securityContextRepository.saveContext(securityContextHolderStrategy.createEmptyContext(), request, response);
            throw ex;
        }
        SecurityContext context = securityContextHolderStrategy.createEmptyContext();
        context.setAuthentication(localAuth);
        securityContextHolderStrategy.setContext(context);
        securityContextRepository.saveContext(context, request, response);

        if (linking && isLinked(authentication)) {
            DiscordLinkFlash.save(request, response, "account.discord.linked", true);
            clearAuthenticationAttributes(request);
            getRedirectStrategy().sendRedirect(request, response, DiscordLinkFlash.ACCOUNT_URL);
            return;
        }
        super.onAuthenticationSuccess(request, response, localAuth);
    }

    private static boolean isLinked(Authentication authentication) {
        return authentication instanceof OAuth2AuthenticationToken oauth
                && Boolean.TRUE.equals(oauth.getPrincipal().getAttribute(DiscordOAuth2Service.LINKED_ATTRIBUTE));
    }

    /**
     * Principal: local login (discord_&lt;id&gt;) + roles. Token authorities: roles + MFA factor authorities
     * (FactorGrantedAuthority, added by OAuth2LoginAuthenticationProvider). Discord attributes are deliberately dropped.
     */
    private static Authentication toLocalAuthentication(Authentication authentication) {
        if (!(authentication instanceof OAuth2AuthenticationToken oauth)
                || oauth.getPrincipal() == null
                || oauth.getPrincipal().getAttribute(DiscordOAuth2Service.LOCAL_LOGIN_ATTRIBUTE) == null) {
            // Never fall back to the original token: it is not on the Jackson allowlist of oauth2_authorization.
            log.error("Discord login without local user ({} missing), authentication type: {}",
                    DiscordOAuth2Service.LOCAL_LOGIN_ATTRIBUTE, authentication.getClass().getName());
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(DiscordErrorCodes.MISSING_LOCAL_LOGIN, "Discord login is not linked to a local account", null));
        }
        OAuth2User oauthUser = oauth.getPrincipal();
        User principal = new User(oauthUser.getName(), "", oauthUser.getAuthorities());

        Set<GrantedAuthority> authorities = new LinkedHashSet<>(principal.getAuthorities());
        authentication.getAuthorities().stream()
                .filter(FactorGrantedAuthority.class::isInstance)
                .forEach(authorities::add);
        if (authorities.stream().noneMatch(FactorGrantedAuthority.class::isInstance)) {
            authorities.add(FactorGrantedAuthority.fromAuthority(FactorGrantedAuthority.AUTHORIZATION_CODE_AUTHORITY));
        }

        UsernamePasswordAuthenticationToken localAuth =
                UsernamePasswordAuthenticationToken.authenticated(principal, null, authorities);
        localAuth.setDetails(authentication.getDetails());
        return localAuth;
    }
}

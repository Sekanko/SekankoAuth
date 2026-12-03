package sekankodev.pl.sekankoauth.config;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import sekankodev.pl.sekankoauth.records.SekankoUserDetails;

import java.io.IOException;
import java.util.LinkedHashSet;
import java.util.Set;

public class DiscordLoginSuccessHandler extends SavedRequestAwareAuthenticationSuccessHandler {
    private final SecurityContextRepository securityContextRepository = new HttpSessionSecurityContextRepository();

    public DiscordLoginSuccessHandler() {
        setDefaultTargetUrl("/");
    }

    @Override
    public void onAuthenticationSuccess(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication
    ) throws ServletException, IOException {
        Authentication localAuth = toLocalAuthentication(authentication);
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(localAuth);
        SecurityContextHolder.setContext(context);
        securityContextRepository.saveContext(context, request, response);
        super.onAuthenticationSuccess(request, response, localAuth);
    }

    private static Authentication toLocalAuthentication(Authentication authentication) {
        if (authentication instanceof OAuth2AuthenticationToken oauth
                && oauth.getPrincipal() instanceof SekankoUserDetails userDetails) {
            Set<GrantedAuthority> authorities = new LinkedHashSet<>(authentication.getAuthorities());
            authorities.addAll(userDetails.getAuthorities());
            boolean hasFactor = authorities.stream().anyMatch(FactorGrantedAuthority.class::isInstance);
            if (!hasFactor) {
                authorities.add(FactorGrantedAuthority.fromAuthority(FactorGrantedAuthority.AUTHORIZATION_CODE_AUTHORITY));
            }
            UsernamePasswordAuthenticationToken localAuth = UsernamePasswordAuthenticationToken.authenticated(
                    userDetails,
                    authentication.getCredentials(),
                    authorities
            );
            localAuth.setDetails(authentication.getDetails());
            return localAuth;
        }
        return authentication;
    }
}

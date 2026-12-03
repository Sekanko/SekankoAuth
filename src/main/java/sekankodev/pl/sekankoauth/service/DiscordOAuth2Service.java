package sekankodev.pl.sekankoauth.service;

import lombok.RequiredArgsConstructor;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;

import java.util.Map;

@Service
@RequiredArgsConstructor
public class DiscordOAuth2Service implements OAuth2UserService<OAuth2UserRequest, OAuth2User> {
    private final SekankoUserDetailService userDetailsService;
    private final DefaultOAuth2UserService delegate;


    @Override
    public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
        OAuth2User oAuth2User = delegate.loadUser(userRequest);
        Map<String, Object> attributes = oAuth2User.getAttributes();

        String id = oAuth2User.getAttribute("id");
        String username = oAuth2User.getAttribute("username");
        String global_name = oAuth2User.getAttribute("global_name");
        String email = oAuth2User.getAttribute("email");
        String avatar = oAuth2User.getAttribute("avatar");

        return userDetailsService.loadOrRegisterFromDiscord(id, username, global_name, email, avatar, attributes);
    }
}

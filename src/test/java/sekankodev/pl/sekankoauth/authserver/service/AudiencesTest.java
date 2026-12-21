package sekankodev.pl.sekankoauth.authserver.service;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class AudiencesTest {

    @Test
    void containsOnlyTheClientWithoutCustomScopes() {
        assertThat(Audiences.forAccessToken("hub", List.of("openid", "profile", "email"))).containsExactly("hub");
    }

    @Test
    void addsDistinctResourcesOfDottedScopesAfterTheClient() {
        assertThat(Audiences.forAccessToken("hub", List.of("openid", "hub.read", "shop.orders.write", "hub.write")))
                .containsExactly("hub", "shop");
    }

    @Test
    void doesNotDuplicateTheClientId() {
        assertThat(Audiences.forAccessToken("shop", List.of("shop.read", "hub.read"))).containsExactly("shop", "hub");
    }

    @Test
    void ignoresScopesWithoutAResourcePart() {
        assertThat(Audiences.forAccessToken("hub", List.of(".hidden", "plain"))).containsExactly("hub");
    }

    @Test
    void worksWithoutScopes() {
        assertThat(Audiences.forAccessToken("hub", List.of())).containsExactly("hub");
    }

    /**
     * The claim is serialized with the authorization by Jackson with a type allowlist; immutable JDK lists are refused
     * when the authorization is read back (/userinfo, refresh token grant).
     */
    @Test
    void returnsAPlainArrayList() {
        assertThat(Audiences.forAccessToken("hub", List.of("hub.read"))).isExactlyInstanceOf(java.util.ArrayList.class);
    }
}

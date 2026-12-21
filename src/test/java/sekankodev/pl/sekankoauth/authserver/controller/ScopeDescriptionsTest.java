package sekankodev.pl.sekankoauth.authserver.controller;

import org.junit.jupiter.api.Test;
import org.springframework.context.support.StaticMessageSource;

import java.util.List;
import java.util.Locale;

import static org.assertj.core.api.Assertions.assertThat;

class ScopeDescriptionsTest {

    @Test
    void usesTheMessageOfAKnownScopeAndTheRawNameOtherwise() {
        StaticMessageSource messages = new StaticMessageSource();
        messages.addMessage("scope.profile", Locale.ROOT, "Profil");
        ScopeDescriptions descriptions = new ScopeDescriptions(messages);

        assertThat(descriptions.describe(List.of("profile", "hub.read"), Locale.ROOT)).containsExactly(
                new ScopeDescriptions.ScopeView("profile", "Profil"),
                new ScopeDescriptions.ScopeView("hub.read", "hub.read"));
    }
}

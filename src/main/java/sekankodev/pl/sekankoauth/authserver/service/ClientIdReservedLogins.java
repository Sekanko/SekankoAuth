package sekankodev.pl.sekankoauth.authserver.service;

import lombok.RequiredArgsConstructor;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Component;
import sekankodev.pl.sekankoauth.user.service.ReservedLogins;

import java.util.Locale;

/**
 * A login equal to a registered {@code client_id} is reserved. The lookup in the repository is case-sensitive, so
 * the login is checked as typed and in lower case (client ids are normally lower case).
 */
@Component
@RequiredArgsConstructor
public class ClientIdReservedLogins implements ReservedLogins {
    private final RegisteredClientRepository clientRepository;

    @Override
    public boolean isReserved(String login) {
        return clientRepository.findByClientId(login) != null
                || clientRepository.findByClientId(login.toLowerCase(Locale.ROOT)) != null;
    }
}

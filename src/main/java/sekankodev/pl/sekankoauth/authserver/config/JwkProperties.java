package sekankodev.pl.sekankoauth.authserver.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.core.io.Resource;
import org.springframework.validation.annotation.Validated;

import java.util.List;

/**
 * Signing keys ({@code sekanko.jwt.*}) read from one PKCS12 keystore.
 * <p>
 * The FIRST key signs new tokens; all keys are published in the JWKS, so tokens signed with a previous key
 * stay verifiable until they expire. The alias is the key id ({@code kid}): it is stable, readable in the JWKS and
 * known without loading the keystore. Never reuse an alias for a different key, clients cache the JWKS by {@code kid}.
 *
 * @param keystore         any Spring resource, e.g. {@code classpath:sekanko-keys.p12} or {@code file:/etc/sekanko/keys.p12}
 * @param keystorePassword password of the keystore
 * @param keys             aliases and passwords of the private keys, the signing key first
 */
@Validated
@ConfigurationProperties("sekanko.jwt")
public record JwkProperties(
        @NotNull Resource keystore,
        @NotBlank String keystorePassword,
        @NotEmpty List<@Valid @NotNull Key> keys
) {
    public record Key(@NotBlank String alias, @NotBlank String password) {
    }

    public String signingKeyId() {
        return keys.getFirst().alias();
    }
}

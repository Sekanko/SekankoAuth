/**
 * Spring Security configuration of the application and the authorization server chains, password policy, security
 * headers and the filters that redirect users who must verify their e-mail or accept the terms; sub-packages cover
 * passkeys, rate limiting and login sessions.
 * <p>
 * Layer sub-packages: {@code config} (filter chains, headers, password policy and, in {@code passkey}, the other
 * Spring Security components) and {@code filter} (servlet filters); {@code passkey} and {@code session} are split the
 * same way into {@code config}, {@code filter}, {@code controller}, {@code service}, {@code repository},
 * {@code listener} and {@code event}.
 */
package sekankodev.pl.sekankoauth.security;

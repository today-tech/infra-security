/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.config.annotation.web.configurers.oauth2.client;

import infra.util.Assert;
import infra.util.StringUtils;

import java.util.function.Function;

import infra.security.authentication.AuthenticationProvider;
import infra.security.authentication.AuthenticationServiceException;
import infra.security.authentication.ProviderManager;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.oauth2.client.oidc.authentication.OidcIdTokenDecoderFactory;
import infra.security.oauth2.client.oidc.authentication.logout.OidcLogoutToken;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.OAuth2TokenValidator;
import infra.security.oauth2.jwt.BadJwtException;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.jwt.JwtDecoder;
import infra.security.oauth2.jwt.JwtDecoderFactory;
import infra.security.oauth2.jwt.JwtTypeValidator;
import infra.security.oauth2.jwt.JwtValidators;
import infra.security.oauth2.jwt.NimbusJwtDecoder;

/**
 * An {@link AuthenticationProvider} that authenticates an OIDC Logout Token; namely
 * deserializing it, verifying its signature, and validating its claims.
 *
 * <p>
 * Intended to be included in a
 * {@link ProviderManager}
 *
 * @author Josh Cummings
 * @see OidcLogoutAuthenticationToken
 * @see ProviderManager
 * @see <a target="_blank" href=
 * "https://openid.net/specs/openid-connect-backchannel-1_0.html">OIDC Back-Channel
 * Logout</a>
 */
final class OidcBackChannelLogoutAuthenticationProvider implements AuthenticationProvider {

  private JwtDecoderFactory<ClientRegistration> logoutTokenDecoderFactory;

  /**
   * Construct an {@link OidcBackChannelLogoutAuthenticationProvider}
   */
  OidcBackChannelLogoutAuthenticationProvider() {
    JwtTypeValidator type = new JwtTypeValidator("JWT", "logout+jwt");
    type.setAllowEmpty(true);
    Function<ClientRegistration, OAuth2TokenValidator<Jwt>> jwtValidator = (clientRegistration) -> JwtValidators
            .createDefaultWithValidators(type, new OidcBackChannelLogoutTokenValidator(clientRegistration));
    this.logoutTokenDecoderFactory = (clientRegistration) -> {
      String jwkSetUri = clientRegistration.getProviderDetails().getJwkSetUri();
      if (!StringUtils.hasText(jwkSetUri)) {
        OAuth2Error oauth2Error = new OAuth2Error("missing_signature_verifier",
                "Failed to find a Signature Verifier for Client Registration: '"
                        + clientRegistration.getRegistrationId()
                        + "'. Check to ensure you have configured the JwkSet URI.",
                null);
        throw new OAuth2AuthenticationException(oauth2Error, oauth2Error.toString());
      }
      NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(jwkSetUri).build();
      decoder.setJwtValidator(jwtValidator.apply(clientRegistration));
      decoder.setClaimSetConverter(OidcIdTokenDecoderFactory.createDefaultClaimTypeConverter());
      return decoder;
    };
  }

  /**
   * {@inheritDoc}
   */
  @Override
  public Authentication authenticate(Authentication authentication) throws AuthenticationException {
    if (!(authentication instanceof OidcLogoutAuthenticationToken token)) {
      return null;
    }
    String logoutToken = token.getLogoutToken();
    ClientRegistration registration = token.getClientRegistration();
    Jwt jwt = decode(registration, logoutToken);
    OidcLogoutToken oidcLogoutToken = OidcLogoutToken.withTokenValue(logoutToken)
            .claims((claims) -> claims.putAll(jwt.getClaims()))
            .build();
    return new OidcBackChannelLogoutAuthentication(oidcLogoutToken, registration);
  }

  /**
   * {@inheritDoc}
   */
  @Override
  public boolean supports(Class<?> authentication) {
    return OidcLogoutAuthenticationToken.class.isAssignableFrom(authentication);
  }

  private Jwt decode(ClientRegistration registration, String token) {
    JwtDecoder logoutTokenDecoder = this.logoutTokenDecoderFactory.createDecoder(registration);
    try {
      return logoutTokenDecoder.decode(token);
    }
    catch (BadJwtException failed) {
      OAuth2Error error = new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST, failed.getMessage(),
              "https://openid.net/specs/openid-connect-backchannel-1_0.html#Validation");
      throw new OAuth2AuthenticationException(error, failed);
    }
    catch (Exception failed) {
      throw new AuthenticationServiceException(failed.getMessage(), failed);
    }
  }

  /**
   * Use this {@link JwtDecoderFactory} to generate {@link JwtDecoder}s that correspond
   * to the {@link ClientRegistration} associated with the OIDC logout token.
   *
   * @param logoutTokenDecoderFactory the {@link JwtDecoderFactory} to use
   */
  void setLogoutTokenDecoderFactory(JwtDecoderFactory<ClientRegistration> logoutTokenDecoderFactory) {
    Assert.notNull(logoutTokenDecoderFactory, "logoutTokenDecoderFactory is required");
    this.logoutTokenDecoderFactory = logoutTokenDecoderFactory;
  }

}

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

package infra.security.oauth2.server.authorization.token;

import org.junit.jupiter.api.Test;

import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.ClientAuthenticationMethod;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import infra.security.oauth2.jwt.JwsHeader;
import infra.security.oauth2.jwt.JwtClaimsSet;
import infra.security.oauth2.jwt.TestJwsHeaders;
import infra.security.oauth2.jwt.TestJwtClaimsSets;
import infra.security.oauth2.server.authorization.OAuth2Authorization;
import infra.security.oauth2.server.authorization.OAuth2TokenType;
import infra.security.oauth2.server.authorization.TestOAuth2Authorizations;
import infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import infra.security.oauth2.server.authorization.client.RegisteredClient;
import infra.security.oauth2.server.authorization.client.TestRegisteredClients;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link JwtEncodingContext}.
 *
 * @author Joe Grandja
 */
public class JwtEncodingContextTests {

  @Test
  public void withWhenJwsHeaderNullThenThrowIllegalArgumentException() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> JwtEncodingContext.with(null, TestJwtClaimsSets.jwtClaimsSet()))
            .withMessage("jwsHeaderBuilder is required");
  }

  @Test
  public void withWhenClaimsNullThenThrowIllegalArgumentException() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> JwtEncodingContext.with(TestJwsHeaders.jwsHeader(), null))
            .withMessage("claimsBuilder is required");
  }

  @Test
  public void setWhenValueNullThenThrowIllegalArgumentException() {
    JwtEncodingContext.Builder builder = JwtEncodingContext.with(TestJwsHeaders.jwsHeader(),
            TestJwtClaimsSets.jwtClaimsSet());
    assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> builder.registeredClient(null));
    assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> builder.principal(null));
    assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> builder.authorization(null));
    assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> builder.tokenType(null));
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> builder.authorizationGrantType(null));
    assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> builder.authorizationGrant(null));
    assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> builder.put(null, ""));
  }

  @Test
  public void buildWhenAllValuesProvidedThenAllValuesAreSet() {
    JwsHeader.Builder headers = TestJwsHeaders.jwsHeader();
    JwtClaimsSet.Builder claims = TestJwtClaimsSets.jwtClaimsSet();
    RegisteredClient registeredClient = TestRegisteredClients.registeredClient().build();
    TestingAuthenticationToken principal = new TestingAuthenticationToken("principal", "password");
    OAuth2Authorization authorization = TestOAuth2Authorizations.authorization().build();
    OAuth2ClientAuthenticationToken clientPrincipal = new OAuth2ClientAuthenticationToken(registeredClient,
            ClientAuthenticationMethod.CLIENT_SECRET_BASIC, registeredClient.getClientSecret());
    OAuth2AuthorizationRequest authorizationRequest = authorization
            .getAttribute(OAuth2AuthorizationRequest.class.getName());
    OAuth2AuthorizationCodeAuthenticationToken authorizationGrant = new OAuth2AuthorizationCodeAuthenticationToken(
            "code", clientPrincipal, authorizationRequest.getRedirectUri(), null);

    JwtEncodingContext context = JwtEncodingContext.with(headers, claims)
            .registeredClient(registeredClient)
            .principal(principal)
            .authorization(authorization)
            .tokenType(OAuth2TokenType.ACCESS_TOKEN)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .authorizationGrant(authorizationGrant)
            .put("custom-key-1", "custom-value-1")
            .context((ctx) -> ctx.put("custom-key-2", "custom-value-2"))
            .build();

    assertThat(context.getJwsHeader()).isEqualTo(headers);
    assertThat(context.getClaims()).isEqualTo(claims);
    assertThat(context.getRegisteredClient()).isEqualTo(registeredClient);
    assertThat(context.<Authentication>getPrincipal()).isEqualTo(principal);
    assertThat(context.getAuthorization()).isEqualTo(authorization);
    assertThat(context.getTokenType()).isEqualTo(OAuth2TokenType.ACCESS_TOKEN);
    assertThat(context.getAuthorizationGrantType()).isEqualTo(AuthorizationGrantType.AUTHORIZATION_CODE);
    assertThat(context.<OAuth2AuthorizationGrantAuthenticationToken>getAuthorizationGrant())
            .isEqualTo(authorizationGrant);
    assertThat(context.<String>get("custom-key-1")).isEqualTo("custom-value-1");
    assertThat(context.<String>get("custom-key-2")).isEqualTo("custom-value-2");
  }

}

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

package infra.security.oauth2.server.authorization.oidc.web;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import infra.http.MediaType;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.util.InvalidUrlException;

import infra.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import infra.security.oauth2.server.authorization.context.TestAuthorizationServerContext;
import infra.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link OidcProviderConfigurationEndpointFilter}.
 *
 * @author Daniel Garnier-Moiroux
 * @author Joe Grandja
 */
public class OidcProviderConfigurationEndpointFilterTests {

  private static final String DEFAULT_OIDC_PROVIDER_CONFIGURATION_ENDPOINT_URI = "/.well-known/openid-configuration";

  private final OidcProviderConfigurationEndpointFilter filter = new OidcProviderConfigurationEndpointFilter();

  @AfterEach
  public void cleanup() {
    AuthorizationServerContextHolder.resetContext();
  }

  @Test
  public void setProviderConfigurationCustomizerWhenNullThenThrowIllegalArgumentException() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> this.filter.setProviderConfigurationCustomizer(null))
            .withMessage("providerConfigurationCustomizer is required");
  }

  @Test
  public void doFilterWhenNotConfigurationRequestThenNotProcessed() throws Exception {
    AuthorizationServerContextHolder
            .setContext(new TestAuthorizationServerContext(AuthorizationServerSettings.builder().build(), null));

    String requestUri = "/path";
    MockRequest request = new MockRequest("GET", requestUri);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenConfigurationRequestPostThenNotProcessed() throws Exception {
    AuthorizationServerContextHolder
            .setContext(new TestAuthorizationServerContext(AuthorizationServerSettings.builder().build(), null));

    String requestUri = DEFAULT_OIDC_PROVIDER_CONFIGURATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("POST", requestUri);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenConfigurationRequestThenConfigurationResponse() throws Exception {
    String issuer = "https://example.com";
    String authorizationEndpoint = "/oauth2/v1/authorize";
    String pushedAuthorizationRequestEndpoint = "/oauth2/v1/par";
    String tokenEndpoint = "/oauth2/v1/token";
    String jwkSetEndpoint = "/oauth2/v1/jwks";
    String userInfoEndpoint = "/userinfo";
    String logoutEndpoint = "/connect/logout";
    String tokenRevocationEndpoint = "/oauth2/v1/revoke";
    String tokenIntrospectionEndpoint = "/oauth2/v1/introspect";

    AuthorizationServerSettings authorizationServerSettings = AuthorizationServerSettings.builder()
            .issuer(issuer)
            .authorizationEndpoint(authorizationEndpoint)
            .pushedAuthorizationRequestEndpoint(pushedAuthorizationRequestEndpoint)
            .tokenEndpoint(tokenEndpoint)
            .jwkSetEndpoint(jwkSetEndpoint)
            .oidcUserInfoEndpoint(userInfoEndpoint)
            .oidcLogoutEndpoint(logoutEndpoint)
            .tokenRevocationEndpoint(tokenRevocationEndpoint)
            .tokenIntrospectionEndpoint(tokenIntrospectionEndpoint)
            .build();
    AuthorizationServerContextHolder
            .setContext(new TestAuthorizationServerContext(authorizationServerSettings, null));

    String requestUri = DEFAULT_OIDC_PROVIDER_CONFIGURATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("GET", requestUri);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verifyNoInteractions(filterChain);

    assertThat(response.getContentType()).isEqualTo(MediaType.APPLICATION_JSON_VALUE);
    String providerConfigurationResponse = response.getContentAsString();
    assertThat(providerConfigurationResponse).contains("\"issuer\":\"https://example.com\"");
    assertThat(providerConfigurationResponse)
            .contains("\"authorization_endpoint\":\"https://example.com/oauth2/v1/authorize\"");
    assertThat(providerConfigurationResponse).doesNotContain("\"pushed_authorization_request_endpoint\"");
    assertThat(providerConfigurationResponse).doesNotContain("\"device_authorization_endpoint\"");
    assertThat(providerConfigurationResponse)
            .contains("\"token_endpoint\":\"https://example.com/oauth2/v1/token\"");
    assertThat(providerConfigurationResponse).contains("\"jwks_uri\":\"https://example.com/oauth2/v1/jwks\"");
    assertThat(providerConfigurationResponse).contains("\"scopes_supported\":[\"openid\"]");
    assertThat(providerConfigurationResponse).contains("\"response_types_supported\":[\"code\"]");
    assertThat(providerConfigurationResponse).contains(
            "\"grant_types_supported\":[\"authorization_code\",\"client_credentials\",\"refresh_token\",\"urn:ietf:params:oauth:grant-type:token-exchange\"]");
    assertThat(providerConfigurationResponse)
            .contains("\"revocation_endpoint\":\"https://example.com/oauth2/v1/revoke\"");
    assertThat(providerConfigurationResponse).contains(
            "\"revocation_endpoint_auth_methods_supported\":[\"client_secret_basic\",\"client_secret_post\",\"client_secret_jwt\",\"private_key_jwt\",\"tls_client_auth\",\"self_signed_tls_client_auth\"]");
    assertThat(providerConfigurationResponse)
            .contains("\"introspection_endpoint\":\"https://example.com/oauth2/v1/introspect\"");
    assertThat(providerConfigurationResponse).contains(
            "\"introspection_endpoint_auth_methods_supported\":[\"client_secret_basic\",\"client_secret_post\",\"client_secret_jwt\",\"private_key_jwt\",\"tls_client_auth\",\"self_signed_tls_client_auth\"]");
    assertThat(providerConfigurationResponse).contains("\"code_challenge_methods_supported\":[\"S256\"]");
    assertThat(providerConfigurationResponse).contains("\"tls_client_certificate_bound_access_tokens\":true");
    assertThat(providerConfigurationResponse).contains(
            "\"dpop_signing_alg_values_supported\":[\"RS256\",\"RS384\",\"RS512\",\"PS256\",\"PS384\",\"PS512\",\"ES256\",\"ES384\",\"ES512\"]");
    assertThat(providerConfigurationResponse).contains("\"subject_types_supported\":[\"public\"]");
    assertThat(providerConfigurationResponse).contains("\"id_token_signing_alg_values_supported\":[\"RS256\"]");
    assertThat(providerConfigurationResponse).contains("\"userinfo_endpoint\":\"https://example.com/userinfo\"");
    assertThat(providerConfigurationResponse)
            .contains("\"end_session_endpoint\":\"https://example.com/connect/logout\"");
    assertThat(providerConfigurationResponse).contains(
            "\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\",\"client_secret_post\",\"client_secret_jwt\",\"private_key_jwt\",\"tls_client_auth\",\"self_signed_tls_client_auth\"]");
  }

  @Test
  public void doFilterWhenAuthorizationServerSettingsWithInvalidIssuerThenThrowIllegalArgumentException() {
    AuthorizationServerSettings authorizationServerSettings = AuthorizationServerSettings.builder()
            .issuer("https://this is an invalid URL")
            .build();
    AuthorizationServerContextHolder
            .setContext(new TestAuthorizationServerContext(authorizationServerSettings, null));

    String requestUri = DEFAULT_OIDC_PROVIDER_CONFIGURATION_ENDPOINT_URI;
    MockRequest request = new MockRequest("GET", requestUri);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);

    assertThatExceptionOfType(InvalidUrlException.class)
            .isThrownBy(() -> this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain));
  }

}

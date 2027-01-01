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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.oauth2.client.web;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentMatchers;
import org.mockito.Mockito;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

import infra.http.uri.InvalidUrlException;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import infra.security.oauth2.client.registration.TestClientRegistrations;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.ClientAuthenticationMethod;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationResponseType;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.core.endpoint.PkceParameterNames;
import infra.security.oauth2.core.oidc.OidcScopes;
import infra.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;

import static infra.security.web.TestMockHttpRequests.get;
import static infra.security.web.TestMockHttpRequests.post;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.entry;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link DefaultOAuth2AuthorizationRequestResolver}.
 *
 * @author Joe Grandja
 */
public class DefaultOAuth2AuthorizationRequestResolverTests {

  private ClientRegistration registration1;

  private ClientRegistration registration2;

  private ClientRegistration pkceClientRegistration;

  private ClientRegistration fineRedirectUriTemplateRegistration;

  private ClientRegistration publicClientRegistration;

  private ClientRegistration oidcRegistration;

  private ClientRegistrationRepository clientRegistrationRepository;

  private final String authorizationRequestBaseUri = "/oauth2/authorization";

  private DefaultOAuth2AuthorizationRequestResolver resolver;

  @BeforeEach
  public void setUp() {
    this.registration1 = TestClientRegistrations.clientRegistration().build();
    this.registration2 = TestClientRegistrations.clientRegistration2().build();

    this.pkceClientRegistration = pkceClientRegistration().build();
    this.fineRedirectUriTemplateRegistration = fineRedirectUriTemplateClientRegistration().build();
    // @formatter:off
		this.publicClientRegistration = TestClientRegistrations.clientRegistration()
				.registrationId("public-client-registration-id")
				.clientId("public-client-id")
				.clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
				.clientSecret(null)
				.build();
		this.oidcRegistration = TestClientRegistrations.clientRegistration()
				.registrationId("oidc-registration-id")
				.scope(OidcScopes.OPENID)
				.build();
		// @formatter:on
    this.clientRegistrationRepository = new InMemoryClientRegistrationRepository(this.registration1,
            this.registration2, this.pkceClientRegistration, this.fineRedirectUriTemplateRegistration,
            this.publicClientRegistration, this.oidcRegistration);
    this.resolver = new DefaultOAuth2AuthorizationRequestResolver(this.clientRegistrationRepository,
            this.authorizationRequestBaseUri);
  }

  @Test
  void authorizationRequestBaseUriEqualToRedirectFilter() {
    assertThat(DefaultOAuth2AuthorizationRequestResolver.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI)
            .isEqualTo(OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI);
  }

  @Test
  public void constructorWhenClientRegistrationRepositoryIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new DefaultOAuth2AuthorizationRequestResolver(null, this.authorizationRequestBaseUri));
  }

  @Test
  public void constructorWhenAuthorizationRequestBaseUriIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new DefaultOAuth2AuthorizationRequestResolver(this.clientRegistrationRepository, null));
  }

  @Test
  public void setAuthorizationRequestCustomizerWhenNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.resolver.setAuthorizationRequestCustomizer(null));
  }

  @Test
  public void resolveWhenNotAuthorizationRequestThenDoesNotResolve() {
    String requestUri = "/path";
    MockRequest request = get(requestUri).build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest).isNull();
  }

  // gh-8650
  @Test
  public void resolveWhenNotAuthorizationRequestThenRequestBodyNotConsumed() throws IOException {
    String requestUri = "/path";
    MockRequest request = post(requestUri).build();
    request.setContent("foo".getBytes(StandardCharsets.UTF_8));
    request.setCharacterEncoding(StandardCharsets.UTF_8.name());
    ServerHttpExchange spyRequest = spy(new MockServerHttpExchange(request));
    this.resolver.resolve(spyRequest);
    verify(spyRequest, Mockito.never()).getReader();
    verify(spyRequest, Mockito.never()).getInputStream();
    verify(spyRequest, Mockito.never()).getParameter(ArgumentMatchers.anyString());
    verify(spyRequest, Mockito.never()).getParameters();
    verify(spyRequest, Mockito.never()).getParameterNames();
    verify(spyRequest, Mockito.never()).getParameterValues(ArgumentMatchers.anyString());
  }

  @Test
  public void resolveWhenAuthorizationRequestWithInvalidClientThenThrowIllegalArgumentException() {
    ClientRegistration clientRegistration = this.registration1;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId()
            + "-invalid";
    MockRequest request = get(requestUri).build();
    assertThatIllegalArgumentException()
            .isThrownBy(() -> this.resolver.resolve(new MockServerHttpExchange(request)))
            .withMessage("Invalid Client Registration with Id: " + clientRegistration.getRegistrationId() + "-invalid");
  }

  @Test
  public void resolveWhenAuthorizationRequestWithValidClientThenResolves() {
    ClientRegistration clientRegistration = this.registration1;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get(requestUri).build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest).isNotNull();
    assertThat(authorizationRequest.getAuthorizationUri())
            .isEqualTo(clientRegistration.getProviderDetails().getAuthorizationUri());
    assertThat(authorizationRequest.getGrantType()).isEqualTo(AuthorizationGrantType.AUTHORIZATION_CODE);
    assertThat(authorizationRequest.getResponseType()).isEqualTo(OAuth2AuthorizationResponseType.CODE);
    assertThat(authorizationRequest.getClientId()).isEqualTo(clientRegistration.getClientId());
    assertThat(authorizationRequest.getRedirectUri())
            .isEqualTo("http://localhost/login/oauth2/code/" + clientRegistration.getRegistrationId());
    assertThat(authorizationRequest.getScopes()).isEqualTo(clientRegistration.getScopes());
    assertThat(authorizationRequest.getState()).isNotNull();
    assertThat(authorizationRequest.getAdditionalParameters())
            .doesNotContainKey(OAuth2ParameterNames.REGISTRATION_ID);
    assertThat(authorizationRequest.getAttributes()).containsExactly(
            entry(OAuth2ParameterNames.REGISTRATION_ID, clientRegistration.getRegistrationId()),
            entry(PkceParameterNames.CODE_VERIFIER,
                    authorizationRequest.getAttributes().get(PkceParameterNames.CODE_VERIFIER)));
    assertThat(authorizationRequest.getAuthorizationRequestUri())
            .matches("https://example.com/login/oauth/authorize\\?" + "response_type=code&client_id=client-id&"
                    + "scope=read:user&state=.{15,}&"
                    + "redirect_uri=http://localhost/login/oauth2/code/registration-id&code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256");
  }

  @Test
  public void resolveWhenClientAuthorizationRequiredExceptionAvailableThenResolves() {
    ClientRegistration clientRegistration = this.registration2;
    String requestUri = "/path";
    MockRequest request = get(requestUri).build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request), clientRegistration.getRegistrationId());
    assertThat(authorizationRequest).isNotNull();
    assertThat(authorizationRequest.getAttributes()).containsExactly(
            entry(OAuth2ParameterNames.REGISTRATION_ID, clientRegistration.getRegistrationId()),
            entry(PkceParameterNames.CODE_VERIFIER,
                    authorizationRequest.getAttributes().get(PkceParameterNames.CODE_VERIFIER)));
  }

  @Test
  public void resolveWhenAuthorizationRequestRedirectUriTemplatedThenRedirectUriExpanded() {
    ClientRegistration clientRegistration = this.registration2;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get(requestUri).build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest.getRedirectUri()).isNotEqualTo(clientRegistration.getRedirectUri());
    assertThat(authorizationRequest.getRedirectUri())
            .isEqualTo("http://localhost/login/oauth2/code/" + clientRegistration.getRegistrationId());
  }

  @Test
  public void resolveWhenAuthorizationRequestRedirectUriTemplatedThenHttpRedirectUriWithExtraVarsExpanded() {
    ClientRegistration clientRegistration = this.fineRedirectUriTemplateRegistration;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get("localhost:8080" + requestUri).build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest.getRedirectUri()).isNotEqualTo(clientRegistration.getRedirectUri());
    assertThat(authorizationRequest.getRedirectUri())
            .isEqualTo("http://localhost:8080/login/oauth2/code/" + clientRegistration.getRegistrationId());
  }

  @Test
  public void resolveWhenAuthorizationRequestRedirectUriTemplatedThenHttpsRedirectUriWithExtraVarsExpanded() {
    ClientRegistration clientRegistration = this.fineRedirectUriTemplateRegistration;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get("https://localhost:8081" + requestUri).build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest.getRedirectUri()).isNotEqualTo(clientRegistration.getRedirectUri());
    assertThat(authorizationRequest.getRedirectUri())
            .isEqualTo("https://localhost:8081/login/oauth2/code/" + clientRegistration.getRegistrationId());
  }

  @Test
  public void resolveWhenAuthorizationRequestIncludesPort80ThenExpandedRedirectUriWithExtraVarsExcludesPort() {
    ClientRegistration clientRegistration = this.fineRedirectUriTemplateRegistration;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get("http://localhost" + requestUri).build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest.getRedirectUri()).isNotEqualTo(clientRegistration.getRedirectUri());
    assertThat(authorizationRequest.getRedirectUri())
            .isEqualTo("http://localhost/login/oauth2/code/" + clientRegistration.getRegistrationId());
  }

  @Test
  public void resolveWhenAuthorizationRequestIncludesPort443ThenExpandedRedirectUriWithExtraVarsExcludesPort() {
    ClientRegistration clientRegistration = this.fineRedirectUriTemplateRegistration;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get("https://localhost:443" + requestUri).build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest.getRedirectUri()).isNotEqualTo(clientRegistration.getRedirectUri());
    assertThat(authorizationRequest.getRedirectUri())
            .isEqualTo("https://localhost/login/oauth2/code/" + clientRegistration.getRegistrationId());
  }

  @Test
  public void resolveWhenAuthorizationRequestHasNoPortThenInvalidUrlException() {
    ClientRegistration clientRegistration = this.fineRedirectUriTemplateRegistration;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get(requestUri).port(-1).build();
    assertThatExceptionOfType(InvalidUrlException.class).isThrownBy(() -> this.resolver.resolve(new MockServerHttpExchange(request)));
  }

  // gh-5520
  @Test
  public void resolveWhenAuthorizationRequestRedirectUriTemplatedThenRedirectUriExpandedExcludesQueryString() {
    ClientRegistration clientRegistration = this.registration2;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get(requestUri + "?foo=bar").build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest.getRedirectUri()).isNotEqualTo(clientRegistration.getRedirectUri());
    assertThat(authorizationRequest.getRedirectUri())
            .isEqualTo("http://localhost/login/oauth2/code/" + clientRegistration.getRegistrationId());
  }

  @Test
  public void resolveWhenAuthorizationRequestIncludesPort80ThenExpandedRedirectUriExcludesPort() {
    ClientRegistration clientRegistration = this.registration1;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get(requestUri).build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest.getAuthorizationRequestUri())
            .matches("https://example.com/login/oauth/authorize\\?" + "response_type=code&client_id=client-id&"
                    + "scope=read:user&state=.{15,}&"
                    + "redirect_uri=http://localhost/login/oauth2/code/registration-id"
                    + "&code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256");
  }

  @Test
  public void resolveWhenAuthorizationRequestIncludesPort443ThenExpandedRedirectUriExcludesPort() {
    ClientRegistration clientRegistration = this.registration1;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get("https://example.com:443" + requestUri).build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest.getAuthorizationRequestUri())
            .matches("https://example.com/login/oauth/authorize\\?" + "response_type=code&client_id=client-id&"
                    + "scope=read:user&state=.{15,}&"
                    + "redirect_uri=https://example.com/login/oauth2/code/registration-id"
                    + "&code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256");
  }

  @Test
  public void resolveWhenClientAuthorizationRequiredExceptionAvailableThenRedirectUriIsAuthorize() {
    ClientRegistration clientRegistration = this.registration1;
    String requestUri = "/path";
    MockRequest request = get(requestUri).build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request),
            clientRegistration.getRegistrationId());
    assertThat(authorizationRequest.getAuthorizationRequestUri())
            .matches("https://example.com/login/oauth/authorize\\?" + "response_type=code&client_id=client-id&"
                    + "scope=read:user&state=.{15,}&"
                    + "redirect_uri=http://localhost/authorize/oauth2/code/registration-id&code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256");
  }

  @Test
  public void resolveWhenAuthorizationRequestOAuth2LoginThenRedirectUriIsLogin() {
    ClientRegistration clientRegistration = this.registration2;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get(requestUri).build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest.getAuthorizationRequestUri())
            .matches("https://example.com/login/oauth/authorize\\?" + "response_type=code&client_id=client-id-2&"
                    + "scope=read:user&state=.{15,}&"
                    + "redirect_uri=http://localhost/login/oauth2/code/registration-id-2"
                    + "&code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256");
  }

  @Test
  public void resolveWhenAuthorizationRequestHasActionParameterAuthorizeThenRedirectUriIsAuthorize() {
    ClientRegistration clientRegistration = this.registration1;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get(requestUri).param("action", "authorize").build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest.getAuthorizationRequestUri())
            .matches("https://example.com/login/oauth/authorize\\?" + "response_type=code&client_id=client-id&"
                    + "scope=read:user&state=.{15,}&"
                    + "redirect_uri=http://localhost/authorize/oauth2/code/registration-id&"
                    + "code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256");
  }

  @Test
  public void resolveWhenAuthorizationRequestHasActionParameterLoginThenRedirectUriIsLogin() {
    ClientRegistration clientRegistration = this.registration2;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get(requestUri).param("action", "login").build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest.getAuthorizationRequestUri())
            .matches("https://example.com/login/oauth/authorize\\?" + "response_type=code&client_id=client-id-2&"
                    + "scope=read:user&state=.{15,}&"
                    + "redirect_uri=http://localhost/login/oauth2/code/registration-id-2&code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256");
  }

  @Test
  public void resolveWhenAuthorizationRequestWithValidPublicClientThenResolves() {
    ClientRegistration clientRegistration = this.publicClientRegistration;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get(requestUri).build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest).isNotNull();
    assertThat(authorizationRequest.getAuthorizationUri())
            .isEqualTo(clientRegistration.getProviderDetails().getAuthorizationUri());
    assertThat(authorizationRequest.getGrantType()).isEqualTo(AuthorizationGrantType.AUTHORIZATION_CODE);
    assertThat(authorizationRequest.getResponseType()).isEqualTo(OAuth2AuthorizationResponseType.CODE);
    assertThat(authorizationRequest.getClientId()).isEqualTo(clientRegistration.getClientId());
    assertThat(authorizationRequest.getRedirectUri())
            .isEqualTo("http://localhost/login/oauth2/code/" + clientRegistration.getRegistrationId());
    assertThat(authorizationRequest.getScopes()).isEqualTo(clientRegistration.getScopes());
    assertThat(authorizationRequest.getState()).isNotNull();
    assertThat(authorizationRequest.getAdditionalParameters())
            .doesNotContainKey(OAuth2ParameterNames.REGISTRATION_ID);
    assertThat(authorizationRequest.getAdditionalParameters()).containsKey(PkceParameterNames.CODE_CHALLENGE);
    assertThat(authorizationRequest.getAdditionalParameters())
            .contains(entry(PkceParameterNames.CODE_CHALLENGE_METHOD, "S256"));
    assertThat(authorizationRequest.getAttributes())
            .contains(entry(OAuth2ParameterNames.REGISTRATION_ID, clientRegistration.getRegistrationId()));
    assertThat(authorizationRequest.getAttributes()).containsKey(PkceParameterNames.CODE_VERIFIER);
    assertThat((String) authorizationRequest.getAttribute(PkceParameterNames.CODE_VERIFIER))
            .matches("^([a-zA-Z0-9\\-\\.\\_\\~]){128}$");
    assertThat(authorizationRequest.getAuthorizationRequestUri())
            .matches("https://example.com/login/oauth/authorize\\?" + "response_type=code&client_id=public-client-id&"
                    + "scope=read:user&state=.{15,}&"
                    + "redirect_uri=http://localhost/login/oauth2/code/public-client-registration-id&"
                    + "code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&" + "code_challenge_method=S256");
  }

  // gh-6548
  @Test
  public void resolveWhenAuthorizationRequestApplyPkceToConfidentialClientsThenApplied() {
    ClientRegistration clientRegistration = this.registration1;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get(requestUri).build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertPkceApplied(authorizationRequest, clientRegistration);

    clientRegistration = this.registration2;
    requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    request = get(requestUri).build();
    authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertPkceApplied(authorizationRequest, clientRegistration);
  }

  private void assertPkceApplied(OAuth2AuthorizationRequest authorizationRequest,
          ClientRegistration clientRegistration) {
    assertThat(authorizationRequest.getAdditionalParameters()).containsKey(PkceParameterNames.CODE_CHALLENGE);
    assertThat(authorizationRequest.getAdditionalParameters())
            .contains(entry(PkceParameterNames.CODE_CHALLENGE_METHOD, "S256"));
    assertThat(authorizationRequest.getAttributes()).containsKey(PkceParameterNames.CODE_VERIFIER);
    assertThat((String) authorizationRequest.getAttribute(PkceParameterNames.CODE_VERIFIER))
            .matches("^([a-zA-Z0-9\\-\\.\\_\\~]){128}$");
    assertThat(authorizationRequest.getAuthorizationRequestUri())
            .matches("https://example.com/login/oauth/authorize\\?" + "response_type=code&" + "client_id="
                    + clientRegistration.getClientId() + "&" + "scope=read:user&" + "state=.{15,}&"
                    + "redirect_uri=http://localhost/login/oauth2/code/" + clientRegistration.getRegistrationId() + "&"
                    + "code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&" + "code_challenge_method=S256");
  }

  private void assertPkceNotApplied(OAuth2AuthorizationRequest authorizationRequest,
          ClientRegistration clientRegistration) {
    assertThat(authorizationRequest.getAdditionalParameters()).doesNotContainKey(PkceParameterNames.CODE_CHALLENGE);
    assertThat(authorizationRequest.getAdditionalParameters())
            .doesNotContainKey(PkceParameterNames.CODE_CHALLENGE_METHOD);
    assertThat(authorizationRequest.getAttributes()).doesNotContainKey(PkceParameterNames.CODE_VERIFIER);
    assertThat(authorizationRequest.getAuthorizationRequestUri())
            .matches("https://example.com/login/oauth/authorize\\?" + "response_type=code&" + "client_id="
                    + clientRegistration.getClientId() + "&" + "scope=read:user&" + "state=.{15,}&"
                    + "redirect_uri=http://localhost/login/oauth2/code/" + clientRegistration.getRegistrationId());
  }

  @Test
  public void resolveWhenAuthenticationRequestWithValidOidcClientThenResolves() {
    ClientRegistration clientRegistration = this.oidcRegistration;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get(requestUri).build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest).isNotNull();
    assertThat(authorizationRequest.getAuthorizationUri())
            .isEqualTo(clientRegistration.getProviderDetails().getAuthorizationUri());
    assertThat(authorizationRequest.getGrantType()).isEqualTo(AuthorizationGrantType.AUTHORIZATION_CODE);
    assertThat(authorizationRequest.getResponseType()).isEqualTo(OAuth2AuthorizationResponseType.CODE);
    assertThat(authorizationRequest.getClientId()).isEqualTo(clientRegistration.getClientId());
    assertThat(authorizationRequest.getRedirectUri())
            .isEqualTo("http://localhost/login/oauth2/code/" + clientRegistration.getRegistrationId());
    assertThat(authorizationRequest.getScopes()).isEqualTo(clientRegistration.getScopes());
    assertThat(authorizationRequest.getState()).isNotNull();
    assertThat(authorizationRequest.getAdditionalParameters())
            .doesNotContainKey(OAuth2ParameterNames.REGISTRATION_ID);
    assertThat(authorizationRequest.getAdditionalParameters()).containsKey(OidcParameterNames.NONCE);
    assertThat(authorizationRequest.getAttributes())
            .contains(entry(OAuth2ParameterNames.REGISTRATION_ID, clientRegistration.getRegistrationId()));
    assertThat(authorizationRequest.getAttributes()).containsKey(OidcParameterNames.NONCE);
    assertThat((String) authorizationRequest.getAttribute(OidcParameterNames.NONCE))
            .matches("^([a-zA-Z0-9\\-\\.\\_\\~]){128}$");
    assertThat(authorizationRequest.getAuthorizationRequestUri())
            .matches("https://example.com/login/oauth/authorize\\?" + "response_type=code&client_id=client-id&"
                    + "scope=openid&state=.{15,}&"
                    + "redirect_uri=http://localhost/login/oauth2/code/oidc-registration-id&"
                    + "nonce=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256");
  }

  // gh-7696
  @Test
  public void resolveWhenAuthorizationRequestCustomizerRemovesNonceThenQueryExcludesNonce() {
    ClientRegistration clientRegistration = this.oidcRegistration;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get(requestUri).build();
    this.resolver.setAuthorizationRequestCustomizer(
            (builder) -> builder.additionalParameters((params) -> params.remove(OidcParameterNames.NONCE))
                    .attributes((attrs) -> attrs.remove(OidcParameterNames.NONCE)));
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest.getAdditionalParameters()).doesNotContainKey(OidcParameterNames.NONCE);
    assertThat(authorizationRequest.getAttributes()).doesNotContainKey(OidcParameterNames.NONCE);
    assertThat(authorizationRequest.getAttributes()).containsKey(OAuth2ParameterNames.REGISTRATION_ID);
    assertThat(authorizationRequest.getAuthorizationRequestUri())
            .matches("https://example.com/login/oauth/authorize\\?" + "response_type=code&client_id=client-id&"
                    + "scope=openid&state=.{15,}&"
                    + "redirect_uri=http://localhost/login/oauth2/code/oidc-registration-id&"
                    + "code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256");
  }

  @Test
  public void resolveWhenAuthorizationRequestCustomizerAddsParameterThenQueryIncludesParameter() {
    ClientRegistration clientRegistration = this.oidcRegistration;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get(requestUri).build();
    this.resolver.setAuthorizationRequestCustomizer((builder) -> builder.authorizationRequestUri((uriBuilder) -> {
      uriBuilder.queryParam("param1", "value1");
      return uriBuilder.build();
    }));
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest.getAuthorizationRequestUri())
            .matches("https://example.com/login/oauth/authorize\\?" + "response_type=code&client_id=client-id&"
                    + "scope=openid&state=.{15,}&"
                    + "redirect_uri=http://localhost/login/oauth2/code/oidc-registration-id&"
                    + "nonce=([a-zA-Z0-9\\-\\.\\_\\~]){43}"
                    + "&code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256&param1=value1");
  }

  @Test
  public void resolveWhenAuthorizationRequestCustomizerOverridesParameterThenQueryIncludesParameter() {
    ClientRegistration clientRegistration = this.oidcRegistration;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get(requestUri).build();
    this.resolver.setAuthorizationRequestCustomizer((builder) -> builder.parameters((params) -> {
      params.put("appid", params.get("client_id"));
      params.remove("client_id");
    }));
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest.getAuthorizationRequestUri()).matches(
            "https://example.com/login/oauth/authorize\\?" + "response_type=code&" + "scope=openid&state=.{15,}&"
                    + "redirect_uri=http://localhost/login/oauth2/code/oidc-registration-id&"
                    + "nonce=([a-zA-Z0-9\\-\\.\\_\\~]){43}"
                    + "&code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256&appid=client-id");
  }

  @Test
  public void resolveWhenAuthorizationRequestNoProvideAuthorizationRequestBaseUri() {
    OAuth2AuthorizationRequestResolver resolver = new DefaultOAuth2AuthorizationRequestResolver(
            this.clientRegistrationRepository);
    String requestUri = this.authorizationRequestBaseUri + "/" + this.registration2.getRegistrationId();
    MockRequest request = get(requestUri).build();
    OAuth2AuthorizationRequest authorizationRequest = resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest.getRedirectUri())
            .isEqualTo("http://localhost/login/oauth2/code/" + this.registration2.getRegistrationId());
  }

  @Test
  public void redirectUriUsesTheApplicationPathForBothTemplateStyles() {
    for (ClientRegistration client : List.of(this.pkceClientRegistration, this.fineRedirectUriTemplateRegistration)) {
      String id = client.getRegistrationId();
      MockServerHttpExchange exchange = get("/app" + this.authorizationRequestBaseUri + "/" + id).buildContext("/app");
      OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(exchange);
      assertThat(authorizationRequest).isNotNull();
      assertThat(authorizationRequest.getRedirectUri()).isEqualTo("http://localhost/app/login/oauth2/code/" + id);
    }
  }

  @Test
  public void resolveWhenAuthorizationRequestProvideCodeChallengeMethod() {
    ClientRegistration clientRegistration = this.pkceClientRegistration;
    String requestUri = this.authorizationRequestBaseUri + "/" + clientRegistration.getRegistrationId();
    MockRequest request = get(requestUri).build();
    OAuth2AuthorizationRequest authorizationRequest = this.resolver.resolve(new MockServerHttpExchange(request));
    assertThat(authorizationRequest.getAdditionalParameters().containsKey(PkceParameterNames.CODE_CHALLENGE_METHOD))
            .isTrue();
  }

  private static ClientRegistration.Builder pkceClientRegistration() {
    return ClientRegistration.withRegistrationId("pkce")
            .redirectUri("{baseUrl}/{action}/oauth2/code/{registrationId}")
            .clientSettings(ClientRegistration.ClientSettings.builder().requireProofKey(true).build())
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .scope("read:user")
            .authorizationUri("https://example.com/login/oauth/authorize")
            .tokenUri("https://example.com/login/oauth/access_token")
            .userInfoUri("https://api.example.com/user")
            .userNameAttributeName("id")
            .clientName("Client Name")
            .clientId("client-id-3")
            .clientSecret("client-secret");
  }

  private static ClientRegistration.Builder fineRedirectUriTemplateClientRegistration() {
    return ClientRegistration.withRegistrationId("fine-redirect-uri-template-client-registration")
            .redirectUri("{baseScheme}://{baseHost}{basePort}{basePath}/{action}/oauth2/code/{registrationId}")
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .scope("read:user")
            .authorizationUri("https://example.com/login/oauth/authorize")
            .tokenUri("https://example.com/login/oauth/access_token")
            .userInfoUri("https://api.example.com/user")
            .userNameAttributeName("id")
            .clientName("Fine Redirect Uri Template Client")
            .clientId("fine-redirect-uri-template-client")
            .clientSecret("client-secret");
  }

}

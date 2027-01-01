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
import org.mockito.ArgumentCaptor;

import java.util.Collection;
import java.util.HashMap;
import java.util.Map;

import infra.http.uri.UriComponentsBuilder;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.AuthenticationManager;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.AuthorityUtils;
import infra.security.oauth2.client.InMemoryOAuth2AuthorizedClientService;
import infra.security.oauth2.client.OAuth2AuthorizedClient;
import infra.security.oauth2.client.OAuth2AuthorizedClientService;
import infra.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import infra.security.oauth2.client.authentication.OAuth2LoginAuthenticationToken;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import infra.security.oauth2.client.registration.TestClientRegistrations;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.ClientAuthenticationMethod;
import infra.security.oauth2.core.OAuth2AccessToken;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.OAuth2RefreshToken;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationResponse;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.core.endpoint.TestOAuth2AuthorizationExchanges;
import infra.security.oauth2.core.user.OAuth2User;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.WebAuthenticationDetails;
import infra.security.web.util.UrlUtils;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockServerHttpExchange;

import static infra.security.web.TestMockHttpRequests.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * Tests for {@link OAuth2LoginAuthenticationFilter}.
 *
 * @author Joe Grandja
 */
public class OAuth2LoginAuthenticationFilterTests {

  private ClientRegistration registration1;

  private ClientRegistration registration2;

  private String principalName1 = "principal-1";

  private ClientRegistrationRepository clientRegistrationRepository;

  private OAuth2AuthorizedClientRepository authorizedClientRepository;

  private OAuth2AuthorizedClientService authorizedClientService;

  private AuthorizationRequestRepository<OAuth2AuthorizationRequest> authorizationRequestRepository;

  private AuthenticationFailureHandler failureHandler;

  private AuthenticationManager authenticationManager;

  private AuthenticationDetailsSource authenticationDetailsSource;

  private OAuth2LoginAuthenticationToken loginAuthentication;

  private OAuth2LoginAuthenticationFilter filter;

  @BeforeEach
  public void setUp() {
    this.registration1 = TestClientRegistrations.clientRegistration().build();
    this.registration2 = TestClientRegistrations.clientRegistration2().build();
    this.clientRegistrationRepository = new InMemoryClientRegistrationRepository(this.registration1,
            this.registration2);
    this.authorizedClientService = new InMemoryOAuth2AuthorizedClientService(this.clientRegistrationRepository);
    this.authorizedClientRepository = new AuthenticatedPrincipalOAuth2AuthorizedClientRepository(
            this.authorizedClientService);
    this.authorizationRequestRepository = new HttpSessionOAuth2AuthorizationRequestRepository();
    this.failureHandler = mock(AuthenticationFailureHandler.class);
    this.authenticationManager = mock(AuthenticationManager.class);
    this.authenticationDetailsSource = mock(AuthenticationDetailsSource.class);
    this.filter = spy(new OAuth2LoginAuthenticationFilter(this.clientRegistrationRepository,
            this.authorizedClientRepository, OAuth2LoginAuthenticationFilter.DEFAULT_FILTER_PROCESSES_URI));
    this.filter.setAuthorizationRequestRepository(this.authorizationRequestRepository);
    this.filter.setAuthenticationFailureHandler(this.failureHandler);
    this.filter.setAuthenticationManager(this.authenticationManager);
    this.filter.setAuthenticationDetailsSource(this.authenticationDetailsSource);
  }

  @Test
  public void constructorWhenClientRegistrationRepositoryIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new OAuth2LoginAuthenticationFilter(null, this.authorizedClientService));
  }

  @Test
  public void constructorWhenAuthorizedClientServiceIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new OAuth2LoginAuthenticationFilter(this.clientRegistrationRepository, null));
  }

  @Test
  public void constructorWhenAuthorizedClientRepositoryIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new OAuth2LoginAuthenticationFilter(this.clientRegistrationRepository,
                    (OAuth2AuthorizedClientRepository) null,
                    OAuth2LoginAuthenticationFilter.DEFAULT_FILTER_PROCESSES_URI));
  }

  @Test
  public void constructorWhenFilterProcessesUrlIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new OAuth2LoginAuthenticationFilter(this.clientRegistrationRepository,
                    this.authorizedClientRepository, null));
  }

  @Test
  public void setAuthorizationRequestRepositoryWhenAuthorizationRequestRepositoryIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setAuthorizationRequestRepository(null));
  }

  // gh-10033
  @Test
  public void setAuthenticationResultConverterWhenAuthenticationResultConverterIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setAuthenticationResultConverter(null));
  }

  @Test
  public void doFilterWhenNotAuthorizationResponseThenNextFilter() throws Exception {
    String requestUri = "/path";
    MockRequest request = get(requestUri).build();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    verify(filterChain).doFilter(any(ServerHttpExchange.class));
    verify(this.filter, never()).attemptAuthentication(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenAuthorizationResponseInvalidThenInvalidRequestError() throws Exception {
    String requestUri = "/login/oauth2/code/" + this.registration1.getRegistrationId();
    MockRequest request = get(requestUri).build();
    // NOTE:
    // A valid Authorization Response contains either a 'code' or 'error' parameter.
    // Don't set it to force an invalid Authorization Response.
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    ArgumentCaptor<AuthenticationException> authenticationExceptionArgCaptor = ArgumentCaptor
            .forClass(AuthenticationException.class);
    verify(this.failureHandler).onAuthenticationFailure(any(ServerHttpExchange.class), authenticationExceptionArgCaptor.capture());
    assertThat(authenticationExceptionArgCaptor.getValue()).isInstanceOf(OAuth2AuthenticationException.class);
    OAuth2AuthenticationException authenticationException = (OAuth2AuthenticationException) authenticationExceptionArgCaptor
            .getValue();
    assertThat(authenticationException.getError().getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_REQUEST);
  }

  @Test
  public void doFilterWhenAuthorizationResponseAuthorizationRequestNotFoundThenAuthorizationRequestNotFoundError()
          throws Exception {
    String requestUri = "/login/oauth2/code/" + this.registration2.getRegistrationId();
    MockRequest request = get(requestUri).param(OAuth2ParameterNames.CODE, "code")
            .param(OAuth2ParameterNames.STATE, "state")
            .build();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    ArgumentCaptor<AuthenticationException> authenticationExceptionArgCaptor = ArgumentCaptor
            .forClass(AuthenticationException.class);
    verify(this.failureHandler).onAuthenticationFailure(any(ServerHttpExchange.class),
            authenticationExceptionArgCaptor.capture());
    assertThat(authenticationExceptionArgCaptor.getValue()).isInstanceOf(OAuth2AuthenticationException.class);
    OAuth2AuthenticationException authenticationException = (OAuth2AuthenticationException) authenticationExceptionArgCaptor
            .getValue();
    assertThat(authenticationException.getError().getErrorCode()).isEqualTo("authorization_request_not_found");
  }

  @Test
  public void doFilterWhenAuthorizationResponseClientRegistrationNotFoundThenClientRegistrationNotFoundError()
          throws Exception {
    String requestUri = "/login/oauth2/code/" + this.registration2.getRegistrationId();
    String state = "state";
    MockRequest request = get(requestUri).param(OAuth2ParameterNames.CODE, "code")
            .param(OAuth2ParameterNames.STATE, state)
            .build();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    ClientRegistration registrationNotFound = ClientRegistration.withRegistrationId("registration-not-found")
            .clientId("client-1")
            .clientSecret("secret")
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
            .scope("user")
            .authorizationUri("https://provider.com/oauth2/authorize")
            .tokenUri("https://provider.com/oauth2/token")
            .userInfoUri("https://provider.com/oauth2/user")
            .userNameAttributeName("id")
            .clientName("client-1")
            .build();
    this.setUpAuthorizationRequest(new MockServerHttpExchange(request, response), registrationNotFound, state);
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    ArgumentCaptor<AuthenticationException> authenticationExceptionArgCaptor = ArgumentCaptor
            .forClass(AuthenticationException.class);
    verify(this.failureHandler).onAuthenticationFailure(any(ServerHttpExchange.class), authenticationExceptionArgCaptor.capture());
    assertThat(authenticationExceptionArgCaptor.getValue()).isInstanceOf(OAuth2AuthenticationException.class);
    OAuth2AuthenticationException authenticationException = (OAuth2AuthenticationException) authenticationExceptionArgCaptor
            .getValue();
    assertThat(authenticationException.getError().getErrorCode()).isEqualTo("client_registration_not_found");
  }

  @Test
  public void doFilterWhenAuthorizationResponseValidThenAuthorizationRequestRemoved() throws Exception {
    String requestUri = "/login/oauth2/code/" + this.registration2.getRegistrationId();
    String state = "state";
    MockRequest request = get(requestUri).param(OAuth2ParameterNames.CODE, "code")
            .param(OAuth2ParameterNames.STATE, state)
            .build();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.setUpAuthorizationRequest(context, this.registration2, state);
    this.setUpAuthenticationResult(this.registration2);
    this.filter.doFilter(context, filterChain);
    assertThat(this.authorizationRequestRepository.loadAuthorizationRequest(context)).isNull();
  }

  @Test
  public void doFilterWhenAuthorizationResponseValidThenAuthorizedClientSaved() throws Exception {
    String requestUri = "/login/oauth2/code/" + this.registration1.getRegistrationId();
    String state = "state";
    MockRequest request = get(requestUri).param(OAuth2ParameterNames.CODE, "code")
            .param(OAuth2ParameterNames.STATE, state)
            .build();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.setUpAuthorizationRequest(context, this.registration1, state);
    this.setUpAuthenticationResult(this.registration1);
    this.filter.doFilter(context, filterChain);
    OAuth2AuthorizedClient authorizedClient = this.authorizedClientRepository
            .loadAuthorizedClient(this.registration1.getRegistrationId(), this.loginAuthentication, context);
    assertThat(authorizedClient).isNotNull();
    assertThat(authorizedClient.getClientRegistration()).isEqualTo(this.registration1);
    assertThat(authorizedClient.getPrincipalName()).isEqualTo(this.principalName1);
    assertThat(authorizedClient.getAccessToken()).isNotNull();
    assertThat(authorizedClient.getRefreshToken()).isNotNull();
  }

  @Test
  public void doFilterWhenCustomFilterProcessesUrlThenFilterProcesses() throws Exception {
    String filterProcessesUrl = "/login/oauth2/custom/*";
    this.filter = spy(new OAuth2LoginAuthenticationFilter(this.clientRegistrationRepository,
            this.authorizedClientRepository, filterProcessesUrl));
    this.filter.setAuthenticationManager(this.authenticationManager);
    String requestUri = "/login/oauth2/custom/" + this.registration2.getRegistrationId();
    String state = "state";
    MockRequest request = get(requestUri).param(OAuth2ParameterNames.CODE, "code")
            .param(OAuth2ParameterNames.STATE, state)
            .build();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.setUpAuthorizationRequest(new MockServerHttpExchange(request, response), this.registration2, state);
    this.setUpAuthenticationResult(this.registration2);
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    verifyNoMoreInteractions(filterChain);
    verify(this.filter).attemptAuthentication(any(ServerHttpExchange.class));
  }

  @Test
  void callbackWithinApplicationKeepsTheFullRedirectUri() throws Exception {
    String path = "/app/login/oauth2/code/" + this.registration2.getRegistrationId();
    MockServerHttpExchange exchange = get(path).param(OAuth2ParameterNames.CODE, "code")
            .param(OAuth2ParameterNames.STATE, "state").buildContext("/app");
    setUpAuthorizationRequest(exchange, this.registration2, "state");
    setUpAuthenticationResult(this.registration2);
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(exchange, chain);
    ArgumentCaptor<OAuth2LoginAuthenticationToken> token = ArgumentCaptor.forClass(OAuth2LoginAuthenticationToken.class);
    verify(this.authenticationManager).authenticate(token.capture());
    var authorization = token.getValue().getAuthorizationExchange();
    assertThat(authorization.getAuthorizationRequest().getRedirectUri()).isEqualTo("http://localhost" + path);
    assertThat(authorization.getAuthorizationResponse().getRedirectUri()).isEqualTo("http://localhost" + path);
    assertThat(exchange.getResponse().getRedirectedUrl()).isEqualTo("/app/");
    verifyNoMoreInteractions(chain);
  }

  @Test
  public void doFilterWhenAuthorizationResponseHasDefaultPort80ThenRedirectUriMatchingExcludesPort() throws Exception {
    String requestUri = "/login/oauth2/code/" + this.registration2.getRegistrationId();
    String state = "state";
    MockRequest request = get(requestUri).param(OAuth2ParameterNames.CODE, "code")
            .param(OAuth2ParameterNames.STATE, state)
            .build();
    MockResponse response = new MockResponse();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.setUpAuthorizationRequest(context, this.registration2, state);
    this.setUpAuthenticationResult(this.registration2);

    FilterChain filterChain = mock(FilterChain.class);
    this.filter.doFilter(context, filterChain);
    ArgumentCaptor<Authentication> authenticationArgCaptor = ArgumentCaptor.forClass(Authentication.class);
    verify(this.authenticationManager).authenticate(authenticationArgCaptor.capture());
    OAuth2LoginAuthenticationToken authentication = (OAuth2LoginAuthenticationToken) authenticationArgCaptor.getValue();
    OAuth2AuthorizationRequest authorizationRequest = authentication.getAuthorizationExchange().getAuthorizationRequest();
    OAuth2AuthorizationResponse authorizationResponse = authentication.getAuthorizationExchange().getAuthorizationResponse();
    String expectedRedirectUri = "http://localhost/login/oauth2/code/registration-id-2";
    assertThat(authorizationRequest.getRedirectUri()).isEqualTo(expectedRedirectUri);
    assertThat(authorizationResponse.getRedirectUri()).isEqualTo(expectedRedirectUri);
  }

  @Test
  public void doFilterWhenAuthorizationResponseHasDefaultPort443ThenRedirectUriMatchingExcludesPort() throws Exception {
    String requestUri = "/login/oauth2/code/" + this.registration2.getRegistrationId();
    String state = "state";
    MockRequest request = get("https://example.com:443" + requestUri)
            .param(OAuth2ParameterNames.CODE, "code")
            .param(OAuth2ParameterNames.STATE, state)
            .build();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.setUpAuthorizationRequest(new MockServerHttpExchange(request, response), this.registration2, state);
    this.setUpAuthenticationResult(this.registration2);
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    ArgumentCaptor<Authentication> authenticationArgCaptor = ArgumentCaptor.forClass(Authentication.class);
    verify(this.authenticationManager).authenticate(authenticationArgCaptor.capture());
    OAuth2LoginAuthenticationToken authentication = (OAuth2LoginAuthenticationToken) authenticationArgCaptor
            .getValue();
    OAuth2AuthorizationRequest authorizationRequest = authentication.getAuthorizationExchange()
            .getAuthorizationRequest();
    OAuth2AuthorizationResponse authorizationResponse = authentication.getAuthorizationExchange()
            .getAuthorizationResponse();
    String expectedRedirectUri = "https://example.com/login/oauth2/code/registration-id-2";
    assertThat(authorizationRequest.getRedirectUri()).isEqualTo(expectedRedirectUri);
    assertThat(authorizationResponse.getRedirectUri()).isEqualTo(expectedRedirectUri);
  }

  @Test
  public void doFilterWhenAuthorizationResponseHasNonDefaultPortThenRedirectUriMatchingIncludesPort() throws Exception {
    String requestUri = "/login/oauth2/code/" + this.registration2.getRegistrationId();
    String state = "state";
    MockRequest request = get("https://example.com:9090" + requestUri)
            .param(OAuth2ParameterNames.CODE, "code")
            .param(OAuth2ParameterNames.STATE, state)
            .build();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.setUpAuthorizationRequest(context, this.registration2, state);
    this.setUpAuthenticationResult(this.registration2);
    this.filter.doFilter(context, filterChain);
    ArgumentCaptor<Authentication> authenticationArgCaptor = ArgumentCaptor.forClass(Authentication.class);
    verify(this.authenticationManager).authenticate(authenticationArgCaptor.capture());
    OAuth2LoginAuthenticationToken authentication = (OAuth2LoginAuthenticationToken) authenticationArgCaptor.getValue();
    OAuth2AuthorizationRequest authorizationRequest = authentication.getAuthorizationExchange().getAuthorizationRequest();
    OAuth2AuthorizationResponse authorizationResponse = authentication.getAuthorizationExchange().getAuthorizationResponse();
    String expectedRedirectUri = "https://example.com:9090/login/oauth2/code/registration-id-2";
    assertThat(authorizationRequest.getRedirectUri()).isEqualTo(expectedRedirectUri);
    assertThat(authorizationResponse.getRedirectUri()).isEqualTo(expectedRedirectUri);
  }

  // gh-6866
  @Test
  public void attemptAuthenticationShouldSetAuthenticationDetailsOnAuthenticationResult() throws Exception {
    String requestUri = "/login/oauth2/code/" + this.registration1.getRegistrationId();
    String state = "state";
    MockRequest request = get(requestUri).param(OAuth2ParameterNames.CODE, "code")
            .param(OAuth2ParameterNames.STATE, state)
            .build();
    WebAuthenticationDetails webAuthenticationDetails = mock(WebAuthenticationDetails.class);
    given(this.authenticationDetailsSource.buildDetails(any())).willReturn(webAuthenticationDetails);
    MockResponse response = new MockResponse();
    this.setUpAuthorizationRequest(new MockServerHttpExchange(request, response), this.registration2, state);
    this.setUpAuthenticationResult(this.registration2);
    Authentication result = this.filter.attemptAuthentication(new MockServerHttpExchange(request, response));
    assertThat(result.getDetails()).isEqualTo(webAuthenticationDetails);
  }

  // gh-10033
  @Test
  public void attemptAuthenticationWhenAuthenticationResultIsNullThenIllegalArgumentException() throws Exception {
    this.filter.setAuthenticationResultConverter((authentication) -> null);
    String requestUri = "/login/oauth2/code/" + this.registration1.getRegistrationId();
    String state = "state";
    MockRequest request = get(requestUri).param(OAuth2ParameterNames.CODE, "code")
            .param(OAuth2ParameterNames.STATE, state)
            .build();
    MockResponse response = new MockResponse();
    this.setUpAuthorizationRequest(new MockServerHttpExchange(request, response), this.registration1, state);
    this.setUpAuthenticationResult(this.registration1);
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.attemptAuthentication(new MockServerHttpExchange(request, response)));
  }

  // gh-10033
  @Test
  public void attemptAuthenticationWhenAuthenticationResultConverterSetThenUsed() {
    this.filter.setAuthenticationResultConverter(
            (authentication) -> new CustomOAuth2AuthenticationToken(authentication.getPrincipal(),
                    authentication.getAuthorities(), authentication.getClientRegistration().getRegistrationId()));
    String requestUri = "/login/oauth2/code/" + this.registration1.getRegistrationId();
    String state = "state";
    MockRequest request = get(requestUri).param(OAuth2ParameterNames.CODE, "code")
            .param(OAuth2ParameterNames.STATE, state)
            .build();
    MockResponse response = new MockResponse();
    this.setUpAuthorizationRequest(new MockServerHttpExchange(request, response), this.registration1, state);
    this.setUpAuthenticationResult(this.registration1);
    Authentication authenticationResult = this.filter.attemptAuthentication(new MockServerHttpExchange(request, response));
    assertThat(authenticationResult).isInstanceOf(CustomOAuth2AuthenticationToken.class);
  }

  private void setUpAuthorizationRequest(ServerHttpExchange request, ClientRegistration registration, String state) {
    Map<String, Object> attributes = new HashMap<>();
    attributes.put(OAuth2ParameterNames.REGISTRATION_ID, registration.getRegistrationId());
    OAuth2AuthorizationRequest authorizationRequest = OAuth2AuthorizationRequest.authorizationCode()
            .authorizationUri(registration.getProviderDetails().getAuthorizationUri())
            .clientId(registration.getClientId())
            .redirectUri(expandRedirectUri(request, registration))
            .scopes(registration.getScopes())
            .state(state)
            .attributes(attributes)
            .build();
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, request);
  }

  private String expandRedirectUri(ServerHttpExchange request, ClientRegistration clientRegistration) {
    String baseUrl = UriComponentsBuilder.forURIString(UrlUtils.buildFullRequestUrl(request))
            .replaceQuery(null)
            .replacePath(request.getRequestPath().contextPath().value())
            .build()
            .toUriString();
    Map<String, String> uriVariables = new HashMap<>();
    uriVariables.put("baseUrl", baseUrl);
    uriVariables.put("action", "login");
    uriVariables.put("registrationId", clientRegistration.getRegistrationId());
    return UriComponentsBuilder.forURIString(clientRegistration.getRedirectUri())
            .buildAndExpand(uriVariables)
            .toUriString();
  }

  private void setUpAuthenticationResult(ClientRegistration registration) {
    OAuth2User user = mock(OAuth2User.class);
    given(user.getName()).willReturn(this.principalName1);
    this.loginAuthentication = mock(OAuth2LoginAuthenticationToken.class);
    given(this.loginAuthentication.getPrincipal()).willReturn(user);
    given(this.loginAuthentication.getName()).willReturn(this.principalName1);
    given(this.loginAuthentication.getAuthorities()).willReturn(AuthorityUtils.createAuthorityList("ROLE_USER"));
    given(this.loginAuthentication.getClientRegistration()).willReturn(registration);
    given(this.loginAuthentication.getAuthorizationExchange())
            .willReturn(TestOAuth2AuthorizationExchanges.success());
    given(this.loginAuthentication.getAccessToken()).willReturn(mock(OAuth2AccessToken.class));
    given(this.loginAuthentication.getRefreshToken()).willReturn(mock(OAuth2RefreshToken.class));
    given(this.loginAuthentication.isAuthenticated()).willReturn(true);
    given(this.authenticationManager.authenticate(any(Authentication.class))).willReturn(this.loginAuthentication);
  }

  private static final class CustomOAuth2AuthenticationToken extends OAuth2AuthenticationToken {

    CustomOAuth2AuthenticationToken(OAuth2User principal, Collection<? extends GrantedAuthority> authorities,
            String authorizedClientRegistrationId) {
      super(principal, authorities, authorizedClientRegistrationId);
    }

  }

}

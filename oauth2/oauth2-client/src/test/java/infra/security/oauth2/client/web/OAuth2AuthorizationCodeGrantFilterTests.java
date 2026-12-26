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

package infra.security.oauth2.client.web;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;

import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.context.SecurityContextImpl;
import infra.security.oauth2.client.InMemoryOAuth2AuthorizedClientService;
import infra.security.oauth2.client.OAuth2AuthorizedClient;
import infra.security.oauth2.client.OAuth2AuthorizedClientService;
import infra.security.oauth2.client.authentication.OAuth2AuthorizationCodeAuthenticationToken;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import infra.security.oauth2.client.registration.TestClientRegistrations;
import infra.security.oauth2.core.OAuth2AuthorizationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.TestOAuth2AccessTokens;
import infra.security.oauth2.core.TestOAuth2RefreshTokens;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.core.endpoint.TestOAuth2AuthorizationExchanges;
import infra.security.oauth2.core.endpoint.TestOAuth2AuthorizationRequests;
import infra.security.web.savedrequest.HttpSessionRequestCache;
import infra.security.web.savedrequest.RequestCache;
import infra.security.web.savedrequest.SavedRequest;
import infra.security.web.util.UrlUtils;
import infra.session.Session;
import infra.util.CollectionUtils;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.security.web.servlet.TestMockHttpServletRequests.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link OAuth2AuthorizationCodeGrantFilter}.
 *
 * @author Joe Grandja
 * @author Parikshit Dutta
 */
public class OAuth2AuthorizationCodeGrantFilterTests {

  private ClientRegistration registration1;

  private String principalName1 = "principal-1";

  private ClientRegistrationRepository clientRegistrationRepository;

  private OAuth2AuthorizedClientService authorizedClientService;

  private OAuth2AuthorizedClientRepository authorizedClientRepository;

  private AuthenticationManager authenticationManager;

  private AuthorizationRequestRepository<OAuth2AuthorizationRequest> authorizationRequestRepository;

  private OAuth2AuthorizationCodeGrantFilter filter;

  @BeforeEach
  public void setup() {
    this.registration1 = TestClientRegistrations.clientRegistration().build();
    this.clientRegistrationRepository = new InMemoryClientRegistrationRepository(this.registration1);
    this.authorizedClientService = new InMemoryOAuth2AuthorizedClientService(this.clientRegistrationRepository);
    this.authorizedClientRepository = new AuthenticatedPrincipalOAuth2AuthorizedClientRepository(
            this.authorizedClientService);
    this.authorizationRequestRepository = new HttpSessionOAuth2AuthorizationRequestRepository();
    this.authenticationManager = mock(AuthenticationManager.class);
    this.filter = spy(new OAuth2AuthorizationCodeGrantFilter(this.clientRegistrationRepository,
            this.authorizedClientRepository, this.authenticationManager));
    this.filter.setAuthorizationRequestRepository(this.authorizationRequestRepository);
    TestingAuthenticationToken authentication = new TestingAuthenticationToken(this.principalName1, "password");
    authentication.setAuthenticated(true);
    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(authentication);
    SecurityContextHolder.setContext(securityContext);
  }

  @AfterEach
  public void cleanup() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void constructorWhenClientRegistrationRepositoryIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> new OAuth2AuthorizationCodeGrantFilter(null,
            this.authorizedClientRepository, this.authenticationManager));
  }

  @Test
  public void constructorWhenAuthorizedClientRepositoryIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new OAuth2AuthorizationCodeGrantFilter(this.clientRegistrationRepository, null,
                    this.authenticationManager));
  }

  @Test
  public void constructorWhenAuthenticationManagerIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new OAuth2AuthorizationCodeGrantFilter(this.clientRegistrationRepository,
                    this.authorizedClientRepository, null));
  }

  @Test
  public void setAuthorizationRequestRepositoryWhenAuthorizationRequestRepositoryIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setAuthorizationRequestRepository(null));
  }

  @Test
  public void setRequestCacheWhenRequestCacheIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setRequestCache(null));
  }

  @Test
  public void doFilterWhenNotAuthorizationResponseThenNotProcessed() throws Exception {
    String requestUri = "/path";
    MockRequest request = get(requestUri).build();
    // NOTE: A valid Authorization Response contains either a 'code' or 'error'
    // parameter.
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenAuthorizationRequestNotFoundThenNotProcessed() throws Exception {
    MockRequest authorizationRequest = createAuthorizationRequest("/path");
    MockRequest authorizationResponse = createAuthorizationResponse(authorizationRequest);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(authorizationResponse, response), filterChain);
    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenAuthorizationRequestRedirectUriDoesNotMatchThenNotProcessed() throws Exception {
    String requestUri = "/callback/client-1";
    MockRequest authorizationRequest = createAuthorizationRequest(requestUri);
    MockRequest authorizationResponse = createAuthorizationResponse(authorizationRequest);
    MockResponse response = new MockResponse();
    this.setUpAuthorizationRequest(new MockServerHttpExchange(authorizationRequest, response), this.registration1);
    authorizationResponse.setRequestURI(requestUri + "-no-match");
    FilterChain filterChain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(authorizationResponse, response), filterChain);
    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  // gh-7963
  @Test
  public void doFilterWhenAuthorizationRequestRedirectUriParametersMatchThenProcessed() throws Exception {
    // 1) redirect_uri with query parameters
    String requestUri = "/callback/client-1";
    Map<String, String> parameters = new LinkedHashMap<>();
    parameters.put("param1", "value1");
    parameters.put("param2", "value2");
    MockRequest authorizationRequest = createAuthorizationRequest(requestUri, parameters);
    MockResponse response = new MockResponse();
    this.setUpAuthorizationRequest(new MockServerHttpExchange(authorizationRequest, response), this.registration1);
    this.setUpAuthenticationResult(this.registration1);
    FilterChain filterChain = mock(FilterChain.class);
    MockRequest authorizationResponse = createAuthorizationResponse(authorizationRequest);
    this.filter.doFilter(new MockServerHttpExchange(authorizationResponse, response), filterChain);
    verifyNoInteractions(filterChain);
    // 2) redirect_uri with query parameters AND authorization response additional
    // parameters
    Map<String, String> additionalParameters = new LinkedHashMap<>();
    additionalParameters.put("auth-param1", "value1");
    additionalParameters.put("auth-param2", "value2");
    response = new MockResponse();
    this.setUpAuthorizationRequest(new MockServerHttpExchange(authorizationRequest, response), this.registration1);
    authorizationResponse = createAuthorizationResponse(authorizationRequest, additionalParameters);
    this.filter.doFilter(new MockServerHttpExchange(authorizationResponse, response), filterChain);
    verifyNoInteractions(filterChain);
  }

  // gh-7963
  @Test
  public void doFilterWhenAuthorizationRequestRedirectUriParametersDoesNotMatchThenNotProcessed() throws Exception {
    String requestUri = "/callback/client-1";
    Map<String, String> parameters = new LinkedHashMap<>();
    parameters.put("param1", "value1");
    parameters.put("param2", "value2");
    MockRequest authorizationRequest = createAuthorizationRequest(requestUri, parameters);
    MockResponse response = new MockResponse();
    this.setUpAuthorizationRequest(new MockServerHttpExchange(authorizationRequest, response), this.registration1);
    this.setUpAuthenticationResult(this.registration1);
    FilterChain filterChain = mock(FilterChain.class);
    // 1) Parameter value
    Map<String, String> parametersNotMatch = new LinkedHashMap<>(parameters);
    parametersNotMatch.put("param2", "value8");
    MockRequest authorizationResponse = createAuthorizationResponse(
            createAuthorizationRequest(requestUri, parametersNotMatch));
    authorizationResponse.setSession(authorizationRequest.getSession());
    this.filter.doFilter(new MockServerHttpExchange(authorizationResponse, response), filterChain);
    verify(filterChain, times(1)).doFilter(any(ServerHttpExchange.class));
    // 2) Parameter order
    parametersNotMatch = new LinkedHashMap<>();
    parametersNotMatch.put("param2", "value2");
    parametersNotMatch.put("param1", "value1");
    authorizationResponse = createAuthorizationResponse(createAuthorizationRequest(requestUri, parametersNotMatch));
    authorizationResponse.setSession(authorizationRequest.getSession());
    this.filter.doFilter(new MockServerHttpExchange(authorizationResponse, response), filterChain);
    verify(filterChain, times(2)).doFilter(any(ServerHttpExchange.class));
    // 3) Parameter missing
    parametersNotMatch = new LinkedHashMap<>(parameters);
    parametersNotMatch.remove("param2");
    authorizationResponse = createAuthorizationResponse(createAuthorizationRequest(requestUri, parametersNotMatch));
    authorizationResponse.setSession(authorizationRequest.getSession());
    this.filter.doFilter(new MockServerHttpExchange(authorizationResponse, response), filterChain);
    verify(filterChain, times(3)).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenAuthorizationRequestMatchThenAuthorizationRequestRemoved() throws Exception {
    MockRequest authorizationRequest = createAuthorizationRequest("/callback/client-1");
    MockRequest authorizationResponse = createAuthorizationResponse(authorizationRequest);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.setUpAuthorizationRequest(new MockServerHttpExchange(authorizationRequest, response), this.registration1);
    this.setUpAuthenticationResult(this.registration1);
    MockServerHttpExchange context = new MockServerHttpExchange(authorizationResponse, response);
    this.filter.doFilter(context, filterChain);
    assertThat(this.authorizationRequestRepository.loadAuthorizationRequest(context)).isNull();
  }

  @Test
  public void doFilterWhenAuthorizationFailsThenHandleOAuth2AuthorizationException() throws Exception {
    MockRequest authorizationRequest = createAuthorizationRequest("/callback/client-1");
    MockRequest authorizationResponse = createAuthorizationResponse(authorizationRequest);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.setUpAuthorizationRequest(new MockServerHttpExchange(authorizationRequest, response), this.registration1);
    OAuth2Error error = new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT);
    given(this.authenticationManager.authenticate(any(Authentication.class)))
            .willThrow(new OAuth2AuthorizationException(error));
    this.filter.doFilter(new MockServerHttpExchange(authorizationResponse, response), filterChain);
    assertThat(response.getRedirectedUrl()).isEqualTo("http://localhost/callback/client-1?error=invalid_grant");
  }

  @Test
  public void doFilterWhenAuthorizationSucceedsThenAuthorizedClientSavedToService() throws Exception {
    MockRequest authorizationRequest = createAuthorizationRequest("/callback/client-1");
    MockRequest authorizationResponse = createAuthorizationResponse(authorizationRequest);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.setUpAuthorizationRequest(new MockServerHttpExchange(authorizationRequest, response), this.registration1);
    this.setUpAuthenticationResult(this.registration1);
    this.filter.doFilter(new MockServerHttpExchange(authorizationResponse, response), filterChain);
    OAuth2AuthorizedClient authorizedClient = this.authorizedClientService
            .loadAuthorizedClient(this.registration1.getRegistrationId(), this.principalName1);
    assertThat(authorizedClient).isNotNull();
    assertThat(authorizedClient.getClientRegistration()).isEqualTo(this.registration1);
    assertThat(authorizedClient.getPrincipalName()).isEqualTo(this.principalName1);
    assertThat(authorizedClient.getAccessToken()).isNotNull();
    assertThat(authorizedClient.getRefreshToken()).isNotNull();
  }

  @Test
  public void doFilterWhenAuthorizationSucceedsThenRedirected() throws Exception {
    MockRequest authorizationRequest = createAuthorizationRequest("/callback/client-1");
    MockRequest authorizationResponse = createAuthorizationResponse(authorizationRequest);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.setUpAuthorizationRequest(new MockServerHttpExchange(authorizationRequest, response), this.registration1);
    this.setUpAuthenticationResult(this.registration1);
    this.filter.doFilter(new MockServerHttpExchange(authorizationResponse, response), filterChain);
    assertThat(response.getRedirectedUrl()).isEqualTo("http://localhost/callback/client-1");
  }

  @Test
  public void doFilterWhenCustomSecurityContextHolderStrategyThenUses() throws Exception {
    MockRequest authorizationRequest = createAuthorizationRequest("/callback/client-1");
    MockRequest authorizationResponse = createAuthorizationResponse(authorizationRequest);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.setUpAuthorizationRequest(new MockServerHttpExchange(authorizationRequest, response), this.registration1);
    this.setUpAuthenticationResult(this.registration1);
    SecurityContextHolderStrategy strategy = mock(SecurityContextHolderStrategy.class);
    given(strategy.getContext())
            .willReturn(new SecurityContextImpl(new TestingAuthenticationToken("user", "password")));
    this.filter.setSecurityContextHolderStrategy(strategy);
    this.filter.doFilter(new MockServerHttpExchange(authorizationResponse, response), filterChain);
    verify(strategy).getContext();
    assertThat(response.getRedirectedUrl()).isEqualTo("http://localhost/callback/client-1");
  }

  @Test
  public void doFilterWhenAuthorizationSucceedsAndHasSavedRequestThenRedirectToSavedRequest() throws Exception {
    String requestUri = "/saved-request";
    MockRequest request = get(requestUri).build();
    MockResponse response = new MockResponse();
    RequestCache requestCache = new HttpSessionRequestCache();
    requestCache.saveRequest(new MockServerHttpExchange(request, response));
    request.setRequestURI("/callback/client-1");
    request.addParameter(OAuth2ParameterNames.CODE, "code");
    request.addParameter(OAuth2ParameterNames.STATE, "state");
    FilterChain filterChain = mock(FilterChain.class);
    this.setUpAuthorizationRequest(new MockServerHttpExchange(request, response), this.registration1);
    this.setUpAuthenticationResult(this.registration1);
    String redirectUrl = requestCache.getRequest(new MockServerHttpExchange(request, response)).getRedirectUrl();
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    assertThat(response.getRedirectedUrl()).isEqualTo(redirectUrl);
  }

  @Test
  public void doFilterWhenAuthorizationSucceedsAndRequestCacheConfiguredThenRequestCacheUsed() throws Exception {
    MockRequest authorizationRequest = createAuthorizationRequest("/callback/client-1");
    MockRequest authorizationResponse = createAuthorizationResponse(authorizationRequest);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.setUpAuthorizationRequest(new MockServerHttpExchange(authorizationRequest, response), this.registration1);
    this.setUpAuthenticationResult(this.registration1);
    RequestCache requestCache = mock(RequestCache.class);
    SavedRequest savedRequest = mock(SavedRequest.class);
    String redirectUrl = "https://example.com/saved-request?success";
    given(savedRequest.getRedirectUrl()).willReturn(redirectUrl);
    given(requestCache.getRequest(any())).willReturn(savedRequest);
    this.filter.setRequestCache(requestCache);
    authorizationRequest.setRequestURI("/saved-request");
    requestCache.saveRequest(new MockServerHttpExchange(authorizationRequest, response));
    this.filter.doFilter(new MockServerHttpExchange(authorizationResponse, response), filterChain);
    verify(requestCache).getRequest(any(ServerHttpExchange.class));
    assertThat(response.getRedirectedUrl()).isEqualTo(redirectUrl);
  }

  @Test
  public void doFilterWhenAuthorizationSucceedsAndAnonymousAccessThenAuthorizedClientSavedToHttpSession()
          throws Exception {
    AnonymousAuthenticationToken anonymousPrincipal = new AnonymousAuthenticationToken("key-1234", "anonymousUser",
            AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(anonymousPrincipal);
    SecurityContextHolder.setContext(securityContext);
    MockRequest authorizationRequest = createAuthorizationRequest("/callback/client-1");
    MockRequest authorizationResponse = createAuthorizationResponse(authorizationRequest);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.setUpAuthorizationRequest(new MockServerHttpExchange(authorizationRequest, response), this.registration1);
    this.setUpAuthenticationResult(this.registration1);
    this.filter.doFilter(new MockServerHttpExchange(authorizationResponse, response), filterChain);
    OAuth2AuthorizedClient authorizedClient = this.authorizedClientRepository
            .loadAuthorizedClient(this.registration1.getRegistrationId(), anonymousPrincipal, new MockServerHttpExchange(authorizationResponse));
    assertThat(authorizedClient).isNotNull();
    assertThat(authorizedClient.getClientRegistration()).isEqualTo(this.registration1);
    assertThat(authorizedClient.getPrincipalName()).isEqualTo(anonymousPrincipal.getName());
    assertThat(authorizedClient.getAccessToken()).isNotNull();
    Session session = authorizationResponse.getSession(false);
    assertThat(session).isNotNull();
    @SuppressWarnings("unchecked")
    Map<String, OAuth2AuthorizedClient> authorizedClients = (Map<String, OAuth2AuthorizedClient>) session
            .getAttribute(HttpSessionOAuth2AuthorizedClientRepository.class.getName() + ".AUTHORIZED_CLIENTS");
    assertThat(authorizedClients).isNotEmpty();
    assertThat(authorizedClients).hasSize(1);
    assertThat(authorizedClients.values().iterator().next()).isSameAs(authorizedClient);
  }

  @Test
  public void doFilterWhenAuthorizationSucceedsAndAnonymousAccessNullAuthenticationThenAuthorizedClientSavedToHttpSession()
          throws Exception {
    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    SecurityContextHolder.setContext(securityContext); // null Authentication
    MockRequest authorizationRequest = createAuthorizationRequest("/callback/client-1");
    MockRequest authorizationResponse = createAuthorizationResponse(authorizationRequest);
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.setUpAuthorizationRequest(new MockServerHttpExchange(authorizationRequest, response), this.registration1);
    this.setUpAuthenticationResult(this.registration1);
    this.filter.doFilter(new MockServerHttpExchange(authorizationResponse, response), filterChain);
    OAuth2AuthorizedClient authorizedClient = this.authorizedClientRepository
            .loadAuthorizedClient(this.registration1.getRegistrationId(), null, new MockServerHttpExchange(authorizationResponse));
    assertThat(authorizedClient).isNotNull();
    assertThat(authorizedClient.getClientRegistration()).isEqualTo(this.registration1);
    assertThat(authorizedClient.getPrincipalName()).isEqualTo("anonymousUser");
    assertThat(authorizedClient.getAccessToken()).isNotNull();
    Session session = authorizationResponse.getSession(false);
    assertThat(session).isNotNull();
    @SuppressWarnings("unchecked")
    Map<String, OAuth2AuthorizedClient> authorizedClients = (Map<String, OAuth2AuthorizedClient>) session
            .getAttribute(HttpSessionOAuth2AuthorizedClientRepository.class.getName() + ".AUTHORIZED_CLIENTS");
    assertThat(authorizedClients).isNotEmpty();
    assertThat(authorizedClients).hasSize(1);
    assertThat(authorizedClients.values().iterator().next()).isSameAs(authorizedClient);
  }

  private static MockRequest createAuthorizationRequest(String requestUri) {
    return createAuthorizationRequest(requestUri, new LinkedHashMap<>());
  }

  private static MockRequest createAuthorizationRequest(String requestUri,
          Map<String, String> parameters) {
    MockRequest request = get(requestUri).build();
    if (CollectionUtils.isNotEmpty(parameters)) {
      parameters.forEach(request::addParameter);
      request.setQueryString(parameters.entrySet()
              .stream()
              .map((e) -> e.getKey() + "=" + e.getValue())
              .collect(Collectors.joining("&")));
    }
    return request;
  }

  private static MockRequest createAuthorizationResponse(MockRequest authorizationRequest) {
    return createAuthorizationResponse(authorizationRequest, new LinkedHashMap<>());
  }

  private static MockRequest createAuthorizationResponse(MockRequest authorizationRequest,
          Map<String, String> additionalParameters) {
    MockRequest authorizationResponse = new MockRequest(authorizationRequest.getMethod(),
            authorizationRequest.getRequestURI());
    authorizationRequest.getParameterMap().forEach(authorizationResponse::addParameter);
    authorizationResponse.addParameter(OAuth2ParameterNames.CODE, "code");
    authorizationResponse.addParameter(OAuth2ParameterNames.STATE, "state");
    additionalParameters.forEach(authorizationResponse::addParameter);
    authorizationResponse.setQueryString(authorizationResponse.getParameterMap()
            .entrySet()
            .stream()
            .map((e) -> e.getKey() + "=" + e.getValue()[0])
            .collect(Collectors.joining("&")));
    authorizationResponse.setSession(authorizationRequest.getSession());
    return authorizationResponse;
  }

  private void setUpAuthorizationRequest(ServerHttpExchange request,
          ClientRegistration registration) {
    Map<String, Object> attributes = new HashMap<>();
    attributes.put(OAuth2ParameterNames.REGISTRATION_ID, registration.getRegistrationId());
    OAuth2AuthorizationRequest authorizationRequest = TestOAuth2AuthorizationRequests.request()
            .attributes(attributes)
            .redirectUri(UrlUtils.buildFullRequestUrl(request))
            .build();
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, request);
  }

  private void setUpAuthenticationResult(ClientRegistration registration) {
    OAuth2AuthorizationCodeAuthenticationToken authentication = new OAuth2AuthorizationCodeAuthenticationToken(
            registration, TestOAuth2AuthorizationExchanges.success(), TestOAuth2AccessTokens.noScopes(),
            TestOAuth2RefreshTokens.refreshToken());
    given(this.authenticationManager.authenticate(any(Authentication.class))).willReturn(authentication);
  }

}

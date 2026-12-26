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

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import infra.http.HttpHeaders;
import infra.http.HttpStatus;
import infra.http.MediaType;
import infra.security.oauth2.client.ClientAuthorizationRequiredException;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import infra.security.oauth2.client.registration.TestClientRegistrations;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import infra.security.web.RedirectStrategy;
import infra.security.web.savedrequest.RequestCache;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.util.UriComponentsBuilder;

import static infra.security.web.servlet.TestMockHttpServletRequests.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.willAnswer;
import static org.mockito.BDDMockito.willThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * Tests for {@link OAuth2AuthorizationRequestRedirectFilter}.
 *
 * @author Joe Grandja
 */
public class OAuth2AuthorizationRequestRedirectFilterTests {

  private ClientRegistration registration1;

  private ClientRegistration registration2;

  private ClientRegistrationRepository clientRegistrationRepository;

  private OAuth2AuthorizationRequestRedirectFilter filter;

  private RequestCache requestCache;

  @BeforeEach
  public void setUp() {
    this.registration1 = TestClientRegistrations.clientRegistration().build();
    this.registration2 = TestClientRegistrations.clientRegistration2().build();
    this.clientRegistrationRepository = new InMemoryClientRegistrationRepository(this.registration1,
            this.registration2);
    this.filter = new OAuth2AuthorizationRequestRedirectFilter(this.clientRegistrationRepository);
    this.requestCache = mock(RequestCache.class);
    this.filter.setRequestCache(this.requestCache);
  }

  @Test
  public void constructorWhenClientRegistrationRepositoryIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new OAuth2AuthorizationRequestRedirectFilter((ClientRegistrationRepository) null));
  }

  @Test
  public void constructorWhenAuthorizationRequestBaseUriIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new OAuth2AuthorizationRequestRedirectFilter(this.clientRegistrationRepository, null));
  }

  @Test
  public void constructorWhenAuthorizationRequestResolverIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new OAuth2AuthorizationRequestRedirectFilter((OAuth2AuthorizationRequestResolver) null));
  }

  @Test
  public void setAuthorizationRequestRepositoryWhenAuthorizationRequestRepositoryIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setAuthorizationRequestRepository(null));
  }

  @Test
  public void setAuthorizationRedirectStrategyWhenAuthorizationRedirectStrategyIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setAuthorizationRedirectStrategy(null));
  }

  @Test
  public void setRequestCacheWhenRequestCacheIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setRequestCache(null));
  }

  @Test
  public void setAuthenticationFailureHandlerIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setAuthenticationFailureHandler(null));
  }

  @Test
  public void doFilterWhenNotAuthorizationRequestThenNextFilter() throws Exception {
    String requestUri = "/path";
    MockRequest request = get(requestUri).build();
    FilterChain filterChain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request), filterChain);
    verify(filterChain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenAuthorizationRequestWithInvalidClientThenStatusInternalServerError() throws Exception {
    String requestUri = OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI + "/"
            + this.registration1.getRegistrationId() + "-invalid";
    MockRequest request = get(requestUri).build();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.filter.doFilter(context, filterChain);
    context.flush();
    verifyNoMoreInteractions(filterChain);
    assertThat(response.getStatus()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR.value());
    assertThat(response.getErrorMessage()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR.getReasonPhrase());
  }

  @Test
  public void doFilterWhenAuthorizationRequestWithInvalidClientAndCustomFailureHandlerThenCustomError()
          throws Exception {
    String requestUri = OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI + "/"
            + this.registration1.getRegistrationId() + "-invalid";
    MockRequest request = get(requestUri).build();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.filter.setAuthenticationFailureHandler((request1, ex) -> {
      Throwable cause = ex.getCause();
      if (InvalidClientRegistrationIdException.class.isAssignableFrom(cause.getClass())) {
        request1.sendError(HttpStatus.BAD_REQUEST.value(), HttpStatus.BAD_REQUEST.getReasonPhrase());
      }
      else {
        request1.sendError(HttpStatus.INTERNAL_SERVER_ERROR.value(),
                HttpStatus.INTERNAL_SERVER_ERROR.getReasonPhrase());
      }
    });
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    verifyNoMoreInteractions(filterChain);
    assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
    assertThat(response.getErrorMessage()).isEqualTo(HttpStatus.BAD_REQUEST.getReasonPhrase());
  }

  @Test
  public void doFilterWhenAuthorizationRequestOAuth2LoginThenRedirectForAuthorization() throws Exception {
    String requestUri = OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI + "/"
            + this.registration1.getRegistrationId();
    MockRequest request = get(requestUri).build();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    verifyNoMoreInteractions(filterChain);
    assertThat(response.getRedirectedUrl()).matches("https://example.com/login/oauth/authorize\\?"
            + "response_type=code&client_id=client-id&" + "scope=read:user&state=.{15,}&"
            + "redirect_uri=http://localhost/login/oauth2/code/registration-id&code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256");
  }

  @Test
  public void doFilterWhenAuthorizationRequestOAuth2LoginThenAuthorizationRequestSaved() throws Exception {
    String requestUri = OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI + "/"
            + this.registration2.getRegistrationId();
    MockRequest request = get(requestUri).build();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    AuthorizationRequestRepository<OAuth2AuthorizationRequest> authorizationRequestRepository = mock(
            AuthorizationRequestRepository.class);
    this.filter.setAuthorizationRequestRepository(authorizationRequestRepository);
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    verifyNoMoreInteractions(filterChain);
    verify(authorizationRequestRepository).saveAuthorizationRequest(any(OAuth2AuthorizationRequest.class), any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenCustomAuthorizationRequestBaseUriThenRedirectForAuthorization() throws Exception {
    String authorizationRequestBaseUri = "/custom/authorization";
    this.filter = new OAuth2AuthorizationRequestRedirectFilter(this.clientRegistrationRepository,
            authorizationRequestBaseUri);
    String requestUri = authorizationRequestBaseUri + "/" + this.registration1.getRegistrationId();
    MockRequest request = get(requestUri).build();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    verifyNoMoreInteractions(filterChain);
    assertThat(response.getRedirectedUrl()).matches("https://example.com/login/oauth/authorize\\?"
            + "response_type=code&client_id=client-id&" + "scope=read:user&state=.{15,}&"
            + "redirect_uri=http://localhost/login/oauth2/code/registration-id&code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256");
  }

  @Test
  public void doFilterWhenNotAuthorizationRequestAndClientAuthorizationRequiredExceptionThrownThenRedirectForAuthorization()
          throws Exception {
    String requestUri = "/path";
    MockRequest request = get(requestUri).build();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    willThrow(new ClientAuthorizationRequiredException(this.registration1.getRegistrationId())).given(filterChain)
            .doFilter(any(ServerHttpExchange.class));
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    verify(filterChain).doFilter(any(ServerHttpExchange.class));
    assertThat(response.getRedirectedUrl()).matches("https://example.com/login/oauth/authorize\\?"
            + "response_type=code&client_id=client-id&" + "scope=read:user&state=.{15,}&"
            + "redirect_uri=http://localhost/authorize/oauth2/code/registration-id&code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256");
    verify(this.requestCache).saveRequest(any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterWhenNotAuthorizationRequestAndClientAuthorizationRequiredExceptionThrownButAuthorizationRequestNotResolvedThenStatusInternalServerError()
          throws Exception {
    String requestUri = "/path";
    MockRequest request = get(requestUri).build();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    willThrow(new ClientAuthorizationRequiredException(this.registration1.getRegistrationId())).given(filterChain)
            .doFilter(any(ServerHttpExchange.class));
    OAuth2AuthorizationRequestResolver resolver = mock(OAuth2AuthorizationRequestResolver.class);
    OAuth2AuthorizationRequestRedirectFilter filter = new OAuth2AuthorizationRequestRedirectFilter(resolver);
    filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    verify(filterChain).doFilter(any(ServerHttpExchange.class));
    verifyNoMoreInteractions(filterChain);
    assertThat(response.getStatus()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR.value());
    assertThat(response.getErrorMessage()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR.getReasonPhrase());
  }

  // gh-4911
  @Test
  public void doFilterWhenAuthorizationRequestAndAdditionalParametersProvidedThenAuthorizationRequestIncludesAdditionalParameters()
          throws Exception {
    String requestUri = OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI + "/"
            + this.registration1.getRegistrationId();
    MockRequest request = get(requestUri).build();
    request.addParameter("idp", "https://other.provider.com");
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    OAuth2AuthorizationRequestResolver defaultAuthorizationRequestResolver = new DefaultOAuth2AuthorizationRequestResolver(
            this.clientRegistrationRepository,
            OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI);
    OAuth2AuthorizationRequestResolver resolver = mock(OAuth2AuthorizationRequestResolver.class);
    OAuth2AuthorizationRequest result = OAuth2AuthorizationRequest
            .from(defaultAuthorizationRequestResolver.resolve(new MockServerHttpExchange(request)))
            .additionalParameters(Collections.singletonMap("idp", request.getParameter("idp")))
            .build();
    given(resolver.resolve(any())).willReturn(result);
    OAuth2AuthorizationRequestRedirectFilter filter = new OAuth2AuthorizationRequestRedirectFilter(resolver);
    filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    verifyNoMoreInteractions(filterChain);
    assertThat(response.getRedirectedUrl()).matches("https://example.com/login/oauth/authorize\\?"
            + "response_type=code&client_id=client-id&" + "scope=read:user&state=.{15,}&"
            + "redirect_uri=http://localhost/login/oauth2/code/registration-id&"
            + "code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256&idp=https://other.provider.com");
  }

  // gh-4911, gh-5244
  @Test
  public void doFilterWhenAuthorizationRequestAndCustomAuthorizationRequestUriSetThenCustomAuthorizationRequestUriUsed()
          throws Exception {
    String requestUri = OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI + "/"
            + this.registration1.getRegistrationId();
    MockRequest request = get(requestUri).build();
    String loginHintParamName = "login_hint";
    request.addParameter(loginHintParamName, "user@provider.com");
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    OAuth2AuthorizationRequestResolver defaultAuthorizationRequestResolver = new DefaultOAuth2AuthorizationRequestResolver(
            this.clientRegistrationRepository,
            OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI);
    OAuth2AuthorizationRequestResolver resolver = mock(OAuth2AuthorizationRequestResolver.class);
    OAuth2AuthorizationRequest defaultAuthorizationRequest = defaultAuthorizationRequestResolver.resolve(new MockServerHttpExchange(request));
    Map<String, Object> additionalParameters = new HashMap<>(defaultAuthorizationRequest.getAdditionalParameters());
    additionalParameters.put(loginHintParamName, request.getParameter(loginHintParamName));
    // @formatter:off
		String customAuthorizationRequestUri = UriComponentsBuilder
				.forURIString(defaultAuthorizationRequest.getAuthorizationRequestUri())
				.queryParam(loginHintParamName, additionalParameters.get(loginHintParamName))
				.build(true)
				.toUriString();
		OAuth2AuthorizationRequest result = OAuth2AuthorizationRequest
				.from(defaultAuthorizationRequestResolver.resolve(new MockServerHttpExchange(request)))
				.additionalParameters(Collections.singletonMap("idp", request.getParameter("idp")))
				.authorizationRequestUri(customAuthorizationRequestUri)
				.build();
		// @formatter:on
    given(resolver.resolve(any())).willReturn(result);
    OAuth2AuthorizationRequestRedirectFilter filter = new OAuth2AuthorizationRequestRedirectFilter(resolver);
    filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    verifyNoMoreInteractions(filterChain);
    assertThat(response.getRedirectedUrl()).matches("https://example.com/login/oauth/authorize\\?"
            + "response_type=code&client_id=client-id&" + "scope=read:user&state=.{15,}&"
            + "redirect_uri=http://localhost/login/oauth2/code/registration-id&"
            + "code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256&login_hint=user@provider\\.com");
  }

  @Test
  public void doFilterWhenCustomAuthorizationRedirectStrategySetThenCustomAuthorizationRedirectStrategyUsed()
          throws Exception {
    String requestUri = OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI + "/"
            + this.registration1.getRegistrationId();
    MockRequest request = get(requestUri).build();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    RedirectStrategy customRedirectStrategy = (httpRequest, url) -> {
      httpRequest.setStatus(HttpStatus.OK.value());
      httpRequest.setHeader(HttpHeaders.CONTENT_TYPE, MediaType.TEXT_PLAIN_VALUE);
      httpRequest.getWriter().write(url);
      httpRequest.getWriter().flush();
    };
    this.filter.setAuthorizationRedirectStrategy(customRedirectStrategy);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.filter.doFilter(context, filterChain);
    context.flush();
    verifyNoMoreInteractions(filterChain);
    assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
    assertThat(response.getContentType()).isEqualTo(MediaType.TEXT_PLAIN_VALUE);
    assertThat(response.getContentAsString(StandardCharsets.UTF_8))
            .matches("https://example.com/login/oauth/authorize\\?" + "response_type=code&client_id=client-id&"
                    + "scope=read:user&state=.{15,}&"
                    + "redirect_uri=http://localhost/login/oauth2/code/registration-id&code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256");
  }

  // gh-11602

  @Test
  public void doFilterWhenNotAuthorizationRequestAndClientAuthorizationRequiredExceptionThrownThenSaveRequestBeforeCommitted()
          throws Exception {
    String requestUri = "/path";
    MockRequest request = get(requestUri).build();
    MockResponse response = new MockResponse();
    FilterChain filterChain = mock(FilterChain.class);
    willAnswer((invocation) -> assertThat((invocation.<MockResponse>getArgument(1)).isCommitted()).isFalse())
            .given(this.requestCache).saveRequest(any(ServerHttpExchange.class));
    willThrow(new ClientAuthorizationRequiredException(this.registration1.getRegistrationId())).given(filterChain)
            .doFilter(any(ServerHttpExchange.class));
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    assertThat(response.isCommitted()).isTrue();
  }

}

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

package infra.security.cas.web;

import org.apereo.cas.client.proxy.ProxyGrantingTicketStorage;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.cas.ServiceProperties;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.context.SecurityContextImpl;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.context.SecurityContextRepository;
import infra.security.web.savedrequest.HttpSessionRequestCache;
import infra.session.Session;
import infra.test.util.ReflectionTestUtils;
import infra.web.FilterChain;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.security.web.servlet.TestMockHttpServletRequests.get;
import static infra.security.web.servlet.TestMockHttpServletRequests.post;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * Tests {@link CasAuthenticationFilter}.
 *
 * @author Ben Alex
 * @author Rob Winch
 */
public class CasAuthenticationFilterTests {

  @AfterEach
  public void tearDown() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void testGettersSetters() {
    CasAuthenticationFilter filter = new CasAuthenticationFilter();
    filter.setProxyGrantingTicketStorage(mock(ProxyGrantingTicketStorage.class));
    filter.setProxyReceptorUrl("/someurl");
    filter.setServiceProperties(new ServiceProperties());
  }

  @Test
  public void testNormalOperation() throws Exception {
    MockRequest request = post("/login/cas").param("ticket", "ST-0-ER94xMJmn6pha35CQRoZ").build();
    CasAuthenticationFilter filter = new CasAuthenticationFilter();
    filter.setAuthenticationManager((a) -> a);
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request))).isTrue();
    Authentication result = filter.attemptAuthentication(new MockServerHttpExchange(request));
    assertThat(result != null).isTrue();
  }

  @Test
  public void testNullServiceTicketHandledGracefully() throws Exception {
    CasAuthenticationFilter filter = new CasAuthenticationFilter();
    filter.setAuthenticationManager((a) -> {
      throw new BadCredentialsException("Rejected");
    });
    assertThatExceptionOfType(AuthenticationException.class).isThrownBy(
            () -> filter.attemptAuthentication(new MockServerHttpExchange()));
  }

  @Test
  public void testRequiresAuthenticationFilterProcessUrl() {
    String url = "/login/cas";
    CasAuthenticationFilter filter = new CasAuthenticationFilter();
    filter.setFilterProcessesUrl(url);
    MockRequest request = post(url).build();
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  public void testRequiresAuthenticationProxyRequest() {
    CasAuthenticationFilter filter = new CasAuthenticationFilter();
    MockRequest request = get("/pgtCallback").build();
    MockResponse response = new MockResponse();
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request, response))).isFalse();
//    filter.setProxyReceptorUrl(request.getServletPath());
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request, response))).isFalse();
    filter.setProxyGrantingTicketStorage(mock(ProxyGrantingTicketStorage.class));
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request, response))).isTrue();
    request = get("/other").build();
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request, response))).isFalse();
  }

  @Test
  public void testRequiresAuthenticationAuthAll() {
    ServiceProperties properties = new ServiceProperties();
    properties.setAuthenticateAllArtifacts(true);
    String url = "/login/cas";
    CasAuthenticationFilter filter = new CasAuthenticationFilter();
    filter.setFilterProcessesUrl(url);
    filter.setServiceProperties(properties);
    MockRequest request = post(url).build();
    MockResponse response = new MockResponse();
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request, response))).isTrue();
    request = post("/other").build();
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request, response))).isFalse();
    request.setParameter(properties.getArtifactParameter(), "value");
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request, response))).isTrue();
    SecurityContextHolder.getContext()
            .setAuthentication(new AnonymousAuthenticationToken("key", "principal",
                    AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request, response))).isTrue();
    SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("un", "principal"));
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request, response))).isTrue();
    SecurityContextHolder.getContext()
            .setAuthentication(new TestingAuthenticationToken("un", "principal", "ROLE_ANONYMOUS"));
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request, response))).isFalse();
  }

  @Test
  public void testAuthenticateProxyUrl() throws Exception {
    CasAuthenticationFilter filter = new CasAuthenticationFilter();
    MockRequest request = get("/pgtCallback").build();
    MockResponse response = new MockResponse();
    filter.setProxyGrantingTicketStorage(mock(ProxyGrantingTicketStorage.class));
//    filter.setProxyReceptorUrl(request.getServletPath());
    assertThat(filter.attemptAuthentication(new MockServerHttpExchange(request, response))).isNull();
  }

  @Test
  public void testDoFilterAuthenticateAll() throws Exception {
    AuthenticationSuccessHandler successHandler = mock(AuthenticationSuccessHandler.class);
    AuthenticationManager manager = mock(AuthenticationManager.class);
    Authentication authentication = new TestingAuthenticationToken("un", "pwd", "ROLE_USER");
    given(manager.authenticate(any(Authentication.class))).willReturn(authentication);
    ServiceProperties serviceProperties = new ServiceProperties();
    serviceProperties.setAuthenticateAllArtifacts(true);
    MockRequest request = post("/authenticate").param("ticket", "ST-1-123").build();
    MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    CasAuthenticationFilter filter = new CasAuthenticationFilter();
    filter.setServiceProperties(serviceProperties);
    filter.setAuthenticationSuccessHandler(successHandler);
    filter.setProxyGrantingTicketStorage(mock(ProxyGrantingTicketStorage.class));
    filter.setAuthenticationManager(manager);
    filter.afterPropertiesSet();
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull()
            .withFailMessage("Authentication is required");
    verify(chain).doFilter(new MockServerHttpExchange(request, response));
    verifyNoInteractions(successHandler);
    // validate for when the filterProcessUrl matches
//    filter.setFilterProcessesUrl(request.getServletPath());
    SecurityContextHolder.clearContext();
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verifyNoMoreInteractions(chain);
    verify(successHandler).onAuthenticationSuccess(new MockServerHttpExchange(request, response), authentication);
  }

  // SEC-1592
  @Test
  public void testChainNotInvokedForProxyReceptor() throws Exception {
    CasAuthenticationFilter filter = new CasAuthenticationFilter();
    MockRequest request = get("/pgtCallback").build();
    MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    filter.setProxyGrantingTicketStorage(mock(ProxyGrantingTicketStorage.class));
//    filter.setProxyReceptorUrl(request.getServletPath());
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verifyNoInteractions(chain);
  }

  @Test
  public void successfulAuthenticationWhenProxyRequestThenSavesSecurityContext() throws Exception {
    MockRequest request = new MockRequest();
    request.setParameter(ServiceProperties.DEFAULT_CAS_ARTIFACT_PARAMETER, "ticket");

    MockResponse response = new MockResponse();
    CasAuthenticationFilter filter = new CasAuthenticationFilter();
    ServiceProperties serviceProperties = new ServiceProperties();
    serviceProperties.setAuthenticateAllArtifacts(true);
    filter.setServiceProperties(serviceProperties);

    SecurityContextRepository securityContextRepository = mock(SecurityContextRepository.class);
    ReflectionTestUtils.setField(filter, "securityContextRepository", securityContextRepository);

    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    filter.successfulAuthentication(context, new MockFilterChain(), mock(Authentication.class));
    verify(securityContextRepository).saveContext(any(SecurityContext.class), eq(context));
  }

  @Test
  public void attemptAuthenticationWhenNoServiceTicketAndIsGatewayRequestThenRedirectToSavedRequestAndClearAttribute()
          throws Exception {
    CasAuthenticationFilter filter = new CasAuthenticationFilter();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    Session session = request.getSession(true);
    session.setAttribute(CasGatewayAuthenticationRedirectFilter.CAS_GATEWAY_AUTHENTICATION_ATTR, true);

    new HttpSessionRequestCache().saveRequest(new MockServerHttpExchange(request, response));

    Authentication authn = filter.attemptAuthentication(new MockServerHttpExchange(request, response));
    assertThat(authn).isNull();
    assertThat(response.getStatus()).isEqualTo(302);
    assertThat(response.getRedirectedUrl()).isEqualTo("http://localhost?continue");
    assertThat(session.getAttribute(CasGatewayAuthenticationRedirectFilter.CAS_GATEWAY_AUTHENTICATION_ATTR))
            .isNull();
  }

  @Test
  void successfulAuthenticationWhenSecurityContextRepositorySetThenUses() throws Exception {
    SecurityContextRepository securityContextRepository = mock(SecurityContextRepository.class);
    CasAuthenticationFilter filter = new CasAuthenticationFilter();
    filter.setSecurityContextRepository(securityContextRepository);
    filter.successfulAuthentication(new MockServerHttpExchange(),
            new MockFilterChain(), mock(Authentication.class));
    verify(securityContextRepository).saveContext(any(SecurityContext.class), any());
  }

  @Test
  void successfulAuthenticationWhenSecurityContextHolderStrategySetThenUses() throws Exception {
    SecurityContextHolderStrategy securityContextRepository = mock(SecurityContextHolderStrategy.class);
    given(securityContextRepository.createEmptyContext()).willReturn(new SecurityContextImpl());
    CasAuthenticationFilter filter = new CasAuthenticationFilter();
    filter.setSecurityContextHolderStrategy(securityContextRepository);
    filter.successfulAuthentication(new MockServerHttpExchange(), new MockFilterChain(), mock(Authentication.class));
    verify(securityContextRepository).setContext(any(SecurityContext.class));
  }

  @Test
  public void requiresAuthenticationWhenProxyRequestMatcherThenMatches() {
    CasAuthenticationFilter filter = new CasAuthenticationFilter();
    MockRequest request = get("/pgtCallback").build();
    MockResponse response = new MockResponse();
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request, response))).isFalse();
//    filter.setProxyReceptorMatcher(pathPattern(request.getServletPath()));
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request, response))).isFalse();
    filter.setProxyGrantingTicketStorage(mock(ProxyGrantingTicketStorage.class));
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request, response))).isTrue();
    request = get("/other").build();
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request, response))).isFalse();
  }

}

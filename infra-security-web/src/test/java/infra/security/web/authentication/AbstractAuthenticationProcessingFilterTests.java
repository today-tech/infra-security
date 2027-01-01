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

package infra.security.web.authentication;

import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.ArrayList;

import infra.logging.Logger;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.InternalAuthenticationServiceException;
import infra.security.authentication.NonBuildableAuthenticationToken;
import infra.security.authentication.SecurityAssertions;
import infra.security.authentication.TestAuthentication;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextImpl;
import infra.security.web.authentication.rememberme.AbstractRememberMeServicesTests;
import infra.security.web.authentication.rememberme.TokenBasedRememberMeServices;
import infra.security.web.authentication.session.SessionAuthenticationStrategy;
import infra.security.web.context.RequestAttributeSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.security.web.firewall.DefaultHttpFirewall;
import infra.security.web.util.matcher.RequestMatcher;
import infra.session.Session;
import infra.test.util.ReflectionTestUtils;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static infra.security.web.TestMockHttpRequests.Builder;
import static infra.security.web.TestMockHttpRequests.get;
import static infra.security.web.TestMockHttpRequests.post;
import static infra.security.web.util.matcher.PathPatternRequestMatcher.pathPattern;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests {@link AbstractAuthenticationProcessingFilter}.
 *
 * @author Ben Alex
 * @author Luke Taylor
 * @author Rob Winch
 */
@SuppressWarnings("deprecation")
public class AbstractAuthenticationProcessingFilterTests {

  SavedRequestAwareAuthenticationSuccessHandler successHandler;

  SimpleUrlAuthenticationFailureHandler failureHandler;

  private MockRequest createMockAuthenticationRequest() {
    return withMockAuthenticationRequest().build();
  }

  private Builder withMockAuthenticationRequest() {
    return get("http://www.example.com/j_mock_post");
  }

  @BeforeEach
  public void setUp() {
    this.successHandler = new SavedRequestAwareAuthenticationSuccessHandler();
    this.successHandler.setDefaultTargetUrl("/logged_in.jsp");
    this.failureHandler = new SimpleUrlAuthenticationFailureHandler();
    this.failureHandler.setDefaultFailureUrl("/failed.jsp");
    SecurityContextHolder.clearContext();
  }

  @AfterEach
  public void tearDown() {
    SecurityContextHolder.clearContext();
  }

  @Test
  void processingUrlIsApplicationRelativeButExplicitMatcherUsesItsOwnPath() {
    MockAuthenticationFilter filter = new MockAuthenticationFilter();
    var exchange = post("/app/login").buildContext("/app");
    filter.setFilterProcessesUrl("/login");
    assertThat(filter.requiresAuthentication(exchange)).isTrue();
    filter.setRequiresAuthenticationRequestMatcher(pathPattern("/login"));
    assertThat(filter.requiresAuthentication(exchange)).isFalse();
  }

  @Test
  public void testDefaultProcessesFilterUrlMatchesWithPathParameter() {
    MockRequest request = post("/login;jsessionid=I8MIONOSTHOR").build();
    MockResponse response = new MockResponse();
    MockAuthenticationFilter filter = new MockAuthenticationFilter();
    filter.setFilterProcessesUrl("/login");
    DefaultHttpFirewall firewall = new DefaultHttpFirewall();
    // the firewall ensures that path parameters are ignored
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    ServerHttpExchange firewallRequest = firewall.getFirewalledContext(context);
    assertThat(filter.requiresAuthentication(firewallRequest)).isTrue();
  }

  @Test
  public void testFilterProcessesUrlVariationsRespected() throws Exception {
    // Setup our HTTP request
    MockRequest request = withMockAuthenticationRequest()
            .requestUri("/j_OTHER_LOCATION")
            .build();
    // Setup our filter configuration

    // Setup our expectation that the filter chain will not be invoked, as we redirect
    // to defaultTargetUrl
    MockFilterChain chain = new MockFilterChain(false);
    MockResponse response = new MockResponse();
    // Setup our test object, to grant access
    MockAuthenticationFilter filter = new MockAuthenticationFilter(true);
    filter.setFilterProcessesUrl("/j_OTHER_LOCATION");
    filter.setAuthenticationSuccessHandler(this.successHandler);
    // Test
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(response.getRedirectedUrl()).isEqualTo("/logged_in.jsp");
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
    assertThat(SecurityContextHolder.getContext().getAuthentication().getPrincipal().toString()).isEqualTo("test");
  }

  @Test
  public void testGettersSetters() {
    AbstractAuthenticationProcessingFilter filter = new MockAuthenticationFilter();
    filter.setAuthenticationManager(mock(AuthenticationManager.class));
    filter.setFilterProcessesUrl("/p");
    filter.afterPropertiesSet();
    assertThat(filter.getRememberMeServices()).isNotNull();
    filter.setRememberMeServices(
            new TokenBasedRememberMeServices("key", new AbstractRememberMeServicesTests.MockUserDetailsService()));
    assertThat(filter.getRememberMeServices().getClass()).isEqualTo(TokenBasedRememberMeServices.class);
    assertThat(filter.getAuthenticationManager() != null).isTrue();
  }

  @Test
  public void testIgnoresAnyBasePathOtherThanFilterProcessesUrl() throws Exception {
    // Setup our HTTP request
    MockRequest request = withMockAuthenticationRequest()
            .requestUri("/mycontext/some.file.html")
            .build();
    // Setup our filter configuration

    // Setup our expectation that the filter chain will be invoked, as our request is
    // for a page the filter isn't monitoring
    MockFilterChain chain = new MockFilterChain(true);
    MockResponse response = new MockResponse();
    // Setup our test object, to deny access
    MockAuthenticationFilter filter = new MockAuthenticationFilter(false);
    // Test
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
  }

  @Test
  public void testNormalOperationWithDefaultFilterProcessesUrl() throws Exception {
    // Setup our HTTP request
    MockRequest request = createMockAuthenticationRequest();
    Session sessionPreAuth = request.getSession();
    // Setup our filter configuration

    // Setup our expectation that the filter chain will not be invoked, as we redirect
    // to defaultTargetUrl
    MockFilterChain chain = new MockFilterChain(false);
    MockResponse response = new MockResponse();
    // Setup our test object, to grant access
    MockAuthenticationFilter filter = new MockAuthenticationFilter(true);
    filter.setFilterProcessesUrl("/j_mock_post");
    filter.setSessionAuthenticationStrategy(mock(SessionAuthenticationStrategy.class));
    filter.setAuthenticationSuccessHandler(this.successHandler);
    filter.setAuthenticationFailureHandler(this.failureHandler);
    filter.setAuthenticationManager(mock(AuthenticationManager.class));
    filter.afterPropertiesSet();
    // Test
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(response.getRedirectedUrl()).isEqualTo("/logged_in.jsp");
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
    assertThat(SecurityContextHolder.getContext().getAuthentication().getPrincipal().toString()).isEqualTo("test");
    assertThat(request.getAttribute(RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME))
            .isNotNull();
    // Should still have the same session
    assertThat(request.getSession()).isEqualTo(sessionPreAuth);
  }

  @Test
  public void testNormalOperationWithDefaultFilterProcessesUrlAndAuthenticationManager() throws Exception {
    // Setup our HTTP request
    MockRequest request = createMockAuthenticationRequest();
    Session sessionPreAuth = request.getSession();
    // Setup our filter configuration

    // Setup our expectation that the filter chain will not be invoked, as we redirect
    // to defaultTargetUrl
    MockFilterChain chain = new MockFilterChain(false);
    MockResponse response = new MockResponse();
    // Setup our test object, to grant access
    MockAuthenticationFilter filter = new MockAuthenticationFilter("/j_mock_post",
            mock(AuthenticationManager.class));
    filter.setSessionAuthenticationStrategy(mock(SessionAuthenticationStrategy.class));
    filter.setAuthenticationSuccessHandler(this.successHandler);
    filter.setAuthenticationFailureHandler(this.failureHandler);
    filter.afterPropertiesSet();
    // Test
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(response.getRedirectedUrl()).isEqualTo("/logged_in.jsp");
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
    assertThat(SecurityContextHolder.getContext().getAuthentication().getPrincipal().toString()).isEqualTo("test");
    assertThat(request.getAttribute(RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME))
            .isNotNull();
    // Should still have the same session
    assertThat(request.getSession()).isEqualTo(sessionPreAuth);
  }

  @Test
  public void testNormalOperationWithRequestMatcherAndAuthenticationManager() throws Exception {
    // Setup our HTTP request
    MockRequest request = withMockAuthenticationRequest()
            .requestUri("/j_eradicate_corona_virus")
            .build();
    Session sessionPreAuth = request.getSession();
    // to defaultTargetUrl
    MockFilterChain chain = new MockFilterChain(false);
    MockResponse response = new MockResponse();
    // Setup our test object, to grant access
    MockAuthenticationFilter filter = new MockAuthenticationFilter(pathPattern("/j_eradicate_corona_virus"),
            mock(AuthenticationManager.class));
    filter.setSessionAuthenticationStrategy(mock(SessionAuthenticationStrategy.class));
    filter.setAuthenticationSuccessHandler(this.successHandler);
    filter.setAuthenticationFailureHandler(this.failureHandler);
    filter.afterPropertiesSet();
    // Test
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(response.getRedirectedUrl()).isEqualTo("/logged_in.jsp");
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
    assertThat(SecurityContextHolder.getContext().getAuthentication().getPrincipal().toString()).isEqualTo("test");
    assertThat(request.getAttribute(RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME))
            .isNotNull();
    // Should still have the same session
    assertThat(request.getSession()).isEqualTo(sessionPreAuth);
  }

  @Test
  public void testStartupDetectsInvalidAuthenticationManager() {
    AbstractAuthenticationProcessingFilter filter = new MockAuthenticationFilter();
    filter.setAuthenticationFailureHandler(this.failureHandler);
    this.successHandler.setDefaultTargetUrl("/");
    filter.setAuthenticationSuccessHandler(this.successHandler);
    filter.setFilterProcessesUrl("/login");
    assertThatIllegalArgumentException().isThrownBy(filter::afterPropertiesSet)
            .withMessage("authenticationManager must be specified");
  }

  @Test
  public void testStartupDetectsInvalidFilterProcessesUrl() {
    AbstractAuthenticationProcessingFilter filter = new MockAuthenticationFilter();
    filter.setAuthenticationFailureHandler(this.failureHandler);
    filter.setAuthenticationManager(mock(AuthenticationManager.class));
    filter.setAuthenticationSuccessHandler(this.successHandler);
    assertThatIllegalArgumentException().isThrownBy(() -> filter.setFilterProcessesUrl(null))
            .withMessage("pattern is required");
  }

  @Test
  public void testSuccessLoginThenFailureLoginResultsInSessionLosingToken() throws Exception {
    // Setup our HTTP request
    MockRequest request = createMockAuthenticationRequest();
    // Setup our filter configuration

    // Setup our expectation that the filter chain will not be invoked, as we redirect
    // to defaultTargetUrl
    MockFilterChain chain = new MockFilterChain(false);
    MockResponse response = new MockResponse();
    // Setup our test object, to grant access
    MockAuthenticationFilter filter = new MockAuthenticationFilter(true);
    filter.setFilterProcessesUrl("/j_mock_post");
    filter.setAuthenticationSuccessHandler(this.successHandler);
    // Test
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(response.getRedirectedUrl()).isEqualTo("/logged_in.jsp");
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
    assertThat(SecurityContextHolder.getContext().getAuthentication().getPrincipal().toString()).isEqualTo("test");
    // Now try again but this time have filter deny access
    // Setup our HTTP request
    // Setup our expectation that the filter chain will not be invoked, as we redirect
    // to authenticationFailureUrl
    chain = new MockFilterChain(false);
    response = new MockResponse();
    // Setup our test object, to deny access
    filter = new MockAuthenticationFilter(false);
    filter.setFilterProcessesUrl("/j_mock_post");
    filter.setAuthenticationFailureHandler(this.failureHandler);
    // Test
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  @Test
  public void testSuccessfulAuthenticationInvokesSuccessHandlerAndSetsContext() throws Exception {
    // Setup our HTTP request
    MockRequest request = createMockAuthenticationRequest();
    // Setup our filter configuration

    // Setup our expectation that the filter chain will be invoked, as we want to go
    // to the location requested in the session
    MockFilterChain chain = new MockFilterChain(true);
    MockResponse response = new MockResponse();
    // Setup our test object, to grant access
    MockAuthenticationFilter filter = new MockAuthenticationFilter(true);
    filter.setFilterProcessesUrl("/j_mock_post");
    AuthenticationSuccessHandler successHandler = mock(AuthenticationSuccessHandler.class);
    filter.setAuthenticationSuccessHandler(successHandler);
    // Test
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(successHandler).onAuthenticationSuccess(any(ServerHttpExchange.class), any(Authentication.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
    assertThat(request.getAttribute(RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME))
            .isNotNull();
  }

  @Test
  public void testSuccessfulAuthenticationThenDefaultDoesNotCreateSession() throws Exception {
    Authentication authentication = TestAuthentication.authenticatedUser();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockFilterChain chain = new MockFilterChain(false);
    MockAuthenticationFilter filter = new MockAuthenticationFilter();

    filter.successfulAuthentication(new MockServerHttpExchange(request, response), chain, authentication);

    assertThat(request.getSession(false)).isNull();
  }

  @Test
  public void testSuccessfulAuthenticationWhenCustomSecurityContextRepositoryThenAuthenticationSaved()
          throws Exception {
    ArgumentCaptor<SecurityContext> contextCaptor = ArgumentCaptor.forClass(SecurityContext.class);
    SecurityContextRepository repository = mock(SecurityContextRepository.class);
    Authentication authentication = TestAuthentication.authenticatedUser();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockFilterChain chain = new MockFilterChain(false);
    MockAuthenticationFilter filter = new MockAuthenticationFilter();
    filter.setSecurityContextRepository(repository);

    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    filter.successfulAuthentication(context, chain, authentication);

    verify(repository).saveContext(contextCaptor.capture(), eq(context));
    assertThat(contextCaptor.getValue().getAuthentication()).isEqualTo(authentication);
  }

  @Test
  public void testFailedAuthenticationInvokesFailureHandler() throws Exception {
    // Setup our HTTP request
    MockRequest request = createMockAuthenticationRequest();
    // Setup our filter configuration

    // Setup our expectation that the filter chain will not be invoked, as we redirect
    // to authenticationFailureUrl
    MockFilterChain chain = new MockFilterChain(false);
    MockResponse response = new MockResponse();
    // Setup our test object, to deny access
    MockAuthenticationFilter filter = new MockAuthenticationFilter(false);
    AuthenticationFailureHandler failureHandler = mock(AuthenticationFailureHandler.class);
    filter.setAuthenticationFailureHandler(failureHandler);
    // Test
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(failureHandler).onAuthenticationFailure(any(ServerHttpExchange.class), any(AuthenticationException.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  /**
   * SEC-571
   */
  @Test
  public void testNoSessionIsCreatedIfAllowSessionCreationIsFalse() throws Exception {
    MockRequest request = createMockAuthenticationRequest();

    MockFilterChain chain = new MockFilterChain(true);
    MockResponse response = new MockResponse();
    // Reject authentication, so exception would normally be stored in session
    MockAuthenticationFilter filter = new MockAuthenticationFilter(false);
    this.failureHandler.setAllowSessionCreation(false);
    filter.setAuthenticationFailureHandler(this.failureHandler);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(request.getSession(false)).isNull();
  }

  /**
   * SEC-462
   */
  @Test
  public void testLoginErrorWithNoFailureUrlSendsUnauthorizedStatus() throws Exception {
    MockRequest request = createMockAuthenticationRequest();

    MockFilterChain chain = new MockFilterChain(true);
    MockResponse response = new MockResponse();
    MockAuthenticationFilter filter = new MockAuthenticationFilter(false);
    this.successHandler.setDefaultTargetUrl("https://monkeymachine.co.uk/");
    filter.setAuthenticationSuccessHandler(this.successHandler);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(response.getStatus()).isEqualTo(401);
  }

  /**
   * SEC-1919
   */
  @Test
  public void loginErrorWithInternAuthenticationServiceExceptionLogsError() throws Exception {
    MockRequest request = createMockAuthenticationRequest();
    MockFilterChain chain = new MockFilterChain(true);
    MockResponse response = new MockResponse();
    Logger logger = mock(Logger.class);
    MockAuthenticationFilter filter = new MockAuthenticationFilter(false);
    ReflectionTestUtils.setField(filter, "logger", logger);
    filter.exceptionToThrow = new InternalAuthenticationServiceException("Mock requested to do so");
    this.successHandler.setDefaultTargetUrl("https://monkeymachine.co.uk/");
    filter.setAuthenticationSuccessHandler(this.successHandler);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(logger).error(anyString(), eq(filter.exceptionToThrow));
    assertThat(response.getStatus()).isEqualTo(401);
  }

  @Test
  void doFilterWhenAuthenticatedThenCombinesAuthorities() throws Exception {
    String ROLE_EXISTING = "ROLE_EXISTING";
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password",
            ROLE_EXISTING);
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    MockRequest request = createMockAuthenticationRequest();
    MockResponse response = new MockResponse();
    Authentication newAuthn = UsernamePasswordAuthenticationToken.authenticated(existingAuthn.getName(), "test",
            AuthorityUtils.createAuthorityList("TEST"));
    MockAuthenticationFilter filter = new MockAuthenticationFilter(newAuthn);
    filter.setMfaEnabled(true);
    filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain(false));
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    assertThat(authentication.getAuthorities()).extracting(GrantedAuthority::getAuthority)
            .containsExactlyInAnyOrder(ROLE_EXISTING, "TEST");
  }

  @Test
  void doFilterWhenDefaultThenMfaDisabled() throws Exception {
    String ROLE_EXISTING = "ROLE_EXISTING";
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password",
            ROLE_EXISTING);
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    MockRequest request = createMockAuthenticationRequest();
    MockResponse response = new MockResponse();
    Authentication newAuthn = UsernamePasswordAuthenticationToken.authenticated(existingAuthn.getName(), "test",
            AuthorityUtils.createAuthorityList("TEST"));
    MockAuthenticationFilter filter = new MockAuthenticationFilter(newAuthn);
    filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain(false));
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    assertThat(authentication).isEqualTo(newAuthn);
  }

  // gh-18112
  @Test
  void doFilterWhenDifferentPrincipalThenDoesNotCombine() throws Exception {
    String ROLE_EXISTING = "ROLE_EXISTING";
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password",
            ROLE_EXISTING);
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    MockRequest request = createMockAuthenticationRequest();
    MockResponse response = new MockResponse();
    Authentication newAuthn = UsernamePasswordAuthenticationToken
            .authenticated(existingAuthn.getName() + "different", "test", AuthorityUtils.createAuthorityList("TEST"));
    MockAuthenticationFilter filter = new MockAuthenticationFilter(newAuthn);
    filter.setMfaEnabled(true);
    filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain(false));
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    assertThat(authentication).isEqualTo(newAuthn);
  }

  /**
   * This is critical to avoid adding duplicate GrantedAuthority instances with the
   * same' authority when the issuedAt is too old and a new instance is requested.
   *
   * @throws Exception
   */
  @Test
  void doFilterWhenDefaultEqualsAuthorityThenNoDuplicates() throws Exception {
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password",
            new DefaultEqualsGrantedAuthority());
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    MockRequest request = createMockAuthenticationRequest();
    MockResponse response = new MockResponse();
    MockAuthenticationFilter filter = new MockAuthenticationFilter(
            new TestingAuthenticationToken("username", "password", new DefaultEqualsGrantedAuthority()));
    filter.setMfaEnabled(true);
    filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain(false));
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    assertThat(new ArrayList<GrantedAuthority>(authentication.getAuthorities()))
            .extracting(GrantedAuthority::getAuthority)
            .containsExactly(DefaultEqualsGrantedAuthority.AUTHORITY);
  }

  @Test
  void doFilterWhenNotOverridingToBuilderThenDoesNotMergeAuthorities() throws Exception {
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password", "FACTORONE");
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    MockRequest request = createMockAuthenticationRequest();
    MockResponse response = new MockResponse();
    MockAuthenticationFilter filter = new MockAuthenticationFilter(
            new NonBuildableAuthenticationToken("username", "password", "FACTORTWO"));
    filter.setMfaEnabled(true);
    filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain(false));
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    SecurityAssertions.assertThat(authentication)
            .authorities()
            .extracting(GrantedAuthority::getAuthority)
            .containsExactly("FACTORTWO");
  }

  /**
   * https://github.com/today-tech/today-security/pull/3905
   */
  @Test
  public void setRememberMeServicesShouldntAllowNulls() {
    AbstractAuthenticationProcessingFilter filter = new MockAuthenticationFilter();
    assertThatIllegalArgumentException().isThrownBy(() -> filter.setRememberMeServices(null));
  }

  private class MockAuthenticationFilter extends AbstractAuthenticationProcessingFilter {

    private static final String DEFAULT_FILTER_PROCESSING_URL = "/j_mock_post";

    private AuthenticationException exceptionToThrow;

    private final @Nullable Authentication authentication;

    MockAuthenticationFilter(Authentication authentication) {
      super(DEFAULT_FILTER_PROCESSING_URL);
      this.authentication = authentication;
      setupRememberMeServicesAndAuthenticationException();
    }

    MockAuthenticationFilter(boolean grantAccess) {
      this(createDefaultAuthentication(grantAccess));
    }

    private MockAuthenticationFilter() {
      this(null);
    }

    private MockAuthenticationFilter(String defaultFilterProcessingUrl,
            AuthenticationManager authenticationManager) {
      super(defaultFilterProcessingUrl, authenticationManager);
      setupRememberMeServicesAndAuthenticationException();
      this.authentication = createDefaultAuthentication(true);
    }

    private MockAuthenticationFilter(RequestMatcher requiresAuthenticationRequestMatcher,
            AuthenticationManager authenticationManager) {
      super(requiresAuthenticationRequestMatcher, authenticationManager);
      setupRememberMeServicesAndAuthenticationException();
      this.authentication = createDefaultAuthentication(true);
    }

    @Override
    public Authentication attemptAuthentication(ServerHttpExchange request)
            throws AuthenticationException {
      if (this.authentication != null) {
        return this.authentication;
      }
      else {
        throw this.exceptionToThrow;
      }
    }

    private void setupRememberMeServicesAndAuthenticationException() {
      setRememberMeServices(new NullRememberMeServices());
      this.exceptionToThrow = new BadCredentialsException("Mock requested to do so");
    }

    private static @Nullable Authentication createDefaultAuthentication(boolean grantAccess) {
      if (!grantAccess) {
        return null;
      }
      return UsernamePasswordAuthenticationToken.authenticated("test", "test",
              AuthorityUtils.createAuthorityList("TEST"));
    }

  }

  private class MockFilterChain implements FilterChain {

    private boolean expectToProceed;

    MockFilterChain(boolean expectToProceed) {
      this.expectToProceed = expectToProceed;
    }

    @Override
    public void doFilter(ServerHttpExchange request) throws Exception {
      if (!this.expectToProceed) {
        fail("Did not expect filter chain to proceed");
      }
    }

  }

}

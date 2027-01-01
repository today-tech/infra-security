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

package infra.security.web.authentication.preauth;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.stubbing.Answer;

import java.util.ArrayList;

import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.NonBuildableAuthenticationToken;
import infra.security.authentication.SecurityAssertions;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextImpl;
import infra.security.core.userdetails.User;
import infra.security.web.WebAttributes;
import infra.security.web.authentication.DefaultEqualsGrantedAuthority;
import infra.security.web.authentication.ForwardAuthenticationFailureHandler;
import infra.security.web.authentication.ForwardAuthenticationSuccessHandler;
import infra.security.web.context.SecurityContextRepository;
import infra.security.web.util.matcher.AnyRequestMatcher;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static infra.security.web.util.matcher.PathPatternRequestMatcher.pathPattern;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * @author Rob Winch
 * @author Tadaya Tsuyukubo
 *
 */
public class AbstractPreAuthenticatedProcessingFilterTests {

  private AbstractPreAuthenticatedProcessingFilter filter;

  @BeforeEach
  public void createFilter() {
    this.filter = new AbstractPreAuthenticatedProcessingFilter() {
      @Override
      protected Object getPreAuthenticatedCredentials(ServerHttpExchange request) {
        return "n/a";
      }

      @Override
      protected Object getPreAuthenticatedPrincipal(ServerHttpExchange request) {
        return "doesntmatter";
      }
    };
    SecurityContextHolder.clearContext();
  }

  @AfterEach
  public void tearDown() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void filterChainProceedsOnFailedAuthenticationByDefault() throws Exception {
    AuthenticationManager am = mock(AuthenticationManager.class);
    given(am.authenticate(any(Authentication.class))).willThrow(new BadCredentialsException(""));
    this.filter.setAuthenticationManager(am);
    this.filter.afterPropertiesSet();
    this.filter.doFilter(new MockServerHttpExchange(), mock(FilterChain.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  /* SEC-881 */
  @Test
  public void exceptionIsThrownOnFailedAuthenticationIfContinueFilterChainOnUnsuccessfulAuthenticationSetToFalse()
          throws Exception {
    AuthenticationManager am = mock(AuthenticationManager.class);
    given(am.authenticate(any(Authentication.class))).willThrow(new BadCredentialsException(""));
    this.filter.setContinueFilterChainOnUnsuccessfulAuthentication(false);
    this.filter.setAuthenticationManager(am);
    this.filter.afterPropertiesSet();
    assertThatExceptionOfType(BadCredentialsException.class).isThrownBy(() -> this.filter
            .doFilter(new MockServerHttpExchange(), mock(FilterChain.class)));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  @Test
  public void testAfterPropertiesSet() {
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter();
    assertThatIllegalArgumentException().isThrownBy(filter::afterPropertiesSet);
  }

  // SEC-2045
  @Test
  public void testAfterPropertiesSetInvokesSuper() throws Exception {
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter();
    AuthenticationManager am = mock(AuthenticationManager.class);
    filter.setAuthenticationManager(am);
    filter.afterPropertiesSet();
    assertThat(filter.initFilterBeanInvoked).isTrue();
  }

  @Test
  public void testDoFilterAuthenticated() throws Exception {
    testDoFilter(true);
  }

  @Test
  public void testDoFilterUnauthenticated() throws Exception {
    testDoFilter(false);
  }

  // SEC-1968
  @Test
  public void nullPreAuthenticationClearsPreviousUser() throws Exception {
    SecurityContextHolder.getContext()
            .setAuthentication(new TestingAuthenticationToken("oldUser", "pass", "ROLE_USER"));
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter();
    filter.principal = null;
    filter.setCheckForPrincipalChanges(true);
    filter.doFilter(new MockServerHttpExchange(), new MockFilterChain());
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  @Test
  public void nullPreAuthenticationPerservesPreviousUserCheckPrincipalChangesFalse() throws Exception {
    TestingAuthenticationToken authentication = new TestingAuthenticationToken("oldUser", "pass", "ROLE_USER");
    SecurityContextHolder.getContext().setAuthentication(authentication);
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter();
    filter.principal = null;
    filter.doFilter(new MockServerHttpExchange(), new MockFilterChain());
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isEqualTo(authentication);
  }

  @Test
  public void requiresAuthenticationFalsePrincipalString() throws Exception {
    Object principal = "sameprincipal";
    SecurityContextHolder.getContext()
            .setAuthentication(new TestingAuthenticationToken(principal, "something", "ROLE_USER"));
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockFilterChain chain = new MockFilterChain();
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter();
    filter.setCheckForPrincipalChanges(true);
    filter.principal = principal;
    AuthenticationManager am = mock(AuthenticationManager.class);
    filter.setAuthenticationManager(am);
    filter.afterPropertiesSet();
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verifyNoMoreInteractions(am);
  }

  @Test
  public void requiresAuthenticationTruePrincipalString() throws Exception {
    Object currentPrincipal = "currentUser";
    TestingAuthenticationToken authRequest = new TestingAuthenticationToken(currentPrincipal, "something",
            "ROLE_USER");
    SecurityContextHolder.getContext().setAuthentication(authRequest);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockFilterChain chain = new MockFilterChain();
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter();
    filter.setCheckForPrincipalChanges(true);
    filter.principal = "newUser";
    AuthenticationManager am = mock(AuthenticationManager.class);
    filter.setAuthenticationManager(am);
    filter.afterPropertiesSet();
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(am).authenticate(any(PreAuthenticatedAuthenticationToken.class));
  }

  @Test
  public void callsAuthenticationSuccessHandlerOnSuccessfulAuthentication() throws Exception {
    Object currentPrincipal = "currentUser";
    TestingAuthenticationToken authRequest = new TestingAuthenticationToken(currentPrincipal, "something",
            "ROLE_USER");
    SecurityContextHolder.getContext().setAuthentication(authRequest);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockFilterChain chain = new MockFilterChain();
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter();
    filter.setAuthenticationSuccessHandler(new ForwardAuthenticationSuccessHandler("/forwardUrl"));
    filter.setCheckForPrincipalChanges(true);
    filter.principal = "newUser";
    AuthenticationManager am = mock(AuthenticationManager.class);
    filter.setAuthenticationManager(am);
    filter.afterPropertiesSet();
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(am).authenticate(any(PreAuthenticatedAuthenticationToken.class));
    assertThat(response.getForwardedUrl()).isEqualTo("/forwardUrl");
  }

  @Test
  public void securityContextRepository() throws Exception {
    SecurityContextRepository securityContextRepository = mock(SecurityContextRepository.class);
    Object currentPrincipal = "currentUser";
    TestingAuthenticationToken authRequest = new TestingAuthenticationToken(currentPrincipal, "something",
            "ROLE_USER");
    SecurityContextHolder.getContext().setAuthentication(authRequest);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockFilterChain chain = new MockFilterChain();
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter();
    filter.setSecurityContextRepository(securityContextRepository);
    filter.setAuthenticationSuccessHandler(new ForwardAuthenticationSuccessHandler("/forwardUrl"));
    filter.setCheckForPrincipalChanges(true);
    filter.principal = "newUser";
    AuthenticationManager am = mock(AuthenticationManager.class);
    given(am.authenticate(any())).willReturn(authRequest);
    filter.setAuthenticationManager(am);
    filter.afterPropertiesSet();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    filter.doFilter(context, chain);
    ArgumentCaptor<SecurityContext> contextArg = ArgumentCaptor.forClass(SecurityContext.class);
    verify(securityContextRepository).saveContext(contextArg.capture(), eq(context));
    assertThat(contextArg.getValue().getAuthentication().getPrincipal()).isEqualTo(authRequest.getName());
  }

  @Test
  public void callsAuthenticationFailureHandlerOnFailedAuthentication() throws Exception {
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockFilterChain chain = new MockFilterChain();
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter();
    filter.setAuthenticationFailureHandler(new ForwardAuthenticationFailureHandler("/forwardUrl"));
    filter.setCheckForPrincipalChanges(true);
    AuthenticationManager am = mock(AuthenticationManager.class);
    given(am.authenticate(any(PreAuthenticatedAuthenticationToken.class)))
            .willThrow(new PreAuthenticatedCredentialsNotFoundException("invalid"));
    filter.setAuthenticationManager(am);
    filter.afterPropertiesSet();
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(am).authenticate(any(PreAuthenticatedAuthenticationToken.class));
    assertThat(response.getForwardedUrl()).isEqualTo("/forwardUrl");
    assertThat(request.getAttribute(WebAttributes.AUTHENTICATION_EXCEPTION)).isNotNull();
  }

  // SEC-2078
  @Test
  public void requiresAuthenticationFalsePrincipalNotString() throws Exception {
    Object principal = new Object();
    SecurityContextHolder.getContext()
            .setAuthentication(new TestingAuthenticationToken(principal, "something", "ROLE_USER"));
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockFilterChain chain = new MockFilterChain();
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter();
    filter.setCheckForPrincipalChanges(true);
    filter.principal = principal;
    AuthenticationManager am = mock(AuthenticationManager.class);
    filter.setAuthenticationManager(am);
    filter.afterPropertiesSet();
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verifyNoMoreInteractions(am);
  }

  @Test
  public void requiresAuthenticationFalsePrincipalUser() throws Exception {
    User currentPrincipal = new User("user", "password", AuthorityUtils.createAuthorityList("ROLE_USER"));
    UsernamePasswordAuthenticationToken currentAuthentication = UsernamePasswordAuthenticationToken
            .authenticated(currentPrincipal, currentPrincipal.getPassword(), currentPrincipal.getAuthorities());
    SecurityContextHolder.getContext().setAuthentication(currentAuthentication);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockFilterChain chain = new MockFilterChain();
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter();
    filter.setCheckForPrincipalChanges(true);
    filter.principal = new User(currentPrincipal.getUsername(), currentPrincipal.getPassword(),
            AuthorityUtils.NO_AUTHORITIES);
    AuthenticationManager am = mock(AuthenticationManager.class);
    filter.setAuthenticationManager(am);
    filter.afterPropertiesSet();
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verifyNoMoreInteractions(am);
  }

  @Test
  public void requiresAuthenticationTruePrincipalNotString() throws Exception {
    Object currentPrincipal = new Object();
    TestingAuthenticationToken authRequest = new TestingAuthenticationToken(currentPrincipal, "something",
            "ROLE_USER");
    SecurityContextHolder.getContext().setAuthentication(authRequest);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockFilterChain chain = new MockFilterChain();
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter();
    filter.setCheckForPrincipalChanges(true);
    filter.principal = new Object();
    AuthenticationManager am = mock(AuthenticationManager.class);
    filter.setAuthenticationManager(am);
    filter.afterPropertiesSet();
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(am).authenticate(any(PreAuthenticatedAuthenticationToken.class));
  }

  @Test
  public void requiresAuthenticationOverridePrincipalChangedTrue() throws Exception {
    Object principal = new Object();
    SecurityContextHolder.getContext()
            .setAuthentication(new TestingAuthenticationToken(principal, "something", "ROLE_USER"));
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockFilterChain chain = new MockFilterChain();
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter() {
      @Override
      protected boolean principalChanged(ServerHttpExchange request, Authentication currentAuthentication) {
        return true;
      }
    };
    filter.setCheckForPrincipalChanges(true);
    filter.principal = principal;
    AuthenticationManager am = mock(AuthenticationManager.class);
    filter.setAuthenticationManager(am);
    filter.afterPropertiesSet();
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(am).authenticate(any(PreAuthenticatedAuthenticationToken.class));
  }

  @Test
  public void requiresAuthenticationOverridePrincipalChangedFalse() throws Exception {
    Object principal = new Object();
    SecurityContextHolder.getContext()
            .setAuthentication(new TestingAuthenticationToken(principal, "something", "ROLE_USER"));
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockFilterChain chain = new MockFilterChain();
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter() {
      @Override
      protected boolean principalChanged(ServerHttpExchange request, Authentication currentAuthentication) {
        return false;
      }
    };
    filter.setCheckForPrincipalChanges(true);
    filter.principal = principal;
    AuthenticationManager am = mock(AuthenticationManager.class);
    filter.setAuthenticationManager(am);
    filter.afterPropertiesSet();
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verifyNoMoreInteractions(am);
  }

  @Test
  public void requestNotMatchRequestMatcher() throws Exception {
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockFilterChain chain = new MockFilterChain();
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter();
    filter.setRequiresAuthenticationRequestMatcher(pathPattern("/no-matching"));
    AuthenticationManager am = mock(AuthenticationManager.class);
    filter.setAuthenticationManager(am);
    filter.afterPropertiesSet();
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verifyNoMoreInteractions(am);
  }

  @Test
  public void requestMatchesRequestMatcher() throws Exception {
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockFilterChain chain = new MockFilterChain();
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter();
    filter.setRequiresAuthenticationRequestMatcher(pathPattern("/**"));
    AuthenticationManager am = mock(AuthenticationManager.class);
    filter.setAuthenticationManager(am);
    filter.afterPropertiesSet();
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(am).authenticate(any(PreAuthenticatedAuthenticationToken.class));
  }

  @Test
  void doFilterWhenAuthenticatedThenCombinesAuthorities() throws Exception {
    String ROLE_EXISTING = "ROLE_EXISTING";
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password",
            ROLE_EXISTING);
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    this.filter = createFilterAuthenticatesWith(new TestingAuthenticationToken("username", "password", "TEST"));
    this.filter.setMfaEnabled(true);
    this.filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    // @formatter:off
		assertThat(authentication.getAuthorities())
				.extracting(GrantedAuthority::getAuthority)
				.containsExactlyInAnyOrder(ROLE_EXISTING, "TEST");
		// @formatter:on
  }

  @Test
  void doFilterWhenDefaultThenMfaDisabled() throws Exception {
    String ROLE_EXISTING = "ROLE_EXISTING";
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password",
            ROLE_EXISTING);
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    TestingAuthenticationToken newAuthn = new TestingAuthenticationToken("username", "password", "TEST");
    this.filter = createFilterAuthenticatesWith(newAuthn);
    this.filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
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
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    TestingAuthenticationToken newAuthn = new TestingAuthenticationToken(existingAuthn.getName() + "different",
            "password", "TEST");
    this.filter = createFilterAuthenticatesWith(newAuthn);
    this.filter.setMfaEnabled(true);
    this.filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    assertThat(authentication).isEqualTo(newAuthn);
  }

  /**
   * This is critical to avoid adding duplicate GrantedAuthority instances with the
   * same' authority when the issuedAt is too old and a new instance is requested.
   */
  @Test
  void doFilterWhenDefaultEqualsGrantedAuthorityThenNoDuplicates() throws Exception {
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password",
            new DefaultEqualsGrantedAuthority());
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    this.filter = createFilterAuthenticatesWith(
            new TestingAuthenticationToken("username", "password", new DefaultEqualsGrantedAuthority()));
    this.filter.setMfaEnabled(true);
    this.filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    // @formatter:off
		assertThat(new ArrayList<GrantedAuthority>(authentication.getAuthorities()))
				.extracting(GrantedAuthority::getAuthority)
				.containsExactly(DefaultEqualsGrantedAuthority.AUTHORITY);
		// @formatter:on
  }

  @Test
  void doFilterWhenNotOverridingToBuilderThenDoesNotMergeAuthorities() throws Exception {
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password", "FACTORONE");
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    this.filter = createFilterAuthenticatesWith(
            new NonBuildableAuthenticationToken("username", "password", "FACTORTWO"));
    this.filter.setMfaEnabled(true);
    this.filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    SecurityAssertions.assertThat(authentication)
            .authorities()
            .extracting(GrantedAuthority::getAuthority)
            .containsExactly("FACTORTWO");
  }

  private AbstractPreAuthenticatedProcessingFilter createFilterAuthenticatesWith(Authentication authentication) {
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter();
    filter.setRequiresAuthenticationRequestMatcher(AnyRequestMatcher.INSTANCE);
    AuthenticationManager am = mock(AuthenticationManager.class);
    given(am.authenticate(any())).willReturn(authentication);
    filter.setAuthenticationManager(am);
    return filter;
  }

  private void testDoFilter(boolean grantAccess) throws Exception {
    MockRequest req = new MockRequest();
    MockResponse res = new MockResponse();
    getFilter(grantAccess).doFilter(new MockServerHttpExchange(req, res), new MockFilterChain());
    assertThat(null != SecurityContextHolder.getContext().getAuthentication()).isEqualTo(grantAccess);
  }

  private static ConcretePreAuthenticatedProcessingFilter getFilter(boolean grantAccess) throws Exception {
    ConcretePreAuthenticatedProcessingFilter filter = new ConcretePreAuthenticatedProcessingFilter();
    AuthenticationManager am = mock(AuthenticationManager.class);
    if (!grantAccess) {
      given(am.authenticate(any(Authentication.class))).willThrow(new BadCredentialsException(""));
    }
    else {
      given(am.authenticate(any(Authentication.class)))
              .willAnswer((Answer<Authentication>) (invocation) -> (Authentication) invocation.getArguments()[0]);
    }
    filter.setAuthenticationManager(am);
    filter.afterPropertiesSet();
    return filter;
  }

  private static class ConcretePreAuthenticatedProcessingFilter extends AbstractPreAuthenticatedProcessingFilter {

    private Object principal = "testPrincipal";

    private boolean initFilterBeanInvoked;

    @Override
    protected Object getPreAuthenticatedPrincipal(ServerHttpExchange httpRequest) {
      return this.principal;
    }

    @Override
    protected Object getPreAuthenticatedCredentials(ServerHttpExchange httpRequest) {
      return "testCredentials";
    }

    @Override
    protected void initFilterBean() throws Exception {
      super.initFilterBean();
      this.initFilterBeanInvoked = true;
    }

  }

}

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

package infra.security.web.authentication;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.stubbing.Answer;

import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;

import static infra.security.web.servlet.TestMockHttpServletRequests.post;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * Tests {@link UsernamePasswordAuthenticationFilter}.
 *
 * @author Ben Alex
 */
public class UsernamePasswordAuthenticationFilterTests {

  @Test
  public void testNormalOperation() {
    MockRequest request = new MockRequest("POST", "/");
    request.addParameter(UsernamePasswordAuthenticationFilter.INFRA_SECURITY_FORM_USERNAME_KEY, "rod");
    request.addParameter(UsernamePasswordAuthenticationFilter.INFRA_SECURITY_FORM_PASSWORD_KEY, "koala");
    UsernamePasswordAuthenticationFilter filter = new UsernamePasswordAuthenticationFilter();
    filter.setAuthenticationManager(createAuthenticationManager());
    // filter.init(null);
    Authentication result = filter.attemptAuthentication(new MockServerHttpExchange(request));
    assertThat(result != null).isTrue();
    assertThat(((WebAuthenticationDetails) result.getDetails()).getRemoteAddress()).isEqualTo("127.0.0.1");
  }

  @Test
  public void testConstructorInjectionOfAuthenticationManager() {
    MockRequest request = new MockRequest("POST", "/");
    request.addParameter(UsernamePasswordAuthenticationFilter.INFRA_SECURITY_FORM_USERNAME_KEY, "rod");
    request.addParameter(UsernamePasswordAuthenticationFilter.INFRA_SECURITY_FORM_PASSWORD_KEY, "dokdo");
    UsernamePasswordAuthenticationFilter filter = new UsernamePasswordAuthenticationFilter(
            createAuthenticationManager());
    Authentication result = filter.attemptAuthentication(new MockServerHttpExchange(request));
    assertThat(result).isNotNull();
  }

  @Test
  public void testNullPasswordHandledGracefully() {
    MockRequest request = new MockRequest("POST", "/");
    request.addParameter(UsernamePasswordAuthenticationFilter.INFRA_SECURITY_FORM_USERNAME_KEY, "rod");
    UsernamePasswordAuthenticationFilter filter = new UsernamePasswordAuthenticationFilter();
    filter.setAuthenticationManager(createAuthenticationManager());
    assertThat(filter.attemptAuthentication(new MockServerHttpExchange(request))).isNotNull();
  }

  @Test
  public void testNullUsernameHandledGracefully() {
    MockRequest request = new MockRequest("POST", "/");
    request.addParameter(UsernamePasswordAuthenticationFilter.INFRA_SECURITY_FORM_PASSWORD_KEY, "koala");
    UsernamePasswordAuthenticationFilter filter = new UsernamePasswordAuthenticationFilter();
    filter.setAuthenticationManager(createAuthenticationManager());
    assertThat(filter.attemptAuthentication(new MockServerHttpExchange(request))).isNotNull();
  }

  @Test
  public void testUsingDifferentParameterNamesWorksAsExpected() {
    UsernamePasswordAuthenticationFilter filter = new UsernamePasswordAuthenticationFilter();
    filter.setAuthenticationManager(createAuthenticationManager());
    filter.setUsernameParameter("x");
    filter.setPasswordParameter("y");
    MockRequest request = new MockRequest("POST", "/");
    request.addParameter("x", "rod");
    request.addParameter("y", "koala");
    Authentication result = filter.attemptAuthentication(new MockServerHttpExchange(request));
    assertThat(result).isNotNull();
    assertThat(((WebAuthenticationDetails) result.getDetails()).getRemoteAddress()).isEqualTo("127.0.0.1");
  }

  @Test
  public void testSpacesAreTrimmedCorrectlyFromUsername() {
    MockRequest request = new MockRequest("POST", "/");
    request.addParameter(UsernamePasswordAuthenticationFilter.INFRA_SECURITY_FORM_USERNAME_KEY, " rod ");
    request.addParameter(UsernamePasswordAuthenticationFilter.INFRA_SECURITY_FORM_PASSWORD_KEY, "koala");
    UsernamePasswordAuthenticationFilter filter = new UsernamePasswordAuthenticationFilter();
    filter.setAuthenticationManager(createAuthenticationManager());
    Authentication result = filter.attemptAuthentication(new MockServerHttpExchange(request));
    assertThat(result.getName()).isEqualTo("rod");
  }

  @Test
  public void testFailedAuthenticationThrowsException() {
    MockRequest request = new MockRequest("POST", "/");
    request.addParameter(UsernamePasswordAuthenticationFilter.INFRA_SECURITY_FORM_USERNAME_KEY, "rod");
    UsernamePasswordAuthenticationFilter filter = new UsernamePasswordAuthenticationFilter();
    AuthenticationManager am = mock(AuthenticationManager.class);
    given(am.authenticate(any(Authentication.class))).willThrow(new BadCredentialsException(""));
    filter.setAuthenticationManager(am);
    assertThatExceptionOfType(AuthenticationException.class)
            .isThrownBy(() -> filter.attemptAuthentication(new MockServerHttpExchange(request)));
  }

  @Test
  public void testSecurityContextHolderStrategyUsed() throws Exception {
    MockRequest request = post("/login")
            .param(UsernamePasswordAuthenticationFilter.INFRA_SECURITY_FORM_USERNAME_KEY, "rod")
            .param(UsernamePasswordAuthenticationFilter.INFRA_SECURITY_FORM_PASSWORD_KEY, "koala")
            .build();
    UsernamePasswordAuthenticationFilter filter = new UsernamePasswordAuthenticationFilter();
    filter.setAuthenticationManager(createAuthenticationManager());
    SecurityContextHolderStrategy strategy = spy(SecurityContextHolder.getContextHolderStrategy());
    filter.setSecurityContextHolderStrategy(strategy);
    filter.doFilter(new MockServerHttpExchange(request), new MockFilterChain());
    ArgumentCaptor<SecurityContext> captor = ArgumentCaptor.forClass(SecurityContext.class);
    verify(strategy).setContext(captor.capture());
    assertThat(captor.getValue().getAuthentication()).isInstanceOf(UsernamePasswordAuthenticationToken.class);
  }

  @Test
  public void noSessionIsCreatedIfAllowSessionCreationIsFalse() {
    MockRequest request = new MockRequest();
    request.setMethod("POST");
    UsernamePasswordAuthenticationFilter filter = new UsernamePasswordAuthenticationFilter();
    filter.setAllowSessionCreation(false);
    filter.setAuthenticationManager(createAuthenticationManager());
    filter.attemptAuthentication(new MockServerHttpExchange(request));
    assertThat(request.getSession(false)).isNull();
  }

  private AuthenticationManager createAuthenticationManager() {
    AuthenticationManager am = mock(AuthenticationManager.class);
    given(am.authenticate(any(Authentication.class)))
            .willAnswer((Answer<Authentication>) (invocation) -> (Authentication) invocation.getArguments()[0]);
    return am;
  }

}

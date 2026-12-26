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

import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import infra.security.core.AuthenticationException;
import infra.security.web.RedirectStrategy;
import infra.security.web.WebAttributes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * @author Luke Taylor
 */
public class SimpleUrlAuthenticationFailureHandlerTests {

  @Test
  public void error401IsReturnedIfNoUrlIsSet() throws Exception {
    SimpleUrlAuthenticationFailureHandler afh = new SimpleUrlAuthenticationFailureHandler();
    RedirectStrategy rs = mock(RedirectStrategy.class);
    afh.setRedirectStrategy(rs);
    assertThat(afh.getRedirectStrategy()).isSameAs(rs);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    afh.onAuthenticationFailure(new MockServerHttpExchange(request, response), mock(AuthenticationException.class));
    assertThat(response.getStatus()).isEqualTo(401);
  }

  @Test
  public void exceptionIsSavedToSessionOnRedirect() throws Exception {
    SimpleUrlAuthenticationFailureHandler afh = new SimpleUrlAuthenticationFailureHandler();
    afh.setDefaultFailureUrl("/target");
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    AuthenticationException e = mock(AuthenticationException.class);
    afh.onAuthenticationFailure(new MockServerHttpExchange(request, response), e);
    assertThat(request.getSession().getAttribute(WebAttributes.AUTHENTICATION_EXCEPTION)).isSameAs(e);
    assertThat(response.getRedirectedUrl()).isEqualTo("/target");
  }

  @Test
  public void exceptionIsNotSavedIfAllowSessionCreationIsFalse() throws Exception {
    SimpleUrlAuthenticationFailureHandler afh = new SimpleUrlAuthenticationFailureHandler("/target");
    afh.setAllowSessionCreation(false);
    assertThat(afh.isAllowSessionCreation()).isFalse();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    afh.onAuthenticationFailure(new MockServerHttpExchange(request, response), mock(AuthenticationException.class));
    assertThat(request.getSession(false)).isNull();
  }

  // SEC-462
  @Test
  public void responseIsForwardedIfUseForwardIsTrue() throws Exception {
    SimpleUrlAuthenticationFailureHandler afh = new SimpleUrlAuthenticationFailureHandler("/target");
    afh.setUseForward(true);
    assertThat(afh.isUseForward()).isTrue();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    AuthenticationException e = mock(AuthenticationException.class);
    afh.onAuthenticationFailure(new MockServerHttpExchange(request, response), e);
    assertThat(request.getSession(false)).isNull();
    assertThat(response.getRedirectedUrl()).isNull();
    assertThat(response.getForwardedUrl()).isEqualTo("/target");
    // Request scope should be used for forward
    assertThat(request.getAttribute(WebAttributes.AUTHENTICATION_EXCEPTION)).isSameAs(e);
  }

}

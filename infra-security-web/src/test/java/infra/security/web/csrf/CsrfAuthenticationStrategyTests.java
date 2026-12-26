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

package infra.security.web.csrf;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import infra.security.authentication.TestingAuthenticationToken;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * @author Rob Winch
 *
 */
@ExtendWith(MockitoExtension.class)
public class CsrfAuthenticationStrategyTests {

  @Mock
  private CsrfTokenRepository csrfTokenRepository;

  private MockRequest request;

  private MockResponse response;

  private CsrfAuthenticationStrategy strategy;

  private CsrfToken existingToken;

  private CsrfToken generatedToken;

  @BeforeEach
  public void setup() {
    this.response = new MockResponse();
    this.request = new MockRequest();
    this.request.setAttribute(MockResponse.class.getName(), this.response);
    this.strategy = new CsrfAuthenticationStrategy(this.csrfTokenRepository);
    this.existingToken = new DefaultCsrfToken("_csrf", "_csrf", "1");
    this.generatedToken = new DefaultCsrfToken("_csrf", "_csrf", "2");
  }

  @Test
  public void constructorNullCsrfTokenRepository() {
    assertThatIllegalArgumentException().isThrownBy(() -> new CsrfAuthenticationStrategy(null));
  }

  @Test
  public void setRequestHandlerWhenNullThenIllegalStateException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.strategy.setRequestHandler(null))
            .withMessage("requestHandler is required");
  }

  @Test
  public void onAuthenticationWhenCustomRequestHandlerThenUsed() {
    given(this.csrfTokenRepository.loadToken(new MockServerHttpExchange(request, response))).willReturn(this.existingToken);
    given(this.csrfTokenRepository.loadDeferredToken(new MockServerHttpExchange(request, response)))
            .willReturn(new TestDeferredCsrfToken(this.existingToken, false));

    CsrfTokenRequestHandler requestHandler = mock(CsrfTokenRequestHandler.class);
    this.strategy.setRequestHandler(requestHandler);
    this.strategy.onAuthentication(new TestingAuthenticationToken("user", "password", "ROLE_USER"),
            new MockServerHttpExchange(request, response));
    verify(this.csrfTokenRepository).loadToken(new MockServerHttpExchange(request, response));
    verify(this.csrfTokenRepository).loadDeferredToken(new MockServerHttpExchange(request, response));
    verify(requestHandler).handle(eq(new MockServerHttpExchange(request, response)), any());
    verifyNoMoreInteractions(requestHandler);
  }

  @Test
  public void logoutRemovesCsrfTokenAndLoadsNewDeferredCsrfToken() {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.csrfTokenRepository.loadToken(context)).willReturn(this.existingToken);
    given(this.csrfTokenRepository.loadDeferredToken(context))
            .willReturn(new TestDeferredCsrfToken(this.generatedToken, false));
    this.strategy.onAuthentication(new TestingAuthenticationToken("user", "password", "ROLE_USER"), context);
    verify(this.csrfTokenRepository).loadToken(context);
    verify(this.csrfTokenRepository).saveToken(null, context);
    verify(this.csrfTokenRepository).loadDeferredToken(context);
    // SEC-2404, SEC-2832
    CsrfToken tokenInRequest = (CsrfToken) this.request.getAttribute(CsrfToken.class.getName());
    assertThat(tokenInRequest.getToken()).isNotEmpty();
    assertThat(tokenInRequest.getToken()).isNotEqualTo(this.generatedToken.getToken());
    assertThat(tokenInRequest.getHeaderName()).isEqualTo(this.generatedToken.getHeaderName());
    assertThat(tokenInRequest.getParameterName()).isEqualTo(this.generatedToken.getParameterName());
    assertThat(this.request.getAttribute(this.generatedToken.getParameterName())).isSameAs(tokenInRequest);
  }

  @Test
  public void delaySavingCsrf() {
    this.strategy = new CsrfAuthenticationStrategy(this.csrfTokenRepository);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.csrfTokenRepository.loadToken(context)).willReturn(this.existingToken, (CsrfToken) null);
    given(this.csrfTokenRepository.generateToken(context)).willReturn(this.generatedToken);
    given(this.csrfTokenRepository.loadDeferredToken(any())).willCallRealMethod();
    this.strategy.onAuthentication(new TestingAuthenticationToken("user", "password", "ROLE_USER"), context);
    verify(this.csrfTokenRepository).saveToken(null, context);
    verify(this.csrfTokenRepository, never()).saveToken(eq(this.generatedToken), any(ServerHttpExchange.class));
    CsrfToken tokenInRequest = (CsrfToken) this.request.getAttribute(CsrfToken.class.getName());
    tokenInRequest.getToken();
    verify(this.csrfTokenRepository, times(2)).loadToken(context);
    verify(this.csrfTokenRepository).generateToken(context);
    verify(this.csrfTokenRepository).saveToken(eq(this.generatedToken), any(ServerHttpExchange.class));
  }

}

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

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.LinkedHashMap;

import infra.web.mock.MockResponse;
import infra.security.authentication.AccountExpiredException;
import infra.security.authentication.AccountStatusException;
import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.CredentialsExpiredException;
import infra.security.core.AuthenticationException;
import infra.web.ServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * Test class for
 * {@link DelegatingAuthenticationFailureHandler}
 *
 * @author Kazuki shimizu
 */
@ExtendWith(MockitoExtension.class)
public class DelegatingAuthenticationFailureHandlerTests {

  @Mock
  private AuthenticationFailureHandler handler1;

  @Mock
  private AuthenticationFailureHandler handler2;

  @Mock
  private AuthenticationFailureHandler defaultHandler;

  @Mock
  private ServerHttpExchange request;

  @Mock
  private MockResponse response;

  private LinkedHashMap<Class<? extends AuthenticationException>, AuthenticationFailureHandler> handlers;

  private DelegatingAuthenticationFailureHandler handler;

  @BeforeEach
  public void setup() {
    this.handlers = new LinkedHashMap<>();
  }

  @Test
  public void handleByDefaultHandler() throws Exception {
    this.handlers.put(BadCredentialsException.class, this.handler1);
    this.handler = new DelegatingAuthenticationFailureHandler(this.handlers, this.defaultHandler);
    AuthenticationException exception = new AccountExpiredException("");
    this.handler.onAuthenticationFailure(this.request, exception);
    verifyNoMoreInteractions(this.handler1, this.handler2);
    verify(this.defaultHandler).onAuthenticationFailure(this.request, exception);
  }

  @Test
  public void handleByMappedHandlerWithSameType() throws Exception {
    this.handlers.put(BadCredentialsException.class, this.handler1); // same type
    this.handlers.put(AccountStatusException.class, this.handler2);
    this.handler = new DelegatingAuthenticationFailureHandler(this.handlers, this.defaultHandler);
    AuthenticationException exception = new BadCredentialsException("");
    this.handler.onAuthenticationFailure(this.request, exception);
    verifyNoMoreInteractions(this.handler2, this.defaultHandler);
    verify(this.handler1).onAuthenticationFailure(this.request, exception);
  }

  @Test
  public void handleByMappedHandlerWithSuperType() throws Exception {
    this.handlers.put(BadCredentialsException.class, this.handler1);
    this.handlers.put(AccountStatusException.class, this.handler2); // super type of
    // CredentialsExpiredException
    this.handler = new DelegatingAuthenticationFailureHandler(this.handlers, this.defaultHandler);
    AuthenticationException exception = new CredentialsExpiredException("");
    this.handler.onAuthenticationFailure(this.request, exception);
    verifyNoMoreInteractions(this.handler1, this.defaultHandler);
    verify(this.handler2).onAuthenticationFailure(this.request, exception);
  }

  @Test
  public void handlersIsNull() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new DelegatingAuthenticationFailureHandler(null, this.defaultHandler))
            .withMessage("handlers cannot be null or empty");
  }

  @Test
  public void handlersIsEmpty() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new DelegatingAuthenticationFailureHandler(this.handlers, this.defaultHandler))
            .withMessage("handlers cannot be null or empty");
  }

  @Test
  public void defaultHandlerIsNull() {
    this.handlers.put(BadCredentialsException.class, this.handler1);
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new DelegatingAuthenticationFailureHandler(this.handlers, null))
            .withMessage("defaultHandler is required");
  }

}

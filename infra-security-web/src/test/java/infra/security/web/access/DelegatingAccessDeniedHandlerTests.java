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

package infra.security.web.access;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.LinkedHashMap;

import infra.security.access.AccessDeniedException;
import infra.security.web.csrf.CsrfException;
import infra.security.web.csrf.InvalidCsrfTokenException;
import infra.security.web.csrf.MissingCsrfTokenException;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockResponse;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
public class DelegatingAccessDeniedHandlerTests {

  @Mock
  private AccessDeniedHandler handler1;

  @Mock
  private AccessDeniedHandler handler2;

  @Mock
  private AccessDeniedHandler handler3;

  @Mock
  private ServerHttpExchange request;

  @Mock
  private MockResponse response;

  private LinkedHashMap<Class<? extends AccessDeniedException>, AccessDeniedHandler> handlers;

  private DelegatingAccessDeniedHandler handler;

  @BeforeEach
  public void setup() {
    this.handlers = new LinkedHashMap<>();
  }

  @Test
  public void moreSpecificDoesNotInvokeLessSpecific() throws Exception {
    this.handlers.put(CsrfException.class, this.handler1);
    this.handler = new DelegatingAccessDeniedHandler(this.handlers, this.handler3);
    AccessDeniedException accessDeniedException = new AccessDeniedException("");
    this.handler.handle(this.request, accessDeniedException);
    verify(this.handler1, never()).handle(any(ServerHttpExchange.class), any(AccessDeniedException.class));
    verify(this.handler3).handle(this.request, accessDeniedException);
  }

  @Test
  public void matchesDoesNotInvokeDefault() throws Exception {
    this.handlers.put(InvalidCsrfTokenException.class, this.handler1);
    this.handlers.put(MissingCsrfTokenException.class, this.handler2);
    this.handler = new DelegatingAccessDeniedHandler(this.handlers, this.handler3);
    AccessDeniedException accessDeniedException = new MissingCsrfTokenException("123");
    this.handler.handle(this.request, accessDeniedException);
    verify(this.handler1, never()).handle(any(ServerHttpExchange.class), any(AccessDeniedException.class));
    verify(this.handler2).handle(this.request, accessDeniedException);
    verify(this.handler3, never()).handle(any(ServerHttpExchange.class), any(AccessDeniedException.class));
  }

}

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

import java.util.Map;

import infra.util.Assert;
import infra.security.core.AuthenticationException;
import infra.web.ServerHttpExchange;

/**
 * An {@link AuthenticationFailureHandler} that delegates to other
 * {@link AuthenticationFailureHandler} instances based upon the type of
 * {@link AuthenticationException} passed into
 * {@link #onAuthenticationFailure(ServerHttpExchange, AuthenticationException)}
 * .
 *
 * @author Kazuki Shimizu
 */
public class DelegatingAuthenticationFailureHandler implements AuthenticationFailureHandler {

  private final Map<Class<? extends AuthenticationException>, AuthenticationFailureHandler> handlers;

  private final AuthenticationFailureHandler defaultHandler;

  /**
   * Creates a new instance
   *
   * @param handlers a map of the {@link AuthenticationException} class to the
   * {@link AuthenticationFailureHandler} that should be used. Each is considered in the
   * order they are specified and only the first {@link AuthenticationFailureHandler} is
   * ued. This parameter cannot specify null or empty.
   * @param defaultHandler the default {@link AuthenticationFailureHandler} that should
   * be used if none of the handlers matches. This parameter cannot specify null.
   * @throws IllegalArgumentException if invalid argument is specified
   */
  public DelegatingAuthenticationFailureHandler(Map<Class<? extends AuthenticationException>, AuthenticationFailureHandler> handlers,
          AuthenticationFailureHandler defaultHandler) {
    Assert.notEmpty(handlers, "handlers cannot be null or empty");
    Assert.notNull(defaultHandler, "defaultHandler is required");
    this.handlers = handlers;
    this.defaultHandler = defaultHandler;
  }

  @Override
  public void onAuthenticationFailure(ServerHttpExchange request, AuthenticationException exception) throws Exception {
    for (var entry : this.handlers.entrySet()) {
      Class<? extends AuthenticationException> handlerMappedExceptionClass = entry.getKey();
      if (handlerMappedExceptionClass.isAssignableFrom(exception.getClass())) {
        AuthenticationFailureHandler handler = entry.getValue();
        handler.onAuthenticationFailure(request, exception);
        return;
      }
    }
    this.defaultHandler.onAuthenticationFailure(request, exception);
  }

}

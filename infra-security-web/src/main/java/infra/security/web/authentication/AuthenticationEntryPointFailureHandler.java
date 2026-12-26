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

import infra.util.Assert;
import infra.security.authentication.AuthenticationServiceException;
import infra.security.core.AuthenticationException;
import infra.security.web.AuthenticationEntryPoint;
import infra.web.ServerHttpExchange;

/**
 * Adapts a {@link AuthenticationEntryPoint} into a {@link AuthenticationFailureHandler}
 *
 * @author Sergey Bespalov
 */
public class AuthenticationEntryPointFailureHandler implements AuthenticationFailureHandler {

  private boolean rethrowAuthenticationServiceException = true;

  private final AuthenticationEntryPoint authenticationEntryPoint;

  public AuthenticationEntryPointFailureHandler(AuthenticationEntryPoint authenticationEntryPoint) {
    Assert.notNull(authenticationEntryPoint, "authenticationEntryPoint is required");
    this.authenticationEntryPoint = authenticationEntryPoint;
  }

  @Override
  public void onAuthenticationFailure(ServerHttpExchange request, AuthenticationException exception) throws Exception {
    if (!this.rethrowAuthenticationServiceException) {
      this.authenticationEntryPoint.commence(request, exception);
      return;
    }
    if (!AuthenticationServiceException.class.isAssignableFrom(exception.getClass())) {
      this.authenticationEntryPoint.commence(request, exception);
      return;
    }
    throw exception;
  }

  /**
   * Set whether to rethrow {@link AuthenticationServiceException}s (defaults to true)
   *
   * @param rethrowAuthenticationServiceException whether to rethrow
   * {@link AuthenticationServiceException}s
   */
  public void setRethrowAuthenticationServiceException(boolean rethrowAuthenticationServiceException) {
    this.rethrowAuthenticationServiceException = rethrowAuthenticationServiceException;
  }

}

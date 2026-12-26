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

import infra.security.authentication.CredentialsExpiredException;
import infra.security.core.AuthenticationException;
import infra.web.ServerHttpExchange;

/**
 * Strategy used to handle a failed authentication attempt.
 * <p>
 * Typical behaviour might be to redirect the user to the authentication page (in the case
 * of a form login) to allow them to try again. More sophisticated logic might be
 * implemented depending on the type of the exception. For example, a
 * {@link CredentialsExpiredException} might cause a redirect to a web controller which
 * allowed the user to change their password.
 *
 * @author Luke Taylor
 */
public interface AuthenticationFailureHandler {

  /**
   * Called when an authentication attempt fails.
   *
   * @param request the request during which the authentication attempt occurred.
   * @param exception the exception which was thrown to reject the authentication
   * request.
   */
  void onAuthenticationFailure(ServerHttpExchange request, AuthenticationException exception) throws Exception;

}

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

package infra.security.authentication;

import java.io.Serial;

import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.context.SecurityContext;

/**
 * Thrown if an authentication request is rejected because there is no
 * {@link Authentication} object in the
 * {@link SecurityContext SecurityContext}.
 *
 * @author Ben Alex
 */
public class AuthenticationCredentialsNotFoundException extends AuthenticationException {

  @Serial
  private static final long serialVersionUID = 4153580041526791384L;

  /**
   * Constructs an <code>AuthenticationCredentialsNotFoundException</code> with the
   * specified message.
   *
   * @param msg the detail message
   */
  public AuthenticationCredentialsNotFoundException(String msg) {
    super(msg);
  }

  /**
   * Constructs an <code>AuthenticationCredentialsNotFoundException</code> with the
   * specified message and root cause.
   *
   * @param msg the detail message
   * @param cause root cause
   */
  public AuthenticationCredentialsNotFoundException(String msg, Throwable cause) {
    super(msg, cause);
  }

}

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

package infra.security.web;

import infra.security.authorization.RequiredFactorError;
import infra.security.web.access.AccessDeniedHandler;
import infra.security.web.access.AccessDeniedHandlerImpl;
import infra.security.web.access.DelegatingMissingAuthorityAccessDeniedHandler;
import infra.security.web.access.WebInvocationPrivilegeEvaluator;
import infra.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import infra.web.ServerHttpExchange;

/**
 * Well-known keys which are used to store INFRA Security information in request or
 * session scope.
 *
 * @author Luke Taylor
 * @author Rob Winch
 */
public final class WebAttributes {

  /**
   * Used to cache an {@code AccessDeniedException} in the request for rendering.
   *
   * @see AccessDeniedHandlerImpl
   */
  public static final String ACCESS_DENIED_403 = "INFRA_SECURITY_403_EXCEPTION";

  /**
   * The {@link AccessDeniedHandler} for method authorization failures during
   * dispatch through the current security filter chain.
   */
  public static final String ACCESS_DENIED_HANDLER = WebAttributes.class.getName() + ".ACCESS_DENIED_HANDLER";

  /**
   * Used to cache an authentication-failure exception in the session.
   *
   * @see SimpleUrlAuthenticationFailureHandler
   */
  public static final String AUTHENTICATION_EXCEPTION = "INFRA_SECURITY_LAST_EXCEPTION";

  /**
   * Set as a request attribute to override the default
   * {@link WebInvocationPrivilegeEvaluator}
   *
   * @see WebInvocationPrivilegeEvaluator
   */
  public static final String WEB_INVOCATION_PRIVILEGE_EVALUATOR_ATTRIBUTE = WebAttributes.class.getName()
          + ".WEB_INVOCATION_PRIVILEGE_EVALUATOR_ATTRIBUTE";

  /**
   * Used to set a {@code Collection} of
   * {@link RequiredFactorError} instances
   * into the {@link ServerHttpExchange}.
   * <p>
   * Represents what authorities are missing to be authorized for the current request
   *
   * @see DelegatingMissingAuthorityAccessDeniedHandler
   */
  public static final String REQUIRED_FACTOR_ERRORS = WebAttributes.class + ".REQUIRED_FACTOR_ERRORS	";

  private WebAttributes() {
  }

}

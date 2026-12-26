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

import infra.security.core.Authentication;
import infra.security.web.WebAttributes;
import infra.session.Session;
import infra.web.ServerHttpExchange;

/**
 * <tt>AuthenticationSuccessHandler</tt> which can be configured with a default URL which
 * users should be sent to upon successful authentication.
 * <p>
 * The logic used is that of the {@link AbstractAuthenticationTargetUrlRequestHandler
 * parent class}.
 *
 * @author Luke Taylor
 */
public class SimpleUrlAuthenticationSuccessHandler extends AbstractAuthenticationTargetUrlRequestHandler
        implements AuthenticationSuccessHandler {

  public SimpleUrlAuthenticationSuccessHandler() {
  }

  /**
   * Constructor which sets the <tt>defaultTargetUrl</tt> property of the base class.
   *
   * @param defaultTargetUrl the URL to which the user should be redirected on
   * successful authentication.
   */
  public SimpleUrlAuthenticationSuccessHandler(String defaultTargetUrl) {
    setDefaultTargetUrl(defaultTargetUrl);
  }

  /**
   * Calls the parent class {@code handle()} method to forward or redirect to the target
   * URL, and then calls {@code clearAuthenticationAttributes()} to remove any leftover
   * session data.
   */
  @Override
  public void onAuthenticationSuccess(ServerHttpExchange request, Authentication authentication) throws Exception {
    handle(request, authentication);
    clearAuthenticationAttributes(request);
  }

  /**
   * Removes temporary authentication-related data which may have been stored in the
   * session during the authentication process.
   */
  protected final void clearAuthenticationAttributes(ServerHttpExchange request) {
    Session session = request.getSession(false);
    if (session != null) {
      session.removeAttribute(WebAttributes.AUTHENTICATION_EXCEPTION);
    }
  }

}

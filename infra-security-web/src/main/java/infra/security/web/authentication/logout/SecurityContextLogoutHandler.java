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

package infra.security.web.authentication.logout;

import org.jspecify.annotations.Nullable;

import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.session.Session;
import infra.web.ServerHttpExchange;

/**
 * Performs a logout by modifying the
 * {@link SecurityContextHolder}.
 * <p>
 * Will also invalidate the {@link Session} if {@link #isInvalidateHttpSession()} is
 * {@code true} and the session is not {@code null}.
 * <p>
 * Will also remove the {@link Authentication} from the current {@link SecurityContext} if
 * {@link #clearAuthentication} is set to true (default).
 *
 * @author Ben Alex
 * @author Rob Winch
 */
public class SecurityContextLogoutHandler implements LogoutHandler {

  protected final Logger logger = LoggerFactory.getLogger(this.getClass());

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

  private boolean invalidateSession = true;

  private boolean clearAuthentication = true;

  private SecurityContextRepository securityContextRepository = new HttpSessionSecurityContextRepository();

  /**
   * Requires the request to be passed in.
   *
   * @param request from which to obtain a HTTP session (cannot be null)
   * @param authentication not used (can be <code>null</code>)
   */
  @Override
  public void logout(ServerHttpExchange request, @Nullable Authentication authentication) {
    if (this.invalidateSession) {
      Session session = request.getSession(false);
      if (session != null) {
        session.invalidate();
        if (this.logger.isDebugEnabled()) {
          this.logger.debug("Invalidated session {}", session.getId());
        }
      }
    }
    SecurityContext context = this.securityContextHolderStrategy.getContext();
    this.securityContextHolderStrategy.clearContext();
    if (this.clearAuthentication) {
      context.setAuthentication(null);
    }
    SecurityContext emptyContext = this.securityContextHolderStrategy.createEmptyContext();
    this.securityContextRepository.saveContext(emptyContext, request);
  }

  public boolean isInvalidateSession() {
    return this.invalidateSession;
  }

  /**
   * Sets the {@link SecurityContextHolderStrategy} to use. The default action is to use
   * the {@link SecurityContextHolderStrategy} stored in {@link SecurityContextHolder}.
   *
   */
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy is required");
    this.securityContextHolderStrategy = securityContextHolderStrategy;
  }

  /**
   * Causes the {@link Session} to be invalidated when this {@link LogoutHandler} is
   * invoked. Defaults to true.
   *
   * @param invalidateSession true if you wish the session to be invalidated
   * (default) or false if it should not be.
   */
  public void setInvalidateSession(boolean invalidateSession) {
    this.invalidateSession = invalidateSession;
  }

  /**
   * If true, removes the {@link Authentication} from the {@link SecurityContext} to
   * prevent issues with concurrent requests.
   *
   * @param clearAuthentication true if you wish to clear the {@link Authentication}
   * from the {@link SecurityContext} (default) or false if the {@link Authentication}
   * should not be removed.
   */
  public void setClearAuthentication(boolean clearAuthentication) {
    this.clearAuthentication = clearAuthentication;
  }

  /**
   * Sets the {@link SecurityContextRepository} to use. Default is
   * {@link HttpSessionSecurityContextRepository}.
   *
   * @param securityContextRepository the {@link SecurityContextRepository} to use.
   */
  public void setSecurityContextRepository(SecurityContextRepository securityContextRepository) {
    Assert.notNull(securityContextRepository, "securityContextRepository is required");
    this.securityContextRepository = securityContextRepository;
  }

}
